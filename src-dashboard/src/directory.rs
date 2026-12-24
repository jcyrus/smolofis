//! Samba AD authentication over certificate-verified LDAPS.
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Mod, Scope, SearchEntry, SearchOptions};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use serde::Deserialize;
use std::{collections::HashSet, future::Future, pin::Pin, sync::Arc, time::Duration};
use zeroize::Zeroizing;

pub(crate) type Outcome<'a, T> = Pin<Box<dyn Future<Output = Result<T, ()>> + Send + 'a>>;
const INVENTORY_LIMIT: usize = 200;
const MANAGED_ACCOUNT: &str = "SmolOfis-managed office account";

#[derive(Clone, PartialEq, Eq)]
pub struct Identity(pub [u8; 16]);

impl Identity {
    pub(crate) fn from_guid(guid: &str) -> Option<Self> {
        if !crate::operations::valid_guid(guid) {
            return None;
        }
        let mut bytes = [0; 16];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&guid[index * 2..index * 2 + 2], 16).ok()?;
        }
        Some(Self(bytes))
    }
}

/// What a verified directory account may open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Member of the console administrator group.
    Admin,
    /// Member of the optional staff group: `/me` only.
    Member,
}

/// The domain's password rules, for display. The directory enforces them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PasswordRules {
    pub min_length: Option<u32>,
    pub complexity: bool,
    pub history: Option<u32>,
}

/// What `/me` shows a person about their own account.
#[derive(Clone)]
pub struct Profile {
    pub name: String,
    /// Names of every group the person is in, nested groups included.
    pub groups: Vec<String>,
    pub rules: PasswordRules,
    /// How long until the directory's minimum password age allows a change.
    pub change_wait: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordError {
    /// The current password was refused.
    Current,
    /// The directory refused the new password (length, complexity, history or age).
    Rules,
    /// Nothing was changed.
    Unavailable,
    /// The change was sent, but its result is not known.
    Unknown,
}

pub(crate) type PasswordOutcome<'a> =
    Pin<Box<dyn Future<Output = Result<(), PasswordError>> + Send + 'a>>;

pub struct Account {
    pub name: String,
    pub enabled: bool,
    /// Created by the console (its description marks it), whether or not it
    /// is currently eligible for changes. Disabled staff keep this flag.
    pub staff: bool,
    pub managed_guid: Option<String>,
    pub memberships: Vec<String>,
}

impl Account {
    /// Up to two letters for the person's monogram.
    pub fn initials(&self) -> String {
        let mut parts = self
            .name
            .split(['.', '_', '-'])
            .filter(|part| !part.is_empty());
        let first = parts.next().unwrap_or(&self.name);
        let mut letters: String = match parts.next() {
            Some(second) => first
                .chars()
                .take(1)
                .chain(second.chars().take(1))
                .collect(),
            None => first.chars().take(2).collect(),
        };
        letters.make_ascii_uppercase();
        letters
    }

    /// "edit", "view" or "none" for a shared folder's access groups.
    pub fn level(&self, folder: &Folder) -> &'static str {
        if self.memberships.contains(&folder.editor.name) {
            "edit"
        } else if folder
            .viewer
            .as_ref()
            .is_some_and(|viewer| self.memberships.contains(&viewer.name))
        {
            "view"
        } else {
            "none"
        }
    }

    pub fn member_of(&self, group: &crate::admin_worker::GroupInput) -> bool {
        self.memberships.contains(&group.name)
    }
}

/// A shared folder whose access People manages through directory groups: an
/// editor group, and a viewer group unless the folder is readable without one.
pub struct Folder {
    pub name: String,
    pub viewer: Option<crate::admin_worker::GroupInput>,
    pub editor: crate::admin_worker::GroupInput,
}

pub struct Inventory {
    pub accounts: Vec<Account>,
    pub groups: Vec<String>,
    pub managed_groups: Vec<crate::admin_worker::GroupInput>,
    pub limited: bool,
}

impl Inventory {
    pub(crate) fn office_groups(
        &self,
    ) -> Option<(
        &crate::admin_worker::GroupInput,
        &crate::admin_worker::GroupInput,
    )> {
        if std::env::var("SMOLOFIS_OFFICE_PERMISSIONS").as_deref() == Ok("true") {
            return None;
        }
        let (reader, writer) = office_group_ids()?;
        let find = |guid: &str| self.managed_groups.iter().find(|group| group.guid == guid);
        let reader = find(&reader)?;
        let writer = find(&writer)?;
        (reader.guid != writer.guid).then_some((reader, writer))
    }

    /// Office staff: accounts the console created, active or disabled.
    pub fn people(&self) -> Vec<&Account> {
        self.accounts
            .iter()
            .filter(|account| account.staff || account.managed_guid.is_some())
            .collect()
    }

    /// Built-in and service accounts the console does not manage.
    pub fn system_accounts(&self) -> Vec<&Account> {
        self.accounts
            .iter()
            .filter(|account| !account.staff && account.managed_guid.is_none())
            .collect()
    }

    /// Shared folders whose access follows directory groups. The Office pair
    /// comes from office-groups.json; other folders follow the "<Share>
    /// Editors" / "<Share> Viewers" names that `office-migrate prepare`
    /// creates. Empty while the standalone file server decides access, so
    /// People never shows controls that would not change what people can open.
    pub fn folders(&self) -> Vec<Folder> {
        if std::env::var("SMOLOFIS_OFFICE_PERMISSIONS").as_deref() == Ok("true") {
            return Vec::new();
        }
        let mut folders = Vec::new();
        if let Some((reader, writer)) = self.office_groups() {
            folders.push(Folder {
                name: "Office".into(),
                viewer: Some(reader.clone()),
                editor: writer.clone(),
            });
        }
        for editor in &self.managed_groups {
            let Some(share) = editor.name.strip_suffix(" Editors") else {
                continue;
            };
            if share.is_empty()
                || folders
                    .iter()
                    .any(|folder| folder.editor.guid == editor.guid || folder.name == share)
            {
                continue;
            }
            let viewer = self
                .managed_groups
                .iter()
                .find(|group| group.name == format!("{share} Viewers"))
                .cloned();
            folders.push(Folder {
                name: share.into(),
                viewer,
                editor: editor.clone(),
            });
        }
        folders
    }

    /// Approved groups that are not a folder's access group.
    pub fn other_groups(&self) -> Vec<&crate::admin_worker::GroupInput> {
        let folders = self.folders();
        self.managed_groups
            .iter()
            .filter(|group| {
                !folders.iter().any(|folder| {
                    folder.editor.guid == group.guid
                        || folder.viewer.as_ref().is_some_and(|v| v.guid == group.guid)
                })
            })
            .collect()
    }
}

pub trait Directory: Send + Sync {
    fn authenticate<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Outcome<'a, (Identity, Role)>;
    /// The account's current role, or `None` when it may no longer sign in.
    fn authorized<'a>(&'a self, identity: &'a Identity) -> Outcome<'a, Option<Role>>;
    fn profile<'a>(&'a self, identity: &'a Identity) -> Outcome<'a, Profile>;
    /// Self-service change: binds as the person, never as the reader.
    fn change_password<'a>(
        &'a self,
        identity: &'a Identity,
        current: &'a str,
        new: &'a str,
    ) -> PasswordOutcome<'a>;
    fn inventory(&self) -> Outcome<'_, Inventory>;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConfig {
    pub url: String,
    pub realm: String,
    pub base_dn: String,
    pub admin_group_dn: String,
    /// Staff who may sign in to `/me`. Absent: only administrators sign in.
    #[serde(default)]
    pub member_group_dn: Option<String>,
    pub ca_file: std::path::PathBuf,
    pub reader_dn: String,
    pub reader_password_file: std::path::PathBuf,
}

pub struct AdDirectory {
    config: DirectoryConfig,
    tls: Arc<rustls::ClientConfig>,
    reader_password: Zeroizing<String>,
}

impl AdDirectory {
    pub fn new(config: DirectoryConfig) -> anyhow::Result<Self> {
        let url = url::Url::parse(&config.url)?;
        anyhow::ensure!(
            url.scheme() == "ldaps"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && matches!(url.path(), "" | "/"),
            "directory requires a plain ldaps endpoint"
        );
        anyhow::ensure!(
            !config.realm.is_empty()
                && config
                    .realm
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-'),
            "invalid directory realm"
        );
        anyhow::ensure!(
            !config.base_dn.is_empty()
                && !config.admin_group_dn.is_empty()
                && !config.reader_dn.is_empty(),
            "directory DNs must be explicit"
        );
        anyhow::ensure!(
            config.member_group_dn.as_ref().is_none_or(
                |dn| !dn.trim().is_empty() && !dn.eq_ignore_ascii_case(&config.admin_group_dn)
            ),
            "member_group_dn must name a group other than the administrator group"
        );
        let pem = std::fs::read(&config.ca_file)?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&pem) {
            roots.add(cert?)?;
        }
        anyhow::ensure!(
            !roots.is_empty(),
            "directory CA file contains no certificates"
        );
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut reader_password =
            Zeroizing::new(std::fs::read_to_string(&config.reader_password_file)?);
        let length = reader_password.trim_end_matches(['\r', '\n']).len();
        reader_password.truncate(length);
        anyhow::ensure!(
            !reader_password.is_empty(),
            "directory reader password must not be empty"
        );
        Ok(Self {
            config,
            tls: Arc::new(tls),
            reader_password,
        })
    }

    /// Read-only setup probe: bind the reader, verify its naming context and groups.
    pub(crate) async fn probe(&self) -> Result<(), ()> {
        let mut ldap = self.reader().await?;
        let (entries, _) = ldap
            .with_search_options(SearchOptions::new().sizelimit(1).timelimit(3))
            .search(
                "",
                Scope::Base,
                "(objectClass=*)",
                vec!["defaultNamingContext"],
            )
            .await
            .map_err(|_| ())?
            .success()
            .map_err(|_| ())?;
        if entries.len() != 1 {
            return Err(());
        }
        let entry = SearchEntry::construct(entries.into_iter().next().ok_or(())?);
        let contexts = entry
            .attrs
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("defaultNamingContext"))
            .map(|(_, values)| values);
        if !contexts.is_some_and(|values| {
            values.len() == 1 && values[0].eq_ignore_ascii_case(&self.config.base_dn)
        }) {
            return Err(());
        }
        for (group, _) in self.roles() {
            let (groups, _) = ldap
                .with_search_options(SearchOptions::new().sizelimit(1).timelimit(3))
                .search(group, Scope::Base, "(objectClass=group)", vec!["1.1"])
                .await
                .map_err(|_| ())?
                .success()
                .map_err(|_| ())?;
            if groups.len() != 1 {
                return Err(());
            }
        }
        let _ = ldap.unbind().await;
        Ok(())
    }

    async fn connect(&self) -> Result<Ldap, ()> {
        let settings = LdapConnSettings::new()
            .set_config(self.tls.clone())
            .set_conn_timeout(Duration::from_secs(3));
        let (connection, ldap) = LdapConnAsync::with_settings(settings, &self.config.url)
            .await
            .map_err(|_| ())?;
        // Dropping the last LDAP handle closes the driver, including cancellation.
        tokio::spawn(async move {
            let _ = connection.drive().await;
        });
        Ok(ldap)
    }

    /// A connection bound as the read-only reader account.
    async fn reader(&self) -> Result<Ldap, ()> {
        let mut ldap = self.connect().await?;
        ldap.simple_bind(&self.config.reader_dn, &self.reader_password)
            .await
            .map_err(|_| ())?
            .success()
            .map_err(|_| ())?;
        Ok(ldap)
    }

    /// Groups that grant a role, most privileged first.
    fn roles(&self) -> impl Iterator<Item = (&str, Role)> {
        std::iter::once((self.config.admin_group_dn.as_str(), Role::Admin)).chain(
            self.config
                .member_group_dn
                .as_deref()
                .map(|group| (group, Role::Member)),
        )
    }

    async fn role(&self, ldap: &mut Ldap, selector: &str) -> Result<Option<(Identity, Role)>, ()> {
        for (group, role) in self.roles() {
            if let Some(identity) = self.find(ldap, selector, group).await? {
                return Ok(Some((identity, role)));
            }
        }
        Ok(None)
    }

    /// The enabled account with this GUID.
    async fn person(
        &self,
        ldap: &mut Ldap,
        identity: &Identity,
        attributes: Vec<&str>,
    ) -> Result<SearchEntry, ()> {
        let filter = format!(
            "(&(objectClass=user){}(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
            guid_selector(identity)
        );
        let (entries, _) = ldap
            .with_search_options(SearchOptions::new().sizelimit(2).timelimit(3))
            .search(&self.config.base_dn, Scope::Subtree, &filter, attributes)
            .await
            .map_err(|_| ())?
            .success()
            .map_err(|_| ())?;
        let [entry] = <[_; 1]>::try_from(entries).map_err(|_| ())?;
        Ok(SearchEntry::construct(entry))
    }

    async fn inventory_entries(
        &self,
        ldap: &mut Ldap,
        filter: &str,
        attributes: Vec<&str>,
    ) -> Result<(Vec<SearchEntry>, bool), ()> {
        let result = ldap
            .with_search_options(
                SearchOptions::new()
                    .sizelimit((INVENTORY_LIMIT + 1) as i32)
                    .timelimit(2),
            )
            .search(&self.config.base_dn, Scope::Subtree, filter, attributes)
            .await
            .map_err(|_| ())?;
        let ldap3::SearchResult(entries, status) = result;
        // LDAP sizeLimitExceeded can carry a usable, deliberately partial list.
        if status.rc != 0 && (status.rc != 4 || entries.is_empty()) {
            return Err(());
        }
        let limited = status.rc == 4 || entries.len() > INVENTORY_LIMIT;
        Ok((
            entries
                .into_iter()
                .take(INVENTORY_LIMIT)
                .map(SearchEntry::construct)
                .collect(),
            limited,
        ))
    }

    fn filter(selector: &str, group: &str) -> String {
        format!("(&(objectClass=user){selector}(!(userAccountControl:1.2.840.113556.1.4.803:=2))(memberOf:1.2.840.113556.1.4.1941:={}))", ldap3::ldap_escape(group))
    }

    async fn find(
        &self,
        ldap: &mut Ldap,
        selector: &str,
        group: &str,
    ) -> Result<Option<Identity>, ()> {
        let (entries, _) = ldap
            .with_search_options(SearchOptions::new().sizelimit(2).timelimit(3))
            .search(
                &self.config.base_dn,
                Scope::Subtree,
                &Self::filter(selector, group),
                vec!["objectGUID"],
            )
            .await
            .map_err(|_| ())?
            .success()
            .map_err(|_| ())?;
        if entries.is_empty() {
            return Ok(None);
        }
        if entries.len() != 1 {
            return Err(());
        }
        let entry = SearchEntry::construct(entries.into_iter().next().ok_or(())?);
        Ok(Some(Identity(object_guid(&entry)?)))
    }
}

fn guid_selector(identity: &Identity) -> String {
    let guid: String = identity.0.iter().map(|b| format!("\\{b:02x}")).collect();
    format!("(objectGUID={guid})")
}

/// The quoted UTF-16LE form Active Directory expects in `unicodePwd`.
fn unicode_password(password: &str) -> Zeroizing<Vec<u8>> {
    // Sized up front, so growing never leaves a copy behind in freed memory.
    let mut bytes = Zeroizing::new(Vec::with_capacity(password.len() * 2 + 4));
    for unit in std::iter::once(0x22)
        .chain(password.encode_utf16())
        .chain(std::iter::once(0x22))
    {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Time left before the domain's minimum password age allows a change.
/// `minPwdAge` is a negative count of 100 ns ticks; `pwdLastSet` counts the
/// same ticks from 1601. A zero `pwdLastSet` means a change is already due.
fn change_wait(last_set: i64, min_age: i64, now: Duration) -> Duration {
    if last_set <= 0 || min_age >= 0 {
        return Duration::ZERO;
    }
    let ticks = |time: Duration| u64::try_from(time.as_nanos() / 100).unwrap_or(u64::MAX);
    let now = ticks(now + Duration::from_secs(11_644_473_600));
    let allowed = last_set
        .unsigned_abs()
        .saturating_add(min_age.unsigned_abs());
    Duration::from_secs(allowed.saturating_sub(now).div_ceil(10_000_000))
}

fn object_guid(entry: &SearchEntry) -> Result<[u8; 16], ()> {
    // ldap3 may place valid UTF-8 bytes in the text attribute map.
    if let Some((_, values)) = entry
        .bin_attrs
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("objectGUID"))
    {
        return match values.as_slice() {
            [value] => value.as_slice().try_into().map_err(|_| ()),
            _ => Err(()),
        };
    }
    attribute(entry, "objectGUID")?
        .as_bytes()
        .try_into()
        .map_err(|_| ())
}

pub fn valid_username(username: &str) -> bool {
    !username.is_empty()
        && username.len() <= 64
        && username
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn attribute<'a>(entry: &'a SearchEntry, name: &str) -> Result<&'a str, ()> {
    match entry
        .attrs
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
    {
        Some((_, values)) if values.len() == 1 && !values[0].is_empty() => Ok(&values[0]),
        _ => Err(()),
    }
}

const OFFICE_GROUPS: &str = "/etc/smolofis/office-groups.json";

/// The Office viewer and editor group GUIDs for People's per-person Office
/// access. `smolofis-admin office-migrate cutover` writes them to a root-owned
/// file; the environment pair overrides it for lab fixtures.
fn office_group_ids() -> Option<(String, String)> {
    if let (Ok(reader), Ok(writer)) = (
        std::env::var("SMOLOFIS_OFFICE_READER_GUID"),
        std::env::var("SMOLOFIS_OFFICE_WRITER_GUID"),
    ) {
        return Some((reader, writer));
    }
    let path = std::path::Path::new(OFFICE_GROUPS);
    if std::fs::symlink_metadata(path).is_err() {
        return None;
    }
    parse_office_groups(&crate::enrollment::read_configuration(path).ok()?)
}

fn parse_office_groups(bytes: &[u8]) -> Option<(String, String)> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OfficeGroups {
        version: u8,
        reader: String,
        writer: String,
    }
    let groups: OfficeGroups = serde_json::from_slice(bytes).ok()?;
    let valid = |guid: &str| {
        crate::operations::valid_guid(guid) && guid.bytes().all(|byte| !byte.is_ascii_uppercase())
    };
    (groups.version == 1
        && valid(&groups.reader)
        && valid(&groups.writer)
        && groups.reader != groups.writer)
        .then_some((groups.reader, groups.writer))
}

fn managed_group_ids() -> Vec<String> {
    let path = std::path::Path::new("/etc/smolofis/managed-groups.json");
    let validated = (|| -> anyhow::Result<Vec<String>> {
        crate::enrollment::require_trusted_file(path)?;
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(4097)
            .read_to_end(&mut bytes)?;
        anyhow::ensure!(bytes.len() <= 4096);
        let mut ids: Vec<String> = serde_json::from_slice(&bytes)?;
        anyhow::ensure!(
            ids.len() <= 64
                && ids.iter().all(|id| crate::operations::valid_guid(id)
                    && id.bytes().all(|byte| !byte.is_ascii_uppercase()))
        );
        ids.sort_unstable();
        anyhow::ensure!(ids.windows(2).all(|pair| pair[0] != pair[1]));
        Ok(ids)
    })();
    validated.unwrap_or_default()
}

fn guid_text(entry: &SearchEntry) -> Result<String, ()> {
    Ok(object_guid(entry)?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn attribute_present(entry: &SearchEntry, name: &str) -> bool {
    entry.attrs.keys().chain(entry.bin_attrs.keys()).any(|key| {
        key.split(';')
            .next()
            .is_some_and(|base| base.eq_ignore_ascii_case(name))
    })
}

impl Directory for AdDirectory {
    fn inventory(&self) -> Outcome<'_, Inventory> {
        Box::pin(async move {
            let mut ldap = self.reader().await?;
            let (people, people_limited) = self
                .inventory_entries(
                    &mut ldap,
                    "(&(objectCategory=person)(sAMAccountType=805306368))",
                    vec![
                        "sAMAccountName",
                        "userAccountControl",
                        "description",
                        "objectGUID",
                        "memberOf",
                        "primaryGroupID",
                    ],
                )
                .await?;
            let (groups, groups_limited) = self
                .inventory_entries(
                    &mut ldap,
                    "(objectCategory=group)",
                    vec![
                        "sAMAccountName",
                        "objectGUID",
                        "groupType",
                        "memberOf",
                        "adminCount",
                        "isCriticalSystemObject",
                    ],
                )
                .await?;
            let _ = ldap.unbind().await;
            let allowed = managed_group_ids();
            let mut approved: Vec<_> = groups
                .iter()
                .filter_map(|entry| {
                    let guid = guid_text(entry).ok()?;
                    let name = attribute(entry, "sAMAccountName").ok()?.to_owned();
                    let group = crate::admin_worker::GroupInput { guid, name };
                    (allowed.binary_search(&group.guid).is_ok()
                        && group.valid()
                        && !entry.dn.eq_ignore_ascii_case(&self.config.admin_group_dn)
                        && attribute(entry, "groupType") == Ok("-2147483646")
                        && !attribute_present(entry, "memberOf")
                        && !attribute_present(entry, "adminCount")
                        && attribute(entry, "isCriticalSystemObject") != Ok("TRUE"))
                    .then_some((&entry.dn, group))
                })
                .collect();
            approved.sort_unstable_by(|a, b| a.1.name.cmp(&b.1.name));
            let mut accounts = people
                .iter()
                .map(|entry| {
                    let flags = attribute(entry, "userAccountControl")?
                        .parse::<u32>()
                        .map_err(|_| ())?;
                    let name = attribute(entry, "sAMAccountName")?;
                    let direct_groups: Vec<_> = entry
                        .attrs
                        .iter()
                        .filter(|(key, _)| key.eq_ignore_ascii_case("memberOf"))
                        .flat_map(|(_, values)| values)
                        .collect();
                    let memberships: Vec<_> = approved
                        .iter()
                        .filter(|(dn, _)| {
                            direct_groups
                                .iter()
                                .any(|value| dn.eq_ignore_ascii_case(value))
                        })
                        .map(|(_, group)| group.name.clone())
                        .collect();
                    let incomplete = entry
                        .attrs
                        .keys()
                        .any(|key| key.to_ascii_lowercase().starts_with("memberof;"))
                        || entry.bin_attrs.keys().any(|key| {
                            key.split(';')
                                .next()
                                .is_some_and(|name| name.eq_ignore_ascii_case("memberOf"))
                        });
                    let eligible = flags == 512
                        && valid_username(name)
                        && attribute(entry, "description") == Ok(MANAGED_ACCOUNT)
                        && attribute(entry, "primaryGroupID") == Ok("513")
                        && !incomplete
                        && memberships.len() == direct_groups.len();
                    let managed_guid = if eligible {
                        Some(guid_text(entry)?)
                    } else {
                        None
                    };
                    Ok(Account {
                        name: name.into(),
                        enabled: flags & 2 == 0,
                        staff: attribute(entry, "description") == Ok(MANAGED_ACCOUNT),
                        managed_guid,
                        memberships,
                    })
                })
                .collect::<Result<Vec<_>, ()>>()?;
            let mut groups = groups
                .iter()
                .map(|entry| attribute(entry, "sAMAccountName").map(str::to_owned))
                .collect::<Result<Vec<_>, _>>()?;
            accounts.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            groups.sort_unstable();
            Ok(Inventory {
                accounts,
                groups,
                managed_groups: approved.into_iter().map(|(_, group)| group).collect(),
                limited: people_limited || groups_limited,
            })
        })
    }

    fn authenticate<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Outcome<'a, (Identity, Role)> {
        Box::pin(async move {
            if !valid_username(username) || password.is_empty() || password.len() > 1024 {
                return Err(());
            }
            let mut ldap = self.connect().await?;
            let principal = format!("{}@{}", username, self.config.realm);
            ldap.simple_bind(&principal, password)
                .await
                .map_err(|_| ())?
                .success()
                .map_err(|_| ())?;
            let found = self
                .role(
                    &mut ldap,
                    &format!("(sAMAccountName={})", ldap3::ldap_escape(username)),
                )
                .await?
                .ok_or(())?;
            let _ = ldap.unbind().await;
            Ok(found)
        })
    }

    fn authorized<'a>(&'a self, identity: &'a Identity) -> Outcome<'a, Option<Role>> {
        Box::pin(async move {
            let mut ldap = self.reader().await?;
            let found = self.role(&mut ldap, &guid_selector(identity)).await?;
            let _ = ldap.unbind().await;
            Ok(found
                .filter(|(found, _)| found == identity)
                .map(|(_, role)| role))
        })
    }

    fn profile<'a>(&'a self, identity: &'a Identity) -> Outcome<'a, Profile> {
        Box::pin(async move {
            let mut ldap = self.reader().await?;
            let person = self
                .person(&mut ldap, identity, vec!["sAMAccountName", "pwdLastSet"])
                .await?;
            let (groups, _) = self
                .inventory_entries(
                    &mut ldap,
                    &format!(
                        "(&(objectCategory=group)(member:1.2.840.113556.1.4.1941:={}))",
                        ldap3::ldap_escape(&person.dn)
                    ),
                    vec!["sAMAccountName"],
                )
                .await?;
            let (domain, _) = ldap
                .with_search_options(SearchOptions::new().sizelimit(1).timelimit(3))
                .search(
                    &self.config.base_dn,
                    Scope::Base,
                    "(objectClass=*)",
                    vec![
                        "minPwdLength",
                        "pwdProperties",
                        "pwdHistoryLength",
                        "minPwdAge",
                    ],
                )
                .await
                .map_err(|_| ())?
                .success()
                .map_err(|_| ())?;
            let _ = ldap.unbind().await;
            let [domain] = <[_; 1]>::try_from(domain).map_err(|_| ())?;
            let domain = SearchEntry::construct(domain);
            let number = |entry: &SearchEntry, name: &str| {
                attribute(entry, name)
                    .ok()
                    .and_then(|value| value.parse::<i64>().ok())
            };
            let count =
                |name: &str| number(&domain, name).and_then(|value| u32::try_from(value).ok());
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| ())?;
            Ok(Profile {
                name: attribute(&person, "sAMAccountName")?.to_owned(),
                groups: groups
                    .iter()
                    .filter_map(|entry| attribute(entry, "sAMAccountName").ok())
                    .map(str::to_owned)
                    .collect(),
                rules: PasswordRules {
                    min_length: count("minPwdLength"),
                    complexity: number(&domain, "pwdProperties")
                        .is_some_and(|properties| properties & 1 != 0),
                    history: count("pwdHistoryLength"),
                },
                change_wait: change_wait(
                    number(&person, "pwdLastSet").unwrap_or(0),
                    number(&domain, "minPwdAge").unwrap_or(0),
                    now,
                ),
            })
        })
    }

    fn change_password<'a>(
        &'a self,
        identity: &'a Identity,
        current: &'a str,
        new: &'a str,
    ) -> PasswordOutcome<'a> {
        Box::pin(async move {
            let unavailable = |_| PasswordError::Unavailable;
            // An empty password would make the bind below anonymous and succeed.
            if current.is_empty() || new.is_empty() {
                return Err(PasswordError::Unavailable);
            }
            let mut reader = self.reader().await.map_err(unavailable)?;
            // The GUID decides whose password this is, not a submitted name.
            let person = self
                .person(&mut reader, identity, vec!["sAMAccountName"])
                .await
                .map_err(unavailable)?;
            let _ = reader.unbind().await;
            let mut ldap = self.connect().await.map_err(unavailable)?;
            let bound = ldap
                .simple_bind(&person.dn, current)
                .await
                .map_err(|_| PasswordError::Unavailable)?;
            match bound.rc {
                0 => (),
                49 => return Err(PasswordError::Current),
                _ => return Err(PasswordError::Unavailable),
            }
            // Deleting the old value and adding the new one is the self-service
            // change; a replace would be an administrator's reset.
            let (old, new) = (unicode_password(current), unicode_password(new));
            let attribute = b"unicodePwd".as_slice();
            let result = ldap
                .modify(
                    &person.dn,
                    vec![
                        Mod::Delete(attribute, HashSet::from([old.as_slice()])),
                        Mod::Add(attribute, HashSet::from([new.as_slice()])),
                    ],
                )
                .await
                .map_err(|_| PasswordError::Unknown)?;
            let _ = ldap.unbind().await;
            match result.rc {
                0 => Ok(()),
                // constraintViolation and unwillingToPerform: the bind above
                // already proved the current password, so the rules refused it.
                19 | 53 => Err(PasswordError::Rules),
                _ => Err(PasswordError::Unavailable),
            }
        })
    }
}

#[cfg(test)]
mod tests {

    fn person(name: &str, staff: bool, guid: bool, memberships: &[&str]) -> Account {
        Account {
            name: name.into(),
            enabled: guid,
            staff,
            managed_guid: guid.then(|| "ab".repeat(16)),
            memberships: memberships.iter().map(|m| m.to_string()).collect(),
        }
    }

    fn group(name: &str, guid: &str) -> crate::admin_worker::GroupInput {
        crate::admin_worker::GroupInput {
            guid: guid.repeat(16),
            name: name.into(),
        }
    }

    #[test]
    fn people_separates_staff_from_built_in_accounts_and_keeps_disabled_staff() {
        let inventory = Inventory {
            accounts: vec![
                person("Administrator", false, false, &[]),
                person("hongtien", true, true, &[]),
                person("former", true, false, &[]),
            ],
            groups: Vec::new(),
            managed_groups: Vec::new(),
            limited: false,
        };
        let names =
            |accounts: Vec<&Account>| accounts.iter().map(|a| a.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(inventory.people()), ["hongtien", "former"]);
        assert_eq!(names(inventory.system_accounts()), ["Administrator"]);
    }

    #[test]
    fn folders_follow_share_group_names_and_levels_read_from_memberships() {
        let inventory = Inventory {
            accounts: Vec::new(),
            groups: Vec::new(),
            managed_groups: vec![
                group("Office Viewers", "01"),
                group("Office Editors", "02"),
                group("Public Editors", "03"),
                group("Front desk", "04"),
                group(" Editors", "05"),
            ],
            limited: false,
        };
        let folders = inventory.folders();
        let shape: Vec<_> = folders
            .iter()
            .map(|f| (f.name.as_str(), f.viewer.is_some()))
            .collect();
        assert_eq!(shape, [("Office", true), ("Public", false)]);
        let others: Vec<_> = inventory
            .other_groups()
            .iter()
            .map(|g| g.name.as_str())
            .collect();
        assert_eq!(others, ["Front desk", " Editors"]);
        let (office, public) = (&folders[0], &folders[1]);
        let viewer = person("a", true, true, &["Office Viewers"]);
        let editor = person(
            "b",
            true,
            true,
            &["Office Viewers", "Office Editors", "Public Editors"],
        );
        let nobody = person("c", true, true, &[]);
        assert_eq!(
            (viewer.level(office), viewer.level(public)),
            ("view", "none")
        );
        assert_eq!(
            (editor.level(office), editor.level(public)),
            ("edit", "edit")
        );
        assert_eq!(nobody.level(office), "none");
    }

    #[test]
    fn initials_use_two_letters() {
        let initials = |name| person(name, true, true, &[]).initials();
        assert_eq!(initials("hongtien"), "HO");
        assert_eq!(initials("nguyen.thuan"), "NT");
        assert_eq!(initials("x"), "X");
        assert_eq!(initials("-a"), "A");
    }
    use super::*;
    #[test]
    fn usernames_cannot_change_bind_realm_or_search() {
        for username in [
            "",
            "a@evil.test",
            "LAB\\alice",
            "*)(objectClass=*)",
            "a\0b",
            "a b",
        ] {
            assert!(!valid_username(username));
        }
        for username in ["alice", "office-admin", "a.b_2"] {
            assert!(valid_username(username));
        }
    }

    #[test]
    fn office_groups_file_needs_two_distinct_lowercase_guids() {
        let reader = "0123456789abcdef0123456789abcdef";
        let writer = "fedcba9876543210fedcba9876543210";
        let doc = |version: u8, r: &str, w: &str| {
            format!(r#"{{"version":{version},"reader":"{r}","writer":"{w}"}}"#)
        };
        assert_eq!(
            parse_office_groups(doc(1, reader, writer).as_bytes()),
            Some((reader.to_owned(), writer.to_owned()))
        );
        for bad in [
            doc(2, reader, writer),
            doc(1, reader, reader),
            doc(1, &reader.to_uppercase(), writer),
            doc(1, "0123", writer),
            doc(1, &"0".repeat(32), writer),
            format!(r#"{{"version":1,"reader":"{reader}","writer":"{writer}","extra":1}}"#),
            "not json".to_owned(),
        ] {
            assert_eq!(parse_office_groups(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn passwords_are_quoted_utf16_little_endian() {
        assert_eq!(
            unicode_password("aé").as_slice(),
            [0x22, 0, 0x61, 0, 0xe9, 0, 0x22, 0]
        );
    }

    #[test]
    fn minimum_password_age_is_counted_from_the_last_change() {
        let day = -864_000_000_000;
        let now = Duration::from_secs(1_800_000_000);
        let ticks = |secs: i64| (secs + 11_644_473_600) * 10_000_000;
        let set = |ago: i64| ticks(1_800_000_000 - ago);
        assert_eq!(
            change_wait(set(3600), day, now),
            Duration::from_secs(82_800)
        );
        assert_eq!(change_wait(set(90_000), day, now), Duration::ZERO);
        // No minimum age, or a change that is already due.
        assert_eq!(change_wait(set(0), 0, now), Duration::ZERO);
        assert_eq!(change_wait(0, day, now), Duration::ZERO);
        // Extreme values neither panic nor wrap.
        assert!(change_wait(i64::MAX, i64::MIN, now) > Duration::from_secs(1));
    }

    fn config(member: Option<&str>) -> DirectoryConfig {
        let mut value = serde_json::json!({
            "url": "ldaps://dc.office.example", "realm": "OFFICE.EXAMPLE",
            "base_dn": "DC=office,DC=example", "admin_group_dn": "CN=Admins,DC=office,DC=example",
            "ca_file": "/nonexistent/ca.pem", "reader_dn": "CN=reader,DC=office,DC=example",
            "reader_password_file": "/nonexistent/password"
        });
        if let Some(member) = member {
            value["member_group_dn"] = member.into();
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn the_staff_group_is_optional_and_never_the_administrator_group() {
        assert!(config(None).member_group_dn.is_none());
        let error = |member| {
            AdDirectory::new(config(member))
                .err()
                .expect("the CA file does not exist")
                .to_string()
        };
        for bad in ["", " ", "cn=admins,dc=office,dc=example"] {
            assert!(error(Some(bad)).contains("member_group_dn"), "{bad}");
        }
        for good in [None, Some("CN=Staff,DC=office,DC=example")] {
            assert!(!error(good).contains("member_group_dn"));
        }
    }
}
