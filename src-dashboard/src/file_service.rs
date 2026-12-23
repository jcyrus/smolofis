//! How people reach the office file service: its address, the domain their
//! user name needs, and the shared folders. `smolofis-admin office-files
//! render` (run on every start of the member) writes these to a root-owned,
//! world-readable file next to the rest of the member's configuration.
use serde::Deserialize;

const CONNECTION: &str = "/etc/smolofis/office-files/connection.json";

pub struct Connection {
    /// The directory's short (NetBIOS) domain name, such as SMOLOFIS.
    pub domain: String,
    pub address: std::net::Ipv4Addr,
    pub shares: Vec<Share>,
}

pub struct Share {
    pub name: String,
    /// Members can open the folder and read it.
    pub read_group: Option<String>,
    /// Members can open the folder, read it and change it.
    pub write_group: Option<String>,
    /// Anyone on an allowed network reads it without signing in, and every
    /// directory account reads it after signing in.
    pub guest_read: bool,
}

/// Who opens a shared folder, for the Shared folders page.
pub struct FolderAccess<'a> {
    pub share: &'a Share,
    /// Enabled people who can edit, by name; `None` when the directory could
    /// not be read, so the page names the group instead of guessing.
    pub editors: Option<Vec<&'a str>>,
    /// Enabled people who can view but not edit.
    pub viewers: Option<Vec<&'a str>>,
}

impl Connection {
    /// The user name people type when a file share asks them to sign in.
    /// A bare name fails: macOS then sends the domain ".", which Samba and
    /// the directory both treat as "a local account on this server".
    pub fn user_name(&self, account: &str) -> String {
        format!("{}\\{}", self.domain, account)
    }

    pub fn windows_address(&self, share: &Share) -> String {
        format!("\\\\{}\\{}", self.address, share.name)
    }

    pub fn mac_address(&self, share: &Share) -> String {
        format!("smb://{}/{}", self.address, share.name)
    }

    /// Each share with the enabled people who edit or view it.
    pub fn folders<'a>(
        &'a self,
        inventory: Option<&'a crate::directory::Inventory>,
    ) -> Vec<FolderAccess<'a>> {
        let people: Option<Vec<&crate::directory::Account>> = inventory.map(|inventory| {
            let mut people: Vec<_> = inventory
                .people()
                .into_iter()
                .filter(|account| account.enabled)
                .collect();
            people.sort_by(|a, b| a.name.cmp(&b.name));
            people
        });
        let in_group = |account: &crate::directory::Account, group: &Option<String>| {
            group
                .as_ref()
                .is_some_and(|group| account.memberships.contains(group))
        };
        self.shares
            .iter()
            .map(|share| FolderAccess {
                share,
                editors: people.as_ref().map(|people| {
                    people
                        .iter()
                        .filter(|account| in_group(account, &share.write_group))
                        .map(|account| account.name.as_str())
                        .collect()
                }),
                viewers: people.as_ref().map(|people| {
                    people
                        .iter()
                        .filter(|account| {
                            in_group(account, &share.read_group)
                                && !in_group(account, &share.write_group)
                        })
                        .map(|account| account.name.as_str())
                        .collect()
                }),
            })
            .collect()
    }
}

/// The connection details, or `None` when the member is not configured or
/// the file is not trustworthy.
pub fn connection() -> Option<Connection> {
    let path = std::path::Path::new(CONNECTION);
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            // Usually a folder the console's user cannot enter.
            tracing::warn!(path = CONNECTION, %error, "cannot read the office file service connection details");
            return None;
        }
        Ok(_) => {}
    }
    let parsed = crate::enrollment::read_configuration(path)
        .ok()
        .and_then(|bytes| parse(&bytes));
    if parsed.is_none() {
        // People then falls back to generic sign-in text; say why.
        tracing::warn!(
            path = CONNECTION,
            "office file service connection details are untrusted or invalid"
        );
    }
    parsed
}

fn parse(bytes: &[u8]) -> Option<Connection> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Raw {
        version: u8,
        domain: String,
        address: std::net::Ipv4Addr,
        shares: Vec<RawShare>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawShare {
        name: String,
        read_group: Option<String>,
        write_group: Option<String>,
        guest_read: bool,
    }
    // The same rules office_files.py applies before it renders the file.
    let domain_ok = |name: &str| {
        (1..=15).contains(&name.len())
            && name.as_bytes()[0].is_ascii_uppercase()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-')
    };
    let share_ok = |name: &str| {
        (1..=32).contains(&name.len())
            && name.as_bytes()[0].is_ascii_alphabetic()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    };
    let group_ok = |name: &Option<String>| {
        name.as_deref().is_none_or(|name| {
            (1..=64).contains(&name.len())
                && name.as_bytes()[0].is_ascii_alphanumeric()
                && name.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'.' | b'_' | b'-')
                })
        })
    };
    let raw: Raw = serde_json::from_slice(bytes).ok()?;
    let valid = raw.version == 1
        && domain_ok(&raw.domain)
        && !raw.shares.is_empty()
        && raw.shares.len() <= 32
        && raw.shares.iter().all(|share| {
            share_ok(&share.name) && group_ok(&share.read_group) && group_ok(&share.write_group)
        });
    valid.then(|| Connection {
        domain: raw.domain,
        address: raw.address,
        shares: raw
            .shares
            .into_iter()
            .map(|share| Share {
                name: share.name,
                read_group: share.read_group,
                write_group: share.write_group,
                guest_read: share.guest_read,
            })
            .collect(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample() -> Connection {
        parse(RENDERED.as_bytes()).expect("valid connection")
    }

    const RENDERED: &str = r#"{
  "version": 1,
  "domain": "SMOLOFIS",
  "address": "192.168.1.17",
  "shares": [
    {"name": "Office", "read_group": "Office Viewers", "write_group": "Office Editors", "guest_read": false},
    {"name": "Public", "read_group": null, "write_group": "Public Editors", "guest_read": true}
  ]
}"#;

    #[test]
    fn rendered_connection_gives_user_names_and_both_addresses() {
        let connection = parse(RENDERED.as_bytes()).expect("valid connection");
        assert_eq!(connection.user_name("hongtien"), "SMOLOFIS\\hongtien");
        let public = &connection.shares[1];
        assert_eq!(
            connection.windows_address(public),
            "\\\\192.168.1.17\\Public"
        );
        assert_eq!(connection.mac_address(public), "smb://192.168.1.17/Public");
        assert_eq!(connection.shares[0].name, "Office");
        assert!(public.guest_read && public.read_group.is_none());
        assert_eq!(public.write_group.as_deref(), Some("Public Editors"));
    }

    #[test]
    fn unexpected_values_are_refused() {
        for bad in [
            RENDERED.replace("\"version\": 1", "\"version\": 2"),
            RENDERED.replace("\"SMOLOFIS\"", "\"smolofis\""),
            RENDERED.replace("\"SMOLOFIS\"", "\"SMOLOFIS\\\\EVIL\""),
            RENDERED.replace("192.168.1.17", "files.example"),
            RENDERED.replace("\"Public\"", "\"Pub/lic\""),
            RENDERED.replace("\"Office Editors\"", "\"<b>Editors</b>\""),
            RENDERED.replace("\"guest_read\": true", "\"guest_read\": true, \"extra\": 1"),
        ] {
            assert!(parse(bad.as_bytes()).is_none(), "accepted {bad}");
        }
        assert!(parse(
            br#"{"version":1,"domain":"SMOLOFIS","address":"192.168.1.17","shares":[]}"#
        )
        .is_none());
    }

    fn account(name: &str, enabled: bool, groups: &[&str]) -> crate::directory::Account {
        crate::directory::Account {
            name: name.into(),
            enabled,
            staff: true,
            managed_guid: None,
            memberships: groups.iter().map(|group| group.to_string()).collect(),
        }
    }

    #[test]
    fn folders_name_enabled_editors_and_viewers() {
        let connection = sample();
        let inventory = crate::directory::Inventory {
            accounts: vec![
                account("nguyenthuan", true, &["Office Editors"]),
                account("cyrus", true, &["Office Editors", "Public Editors"]),
                account("rita", true, &["Office Viewers"]),
                account("both", true, &["Office Viewers", "Office Editors"]),
                account("gone", false, &["Office Editors"]),
            ],
            groups: Vec::new(),
            managed_groups: Vec::new(),
            limited: false,
        };
        let folders = connection.folders(Some(&inventory));
        assert_eq!(folders[0].share.name, "Office");
        assert_eq!(
            folders[0].editors.as_deref(),
            Some(&["both", "cyrus", "nguyenthuan"][..])
        );
        assert_eq!(folders[0].viewers.as_deref(), Some(&["rita"][..]));
        assert_eq!(folders[1].editors.as_deref(), Some(&["cyrus"][..]));
        assert_eq!(folders[1].viewers.as_deref(), Some(&[][..]));
        // Without the directory, names are unknown rather than empty.
        assert!(connection
            .folders(None)
            .iter()
            .all(|folder| folder.editors.is_none()));
    }
}
