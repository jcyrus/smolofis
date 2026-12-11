//! Managed Samba member inventory and restricted transport.
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const SNAPSHOT: &str = "/etc/smolofis/shared-folders.json";

pub(crate) enum Inventory {
    Disconnected,
    Unavailable,
    Ready(Snapshot),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    version: u8,
    server: String,
    observed_at: u64,
    pub(crate) shares: Vec<Share>,
    #[serde(default)]
    pub(crate) revision: Option<String>,
    #[serde(default)]
    pub(crate) approved_groups: Vec<ApprovedGroup>,
    #[serde(default)]
    pub(crate) office: Option<Vec<OfficeAccount>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OfficeAccount {
    pub(crate) name: String,
    pub(crate) direct: bool,
    pub(crate) groups: Vec<String>,
    pub(crate) writable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Share {
    pub(crate) name: String,
    pub(crate) groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Group {
    sid: String,
    pub(crate) name: String,
    pub(crate) access: Access,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Access {
    Read,
    Write,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovedGroup {
    pub(crate) sid: String,
    pub(crate) name: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Action {
    Create,
    SetAccess,
    GrantWrite,
    RevokeWrite,
    Unshare,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    pub(crate) action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) user: Option<String>,
    pub(crate) name: String,
    pub(crate) revision: String,
    pub(crate) read: Vec<String>,
    pub(crate) write: Vec<String>,
}

impl Change {
    pub(crate) fn valid(&self) -> bool {
        if matches!(self.action, Action::GrantWrite | Action::RevokeWrite) {
            return self.name == "office"
                && valid_revision(&self.revision)
                && self.read.is_empty()
                && self.write.is_empty()
                && self.user.as_deref().is_some_and(valid_account);
        }
        let mut seen = HashSet::new();
        self.user.is_none()
            && valid_share_name(&self.name)
            && valid_revision(&self.revision)
            && self.read.len() + self.write.len() <= 16
            && (!matches!(self.action, Action::Unshare)
                || (self.read.is_empty() && self.write.is_empty()))
            && self
                .read
                .iter()
                .chain(&self.write)
                .all(|sid| valid_group_sid(sid) && seen.insert(sid))
    }
}

pub(crate) fn valid_account(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=32).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(b))
}

fn standalone_enabled() -> bool {
    std::env::var("SMOLOFIS_OFFICE_PERMISSIONS").as_deref() == Ok("true")
}

pub(crate) fn enabled() -> bool {
    standalone_enabled() || std::env::var("SMOLOFIS_SHARE_WRITES").as_deref() == Ok("true")
}

pub(crate) fn valid_share_name(name: &str) -> bool {
    identifier(name, 32, b"_-")
        && !name.bytes().any(|byte| byte.is_ascii_uppercase())
        && !matches!(
            name,
            "global" | "homes" | "printers" | "ipc" | "print" | "netlogon" | "sysvol"
        )
}

fn valid_revision(revision: &str) -> bool {
    revision.len() == 64
        && revision
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Share {
    pub(crate) fn access_for(&self, sid: &str) -> &str {
        match self
            .groups
            .iter()
            .find(|group| group.sid == sid)
            .map(|group| &group.access)
        {
            Some(Access::Read) => "read",
            Some(Access::Write) => "write",
            None => "",
        }
    }
}

impl Access {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Read => "Read only",
            Self::Write => "Read and write",
        }
    }
}

fn identifier(name: &str, limit: usize, extra: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= limit
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

fn valid_server(server: &str) -> bool {
    server.parse::<Ipv4Addr>().is_ok()
        || (server.len() <= 253
            && server.split('.').all(|part| {
                identifier(part, 63, b"-")
                    && !part.ends_with('-')
                    && !part.bytes().any(|byte| byte.is_ascii_uppercase())
            }))
}

fn valid_group_sid(sid: &str) -> bool {
    let Some(parts) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    parts.split('-').count() == 4
        && parts.split('-').all(|value| {
            value.bytes().all(|byte| byte.is_ascii_digit()) && value.parse::<u32>().is_ok()
        })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Snapshot {
    fn validate(&self, timestamp: u64) -> bool {
        let mut name_set = HashSet::new();
        let mut approved = HashSet::new();
        self.version == 1
            && self.observed_at > 0
            && self.observed_at <= timestamp.saturating_add(300)
            && valid_server(&self.server)
            && self.revision.as_deref().is_none_or(valid_revision)
            && self.approved_groups.len() <= 64
            && self.approved_groups.iter().all(|group| {
                valid_group_sid(&group.sid)
                    && identifier(&group.name, 64, b"_. -")
                    && approved.insert(group.sid.as_str())
            })
            && self.office.as_ref().is_none_or(|rows| {
                let mut names = HashSet::new();
                self.revision.is_some()
                    && self.shares.is_empty()
                    && rows.len() <= 200
                    && rows.iter().all(|row| {
                        valid_account(&row.name)
                            && names.insert(&row.name)
                            && row.groups.iter().all(|name| valid_account(name))
                    })
            })
            && self.shares.len() <= 64
            && self.shares.iter().all(|share| {
                valid_share_name(&share.name)
                    && name_set.insert(&share.name)
                    && share.groups.len() <= 16
                    && {
                        let mut sid_set = HashSet::new();
                        share.groups.iter().all(|group| {
                            valid_group_sid(&group.sid)
                                && (self.revision.is_none()
                                    || approved.contains(group.sid.as_str()))
                                && sid_set.insert(&group.sid)
                                && identifier(&group.name, 64, b"_. -")
                        })
                    }
            })
    }

    pub(crate) fn windows_address(&self, name: &str) -> String {
        format!(r"\\{}\{}", self.server, name)
    }

    pub(crate) fn mac_address(&self, name: &str) -> String {
        format!("smb://{}/{}", self.server, name)
    }

    pub(crate) fn updated(&self) -> String {
        let label = if self.revision.is_some() {
            "Checked"
        } else {
            "Published"
        };
        let minutes = now().saturating_sub(self.observed_at) / 60;
        match minutes {
            0 => format!("{label} less than a minute ago"),
            1 => format!("{label} 1 minute ago"),
            2..=59 => format!("{label} {minutes} minutes ago"),
            60..=119 => format!("{label} 1 hour ago"),
            120..=1439 => format!("{label} {} hours ago", minutes / 60),
            1440..=2879 => format!("{label} 1 day ago"),
            _ => format!("{label} {} days ago", minutes / 1440),
        }
    }
}

pub(crate) fn inventory() -> Inventory {
    #[cfg(test)]
    if let Some(path) = std::env::var_os("SMOLOFIS_SHARE_BROWSER_FIXTURE") {
        return parse(std::fs::read(path).ok());
    }
    let path = Path::new(SNAPSHOT);
    if std::fs::symlink_metadata(path)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Inventory::Disconnected;
    }
    parse(crate::enrollment::read_configuration(path).ok())
}

fn parse(bytes: Option<Vec<u8>>) -> Inventory {
    let read = bytes.and_then(|bytes| serde_json::from_slice::<Snapshot>(&bytes).ok());
    match read {
        Some(snapshot) if snapshot.validate(now()) => Inventory::Ready(snapshot),
        _ => Inventory::Unavailable,
    }
}

const ENDPOINT: &str = "/etc/smolofis/shared-folders-ssh.json";
const KEY: &str = "/etc/smolofis/shared-folders-ssh-key";
const HOSTS: &str = "/etc/smolofis/shared-folders-known-hosts";

fn remote(request: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Endpoint {
        version: u8,
        address: Ipv4Addr,
    }
    let endpoint_path = Path::new(ENDPOINT);
    let config = crate::enrollment::read_configuration(endpoint_path)?;
    let endpoint: Endpoint = serde_json::from_slice(&config)?;
    anyhow::ensure!(
        endpoint.version == 1 && endpoint.address.is_private(),
        "invalid share member address"
    );
    for path in [ENDPOINT, KEY, HOSTS] {
        crate::enrollment::require_trusted_file(Path::new(path))?;
        let metadata = std::fs::metadata(path)?;
        anyhow::ensure!(
            metadata.permissions().mode() & 0o777 == 0o600 && metadata.len() <= 65536,
            "invalid share transport file"
        );
    }
    let body = serde_json::to_vec(request)?;
    let mut child = Command::new("/usr/bin/timeout")
        .args([
            "--kill-after=1s",
            "30s",
            "/usr/bin/ssh",
            "-4",
            "-T",
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ConnectTimeout=5",
            "-i",
            KEY,
        ])
        .arg(format!("-oUserKnownHostsFile={HOSTS}"))
        .arg(format!("smolofis-shares@{}", endpoint.address))
        .arg("smolofis-share-control")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let write = child.stdin.take().expect("piped stdin").write_all(&body);
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .expect("piped stdout")
        .take(131073)
        .read_to_end(&mut bytes);
    let status = child.wait()?;
    write?;
    read?;
    anyhow::ensure!(
        status.success() && bytes.len() <= 131072,
        "share member response unavailable"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

fn standalone(request: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
    let mut child = Command::new("/usr/bin/timeout")
        .args([
            "--kill-after=1s",
            "30s",
            "/usr/bin/python3",
            "-I",
            "/usr/local/lib/smolofis/standalone.py",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    serde_json::to_writer(child.stdin.take().expect("piped stdin"), request)?;
    let output = child.wait_with_output()?;
    anyhow::ensure!(
        output.status.success(),
        "standalone Office settings unavailable"
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub(crate) fn worker_inventory() -> anyhow::Result<serde_json::Value> {
    let value = if standalone_enabled() {
        let data = standalone(&serde_json::json!({"action":"inventory"}))?;
        anyhow::ensure!(data["accounts"].is_array(), "invalid Office inventory");
        serde_json::json!({"version":1, "server":"localhost", "observed_at":now(),
            "shares":[], "revision":data["revision"], "office":data["accounts"]})
    } else {
        remote(&serde_json::json!({"version": 1, "action": "inventory"}))?
    };
    let snapshot: Snapshot = serde_json::from_value(value.clone())?;
    anyhow::ensure!(
        snapshot.revision.is_some() && snapshot.validate(now()),
        "invalid member inventory"
    );
    Ok(value)
}

pub(crate) async fn live_inventory(actor: String) -> Inventory {
    #[cfg(test)]
    if std::env::var_os("SMOLOFIS_SHARE_BROWSER_FIXTURE").is_some() {
        return inventory();
    }
    let response =
        crate::admin_worker::call(crate::admin_worker::Operation::ShareInventory, actor, None)
            .await;
    parse(
        response
            .ok()
            .and_then(|value| serde_json::to_vec(&value).ok()),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Receipt {
    Applied,
    Restored,
    Busy,
    Refused,
    Stale,
}

pub(crate) fn worker_change(change: &Change) -> anyhow::Result<Receipt> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Response {
        version: u8,
        outcome: Receipt,
    }
    let mut body = serde_json::to_value(change)?;
    body["version"] = 1.into();
    let office = matches!(change.action, Action::GrantWrite | Action::RevokeWrite);
    if standalone_enabled() != office {
        return Ok(Receipt::Refused);
    }
    let value = if office {
        standalone(&body)?
    } else {
        remote(&body)?
    };
    let response: Response = serde_json::from_value(value)?;
    anyhow::ensure!(response.version == 1, "unknown share receipt version");
    Ok(response.outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_inventory_has_safe_addresses_and_unique_group_access() {
        let mut document = serde_json::json!({
            "version": 1, "server": "files.office.internal", "observed_at": 100,
            "shares": [{"name": "team-files", "groups": [{
                "sid": "S-1-5-21-1-2-3-1000", "name": "Engineering", "access": "write"
            }]}]
        });
        let snapshot = read(&document);
        assert!(snapshot.validate(100));
        assert_eq!(
            snapshot.windows_address("team-files"),
            r"\\files.office.internal\team-files"
        );
        assert_eq!(
            snapshot.mac_address("team-files"),
            "smb://files.office.internal/team-files"
        );
        document["server"] = serde_json::json!("files.office.internal/path");
        assert!(!read(&document).validate(100));
        document["server"] = serde_json::json!("files.office.internal");
        let groups = document["shares"][0]["groups"].as_array_mut().unwrap();
        groups.push(groups[0].clone());
        assert!(!read(&document).validate(100));
    }

    fn read(value: &serde_json::Value) -> Snapshot {
        serde_json::from_value(value.clone()).unwrap()
    }
}
