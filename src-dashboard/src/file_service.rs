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
        #[serde(rename = "guest_read")]
        _guest_read: bool,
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
            .map(|share| Share { name: share.name })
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
}
