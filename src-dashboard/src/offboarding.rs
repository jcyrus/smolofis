//! Read-only service mapping review for a completed directory disable.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs, os::unix::fs::MetadataExt, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mappings {
    version: u8,
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    directory_guid: String,
    directory_username: String,
    smb_sid: Option<String>,
    gitea: Option<Gitea>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Gitea {
    pub id: i64,
    pub username: String,
    pub source_id: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan {
    pub directory_operation: String,
    pub directory_guid: String,
    pub directory_username: String,
    pub smb_sid: Option<String>,
    pub gitea: Option<Gitea>,
}

impl Plan {
    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "directory_operation": self.directory_operation,
            "directory_guid": self.directory_guid,
            "directory_username": self.directory_username,
            "smb": self.smb_sid.as_ref().map(|sid| serde_json::json!({"state": "mapped", "sid": sid}))
                .unwrap_or_else(|| serde_json::json!({"state": "unmapped"})),
            "gitea": self.gitea.as_ref().map(|target| serde_json::json!({"state": "mapped", "account": target}))
                .unwrap_or_else(|| serde_json::json!({"state": "unmapped"})),
        })
    }

    pub(crate) fn valid_targets(&self) -> bool {
        self.smb_sid.as_deref().is_none_or(valid_sid)
            && self.gitea.as_ref().is_none_or(Gitea::valid)
    }
}

impl Gitea {
    fn valid(&self) -> bool {
        self.id > 0
            && self.source_id > 0
            && crate::directory::valid_username(&self.username)
            && self.username.as_bytes()[0].is_ascii_alphanumeric()
    }
}

fn valid_sid(sid: &str) -> bool {
    let Some(sid) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts: Vec<_> = sid.split('-').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            part.parse::<u32>()
                .is_ok_and(|number| number.to_string() == *part)
        })
        && parts[3].parse::<u32>().is_ok_and(|rid| rid >= 1000)
}

fn parse(bytes: &[u8]) -> Result<Mappings> {
    let mappings: Mappings =
        serde_json::from_slice(bytes).context("invalid offboarding mapping")?;
    anyhow::ensure!(
        mappings.version == 1 && mappings.accounts.len() <= 256,
        "unsupported or oversized offboarding mapping"
    );
    let (mut guids, mut sids, mut gitea_ids, mut gitea_names) = (
        HashSet::new(),
        HashSet::new(),
        HashSet::new(),
        HashSet::new(),
    );
    for account in &mappings.accounts {
        let guid = &account.directory_guid;
        anyhow::ensure!(
            crate::operations::valid_guid(guid)
                && !guid.bytes().any(|byte| byte.is_ascii_uppercase())
                && guids.insert(guid)
                && crate::directory::valid_username(&account.directory_username)
                && (account.smb_sid.is_some() || account.gitea.is_some()),
            "invalid or duplicate directory mapping"
        );
        if let Some(sid) = &account.smb_sid {
            anyhow::ensure!(
                valid_sid(sid) && sids.insert(sid),
                "invalid or duplicate SMB SID"
            );
        }
        if let Some(gitea) = &account.gitea {
            anyhow::ensure!(
                gitea.valid()
                    && gitea_ids.insert(gitea.id)
                    && gitea_names.insert(gitea.username.to_ascii_lowercase()),
                "invalid or duplicate Gitea account mapping"
            );
        }
    }
    Ok(mappings)
}

fn build_plan(
    mappings: &Mappings,
    operation_id: &str,
    directory_guid: &str,
    directory_username: &str,
) -> Result<Plan> {
    let account = mappings
        .accounts
        .iter()
        .find(|entry| entry.directory_guid.eq_ignore_ascii_case(directory_guid));
    anyhow::ensure!(
        account.is_none_or(|entry| entry.directory_username == directory_username),
        "mapped directory username differs from the disable record"
    );
    Ok(Plan {
        directory_operation: operation_id.to_owned(),
        directory_guid: directory_guid.to_ascii_lowercase(),
        directory_username: directory_username.to_owned(),
        smb_sid: account.and_then(|entry| entry.smb_sid.clone()),
        gitea: account.and_then(|entry| entry.gitea.clone()),
    })
}

pub(crate) fn review(operation_id: &str, guid: &str, username: &str) -> Result<Plan> {
    let path = Path::new("/etc/smolofis/offboarding-mappings.json");
    let metadata = fs::symlink_metadata(path).context("read offboarding mappings")?;
    anyhow::ensure!(
        metadata.is_file() && metadata.nlink() == 1 && metadata.mode() & 0o777 == 0o600,
        "offboarding mapping must be a private regular file"
    );
    let mappings = parse(&crate::enrollment::read_configuration(path)?)?;
    build_plan(&mappings, operation_id, guid, username)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn review_uses_the_disable_guid_and_refuses_stale_or_duplicate_mappings() {
        let guid = "ab".repeat(16);
        let other = "cd".repeat(16);
        let account = json!({
            "directory_guid": guid,
            "directory_username": "office",
            "smb_sid": "S-1-5-21-1-2-3-1000",
            "gitea": {"id": 17, "username": "office-legacy", "source_id": 2},
        });
        let config = |accounts| json!({"version": 1, "accounts": accounts}).to_string();
        let mappings = parse(config(vec![account.clone()]).as_bytes()).unwrap();
        let plan = build_plan(&mappings, "operation", &guid, "office")
            .unwrap()
            .report();
        assert_eq!(plan["smb"]["state"], "mapped");
        assert_eq!(plan["gitea"]["account"]["id"], 17);
        assert_eq!(
            build_plan(&mappings, "operation", &other, "office")
                .unwrap()
                .report()["smb"]["state"],
            "unmapped"
        );
        assert!(build_plan(&mappings, "operation", &guid, "renamed").is_err());
        let mut duplicate = account.clone();
        duplicate["directory_guid"] = json!(other);
        assert!(parse(config(vec![account.clone(), duplicate]).as_bytes()).is_err());
        let mut privileged = account;
        privileged["smb_sid"] = json!("S-1-5-21-1-2-3-500");
        assert!(parse(config(vec![privileged]).as_bytes()).is_err());
    }
}
