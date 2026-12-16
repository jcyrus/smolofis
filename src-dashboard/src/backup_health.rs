//! Read the bounded summary from the local sampler, never the private vault files.
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SAMPLE: &str = "/run/smolofis-backup-health/state";
const MAX_AGE: Duration = Duration::from_secs(90);

#[derive(Serialize)]
pub struct Check {
    id: &'static str,
    pub health: &'static str,
    pub label: &'static str,
    pub detail: String,
}

fn check(health: &'static str, label: &'static str, detail: impl Into<String>) -> Check {
    Check {
        id: "backup",
        health,
        label,
        detail: detail.into(),
    }
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum State {
    Disabled,
    Never,
    Running,
    Success,
    Failed,
    Interrupted,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    state: State,
    timer: Option<bool>,
    snapshot: Option<u64>,
    max_age_hours: Option<u64>,
}

pub async fn current() -> Check {
    tokio::task::spawn_blocking(read_sample)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| {
            check(
                "unknown",
                "Unavailable",
                "No recent backup status is available. Check the schedule and local backup report.",
            )
        })
}

fn read_sample() -> Option<Check> {
    let file = std::fs::File::open(SAMPLE).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o640 || meta.len() > 512 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(513).read_to_end(&mut bytes).ok()?;
    interpret(&bytes, meta.modified().ok()?, SystemTime::now())
}

fn interpret(bytes: &[u8], modified: SystemTime, now: SystemTime) -> Option<Check> {
    if bytes.len() > 512 || now.duration_since(modified).ok()? > MAX_AGE {
        return None;
    }
    let sample: Sample = serde_json::from_slice(bytes).ok()?;
    if sample.state == State::Disabled {
        return Some(check(
            "unknown",
            "Not scheduled",
            "No off-host backup schedule is configured.",
        ));
    }
    let timer = sample.timer?;
    let limit = sample.max_age_hours.filter(|h| *h > 0)?;
    let now = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let (stale, age) = match sample.snapshot {
        Some(stamp) => {
            let elapsed = now.checked_sub(stamp)?;
            let stale = elapsed > limit.checked_mul(3600)?;
            let age = format!("{}h {}m", elapsed / 3600, elapsed % 3600 / 60);
            (
                stale,
                format!("Last successful recovery point is {age} old. Age limit is {limit}h."),
            )
        }
        None if sample.state == State::Success => return None,
        None => (
            false,
            "No successful scheduled backup has been recorded.".to_owned(),
        ),
    };
    let (health, label, action) = match sample.state {
        State::Failed => (
            "offline",
            "Failed",
            "Check the failed step in the local backup report.",
        ),
        State::Interrupted => (
            "offline",
            "Interrupted",
            "Check both servers before retrying.",
        ),
        _ if stale => (
            "offline",
            "Overdue",
            "Create and verify a fresh recovery point.",
        ),
        State::Running => ("pending", "Running", "A backup job is in progress."),
        _ if !timer => (
            "offline",
            "Timer stopped",
            "Check the backup timer on the appliance.",
        ),
        State::Never => (
            "pending",
            "Awaiting first run",
            "Check again after the first scheduled run.",
        ),
        State::Success => (
            "online",
            "Verified",
            "The last scheduled job verified both copies.",
        ),
        _ => return None,
    };
    let mut detail = format!("{age} {action}");
    if stale && matches!(sample.state, State::Failed | State::Interrupted) {
        detail.insert_str(0, "Backup overdue. ");
    }
    if !timer && label != "Timer stopped" {
        detail.push_str(" The backup timer is inactive.");
    }
    Some(check(health, label, detail))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample(state: &str, timer: bool, age: u64) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "state": state, "timer": timer,
            "max_age_hours": 24, "snapshot": 200_000 - age
        }))
        .unwrap()
    }

    fn at_now(data: &[u8]) -> Option<Check> {
        let now = UNIX_EPOCH + Duration::from_secs(200_000);
        interpret(data, now, now)
    }

    #[test]
    fn only_recent_verified_points_with_active_timer_are_green() {
        let check = |state, timer, age| at_now(&sample(state, timer, age)).unwrap();
        assert_eq!(check("success", true, 86400).health, "online");
        let stale = check("success", true, 86401);
        assert_eq!((stale.label, stale.health), ("Overdue", "offline"));
        assert!(stale.detail.contains("24h"));
        assert_eq!(check("success", false, 60).label, "Timer stopped");
        assert_eq!(check("running", true, 60).health, "pending");
        for state in ["failed", "interrupted"] {
            assert_eq!(check(state, true, 60).health, "offline");
            assert!(check(state, true, 86401).detail.contains("overdue"));
        }
        assert_eq!(
            at_now(br#"{"state":"disabled"}"#).unwrap().label,
            "Not scheduled"
        );
        assert_eq!(
            at_now(br#"{"state":"never","timer":true,"snapshot":null,"max_age_hours":24}"#)
                .unwrap()
                .label,
            "Awaiting first run"
        );
    }

    #[test]
    fn expired_malformed_or_future_samples_never_claim_success() {
        let now = UNIX_EPOCH + Duration::from_secs(200_000);
        let valid = sample("success", true, 60);
        assert!(interpret(&valid, now - Duration::from_secs(91), now).is_none());
        assert!(interpret(&valid, now + Duration::from_secs(1), now).is_none());
        for invalid in [
            r#"{"state":"success","timer":true,"snapshot":200001,"max_age_hours":1}"#,
            r#"{"state":"success","timer":true,"snapshot":null,"max_age_hours":1}"#,
            r#"{"state":"success","timer":true,"snapshot":100,"max_age_hours":0}"#,
            r#"{"state":"disabled","hint":"private text"}"#,
            r#"{"state":"unavailable"}"#,
            "partial",
        ] {
            assert!(at_now(invalid.as_bytes()).is_none());
        }
    }
}
