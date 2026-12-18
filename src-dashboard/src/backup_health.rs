//! Read the bounded summary from the local sampler, never the private vault files.
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SAMPLE: &str = "/run/smolofis-backup-health/state";
const ALERT_SAMPLE: &str = "/run/smolofis-backup-health/alerts";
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

pub async fn current() -> (Check, Check) {
    let (backup, alerts) = tokio::task::spawn_blocking(|| {
        (
            read_sample(SAMPLE, interpret),
            read_sample(ALERT_SAMPLE, interpret_alert),
        )
    })
    .await
    .unwrap_or_default();
    (
        backup.unwrap_or_else(|| {
            check(
                "unknown",
                "Unavailable",
                "No recent backup status is available. Check the schedule and local backup report.",
            )
        }),
        alerts.unwrap_or_else(|| {
            alert(
                "unknown",
                "Unavailable",
                "Check the local notification settings and status sampler.",
            )
        }),
    )
}

fn read_sample(
    path: &str,
    parse: fn(&[u8], SystemTime, SystemTime) -> Option<Check>,
) -> Option<Check> {
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o640 || meta.len() > 512 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(513).read_to_end(&mut bytes).ok()?;
    parse(&bytes, meta.modified().ok()?, SystemTime::now())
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

fn alert(health: &'static str, label: &'static str, detail: impl Into<String>) -> Check {
    Check {
        id: "alerts",
        health,
        label,
        detail: detail.into(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AlertSample {
    state: String,
    timer: Option<bool>,
    checked: Option<u64>,
    attempt: Option<u64>,
    accepted: Option<u64>,
}

fn interpret_alert(bytes: &[u8], modified: SystemTime, now: SystemTime) -> Option<Check> {
    if bytes.len() > 512 || now.duration_since(modified).ok()? > MAX_AGE {
        return None;
    }
    let sample: AlertSample = serde_json::from_slice(bytes).ok()?;
    let timer = match sample.state.as_str() {
        "disabled" => {
            return Some(alert(
                "unknown",
                "Not configured",
                "No HTTPS receiver is configured.",
            ))
        }
        "unscheduled" => {
            return Some(alert(
                "unknown",
                "No schedule",
                "Configure a backup schedule to start checking alerts.",
            ))
        }
        "waiting" | "idle" | "idle_failed" | "failed" | "accepted" | "error" => sample.timer?,
        _ => return None,
    };
    let now = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
    if sample.checked.is_some_and(|t| t == 0 || t > now)
        || sample.attempt > sample.checked
        || sample.accepted > sample.attempt
        || sample.attempt == Some(0)
        || sample.accepted == Some(0)
        || (sample.state == "waiting") != sample.checked.is_none()
        || (sample.state == "accepted" && sample.accepted != sample.checked)
        || (sample.state == "failed" && sample.attempt != sample.checked)
        || (sample.state == "idle_failed" && sample.attempt.is_none())
        || (sample.state == "idle" && sample.attempt != sample.accepted)
    {
        return None;
    }
    // A fresh sampler can still be reporting an old five-minute notifier check.
    let stale = sample.checked.is_some_and(|t| now - t > 12 * 60);
    let (health, label, message) = match sample.state.as_str() {
        "failed" => ("offline", "Delivery failed", "The receiver did not confirm the last alert. Check connectivity and receiver settings."),
        "error" => ("offline", "Check failed", "Check the local alert service journal and backup report."),
        _ if !timer => ("offline", "Timer stopped", "The notification timer is inactive. Check the timer on the appliance."),
        _ if stale => ("offline", "Check overdue", "The notifier has missed two checks. Inspect the local alert service."),
        "waiting" => ("pending", "Awaiting check", "The timer is active. No check has run for this configuration yet."),
        "idle_failed" => ("unknown", "Last send failed", "No alert is due now. Check the receiver before the next delivery."),
        "idle" if sample.attempt.is_none() => ("unknown", "No alerts sent", "Checks are running. No scheduled delivery has been attempted."),
        _ => ("online", "Accepted", "The receiver acknowledged the last scheduled alert."),
    };
    let elapsed = |t| match (now - t) / 60 {
        0 => "less than a minute ago".to_owned(),
        mins if mins < 60 => format!("{mins}m ago"),
        mins => format!("{}h {}m ago", mins / 60, mins % 60),
    };
    let mut detail = message.to_owned();
    if let Some(attempt) = sample.attempt.filter(|t| {
        Some(*t) != sample.accepted || matches!(sample.state.as_str(), "failed" | "idle_failed")
    }) {
        detail.push_str(&format!(" Delivery failed {}.", elapsed(attempt)));
    }
    if let Some(accepted) = sample.accepted {
        detail.push_str(&format!(" Last accepted {}.", elapsed(accepted)));
    }
    if !timer && label != "Timer stopped" {
        detail.push_str(" The notification timer is inactive.");
    } else if timer && stale && label != "Check overdue" {
        detail.push_str(" The notification check is overdue.");
    }
    Some(alert(health, label, detail))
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
    fn delivery_is_separate_from_timer_and_check_freshness() {
        let now = UNIX_EPOCH + Duration::from_secs(20_000);
        let parse = |data: serde_json::Value| {
            interpret_alert(&serde_json::to_vec(&data).unwrap(), now, now).unwrap()
        };
        assert_eq!(parse(json!({"state":"disabled"})).label, "Not configured");
        assert_eq!(parse(json!({"state":"unscheduled"})).label, "No schedule");
        assert_eq!(
            parse(json!({"state":"waiting","timer":true})).health,
            "pending"
        );
        let mut data = json!({"state":"idle","timer":true,"checked":20_000});
        assert_eq!(parse(data.clone()).label, "No alerts sent");
        data["attempt"] = json!(19_000);
        data["accepted"] = json!(19_000);
        assert_eq!(parse(data.clone()).label, "Accepted");
        data["timer"] = json!(false);
        assert_eq!(parse(data.clone()).label, "Timer stopped");
        data["timer"] = json!(true);
        data["checked"] = json!(19_200);
        assert_eq!(parse(data.clone()).label, "Check overdue");
        data["state"] = json!("failed");
        data["attempt"] = json!(19_200);
        let failed = parse(data);
        assert_eq!(
            (failed.id, failed.label, failed.health),
            ("alerts", "Delivery failed", "offline")
        );
        assert!(failed.detail.contains("Last accepted 16m ago"));
        assert!(failed.detail.contains("overdue"));
    }

    #[test]
    fn delivery_never_trusts_expired_future_or_inconsistent_data() {
        let now = UNIX_EPOCH + Duration::from_secs(20_000);
        let valid = br#"{"state":"accepted","timer":true,"checked":20000,"attempt":20000,"accepted":20000}"#;
        assert_eq!(interpret_alert(valid, now, now).unwrap().health, "online");
        assert!(interpret_alert(valid, now - Duration::from_secs(91), now).is_none());
        assert!(interpret_alert(valid, now + Duration::from_secs(1), now).is_none());
        for bad in [
            r#"{"state":"accepted","timer":true,"checked":20000}"#,
            r#"{"state":"idle","timer":true,"checked":20001}"#,
            r#"{"state":"failed","timer":true,"checked":20000,"attempt":20000,"accepted":20001}"#,
            r#"{"state":"idle","timer":true,"checked":20000,"url":"private"}"#,
            r#"{"state":"unexpected","timer":true}"#,
        ] {
            assert!(interpret_alert(bad.as_bytes(), now, now).is_none());
        }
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
