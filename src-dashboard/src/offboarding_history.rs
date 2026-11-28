//! Durable evidence for separately executed offboarding service actions.
use crate::offboarding::Plan;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const MAX_ATTEMPTS: usize = 32;
pub(crate) const MAX_BYTES: u64 = 64 * 1024;
pub(crate) const MAX_RECEIPT_BYTES: u64 = 4096;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Service {
    Smb,
    Gitea,
    GiteaBrowser,
}

impl Service {
    pub(crate) fn parse(value: &str) -> Result<Self> {
        match value {
            "smb" => Ok(Self::Smb),
            "gitea" => Ok(Self::Gitea),
            "gitea_browser" => Ok(Self::GiteaBrowser),
            _ => anyhow::bail!("unknown offboarding service"),
        }
    }

    fn mapped(self, plan: &Plan) -> bool {
        match self {
            Self::Smb => plan.smb_sid.is_some(),
            Self::Gitea | Self::GiteaBrowser => plan.gitea.is_some(),
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Step {
    Pending,
    Verified,
    Unknown,
    Refused,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SmbSteps {
    mapping: Step,
    sessions: Step,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct GiteaSteps {
    mapping: Step,
    sign_in: Step,
    api_tokens: Step,
    ssh_keys: Step,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BrowserSteps {
    preflight: Step,
    stopped: Step,
    remembered_logins: Step,
    restarted: Step,
    healthy: Step,
}

impl BrowserSteps {
    fn actions(&self) -> [Step; 4] {
        [
            self.stopped,
            self.remembered_logins,
            self.restarted,
            self.healthy,
        ]
    }

    fn valid(&self) -> bool {
        if self.preflight != Step::Verified {
            return matches!(self.preflight, Step::Pending | Step::Refused)
                && self.actions().iter().all(|step| *step == Step::Pending);
        }
        !self.actions().contains(&Step::Refused)
            && (self.stopped == Step::Verified || self.remembered_logins == Step::Pending)
            && (self.stopped != Step::Pending || self.restarted == Step::Pending)
            && (self.restarted == Step::Verified || self.healthy == Step::Pending)
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "service", rename_all = "snake_case", deny_unknown_fields)]
enum Receipt {
    Smb {
        version: u8,
        sid: String,
        closed_workers: u32,
        steps: SmbSteps,
    },
    Gitea {
        version: u8,
        account_id: i64,
        source_id: i64,
        steps: GiteaSteps,
    },
    GiteaBrowser {
        version: u8,
        account_id: i64,
        source_id: i64,
        remembered_tokens_removed: Option<u64>,
        steps: BrowserSteps,
    },
}

fn valid_steps(mapping: Step, steps: &[Step]) -> bool {
    match mapping {
        Step::Pending | Step::Refused => steps.iter().all(|step| *step == Step::Pending),
        Step::Verified => {
            let mut remaining = steps.iter().skip_while(|step| **step == Step::Verified);
            remaining
                .next()
                .is_none_or(|step| matches!(step, Step::Pending | Step::Unknown))
                && remaining.all(|step| *step == Step::Pending)
        }
        Step::Unknown => false,
    }
}

impl Receipt {
    fn matches(&self, service: Service, plan: &Plan) -> bool {
        match (service, self) {
            (
                Service::Smb,
                Self::Smb {
                    version,
                    sid,
                    closed_workers,
                    steps,
                },
            ) => {
                *version == 1
                    && plan.smb_sid.as_ref() == Some(sid)
                    && valid_steps(steps.mapping, &[steps.sessions])
                    && (*closed_workers == 0
                        || matches!(steps.sessions, Step::Unknown | Step::Verified))
            }
            (
                Service::Gitea,
                Self::Gitea {
                    version,
                    account_id,
                    source_id,
                    steps,
                },
            ) => {
                *version == 1
                    && plan.gitea.as_ref().is_some_and(|account| {
                        account.id == *account_id && account.source_id == *source_id
                    })
                    && valid_steps(
                        steps.mapping,
                        &[steps.sign_in, steps.api_tokens, steps.ssh_keys],
                    )
            }
            (
                Service::GiteaBrowser,
                Self::GiteaBrowser {
                    version,
                    account_id,
                    source_id,
                    remembered_tokens_removed,
                    steps,
                },
            ) => {
                *version == 1
                    && plan.gitea.as_ref().is_some_and(|account| {
                        account.id == *account_id && account.source_id == *source_id
                    })
                    && steps.valid()
                    && (steps.remembered_logins == Step::Verified)
                        == remembered_tokens_removed.is_some()
            }
            _ => false,
        }
    }

    fn state(&self) -> &'static str {
        match self {
            Self::Smb { steps, .. } => state(steps.mapping, &[steps.sessions]),
            Self::Gitea { steps, .. } => state(
                steps.mapping,
                &[steps.sign_in, steps.api_tokens, steps.ssh_keys],
            ),
            Self::GiteaBrowser { steps, .. } => state(steps.preflight, &steps.actions()),
        }
    }
}

fn state(mapping: Step, steps: &[Step]) -> &'static str {
    if mapping == Step::Refused {
        "refused"
    } else if steps.contains(&Step::Unknown) {
        "unknown"
    } else if mapping == Step::Verified && steps.iter().all(|step| *step == Step::Verified) {
        "verified"
    } else {
        "incomplete"
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Submission {
    attempt_id: String,
    result: Receipt,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    id: String,
    service: Service,
    retry_of: Option<String>,
    started_at_ms: u128,
    recorded: Option<Recorded>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Recorded {
    at_ms: u128,
    result: Receipt,
}

impl Attempt {
    fn state(&self) -> &'static str {
        self.recorded
            .as_ref()
            .map_or("unknown", |record| record.result.state())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct History {
    version: u8,
    plan: Plan,
    attempts: Vec<Attempt>,
}

impl History {
    pub(crate) fn new(plan: Plan) -> Self {
        Self {
            version: 1,
            plan,
            attempts: Vec::new(),
        }
    }

    pub(crate) fn validate(&self, operation: &str, guid: &str, username: &str) -> Result<()> {
        anyhow::ensure!(
            self.version == 1
                && self.plan.directory_operation == operation
                && self.plan.directory_guid == guid.to_ascii_lowercase()
                && self.plan.directory_username == username
                && self.plan.valid_targets()
                && self.attempts.len() <= MAX_ATTEMPTS,
            "invalid offboarding history or directory operation binding"
        );
        let mut ids = std::collections::HashSet::new();
        let mut earlier: [Option<&Attempt>; 3] = [None, None, None];
        for attempt in &self.attempts {
            if attempt.service == Service::GiteaBrowser {
                anyhow::ensure!(
                    earlier[1].is_some_and(|entry| entry.state() == "verified"),
                    "browser sign-out requires verified Gitea credential revocation"
                );
            }
            let previous = &mut earlier[match attempt.service {
                Service::Smb => 0,
                Service::Gitea => 1,
                Service::GiteaBrowser => 2,
            }];
            anyhow::ensure!(
                crate::operations::valid_id(&attempt.id)
                    && ids.insert(&attempt.id)
                    && attempt.service.mapped(&self.plan)
                    && attempt.retry_of.as_deref() == previous.map(|entry| entry.id.as_str())
                    && previous.is_none_or(|entry| entry.state() != "verified")
                    && attempt
                        .recorded
                        .as_ref()
                        .is_none_or(|record| record.result.matches(attempt.service, &self.plan)),
                "invalid offboarding attempt"
            );
            *previous = Some(attempt);
        }
        Ok(())
    }

    fn latest(&self, service: Service) -> Option<&Attempt> {
        self.attempts
            .iter()
            .rev()
            .find(|attempt| attempt.service == service)
    }

    pub(crate) fn begin(
        &mut self,
        service: Service,
        id: String,
        retry: Option<&str>,
        at_ms: u128,
    ) -> Result<()> {
        anyhow::ensure!(
            self.attempts.len() < MAX_ATTEMPTS,
            "offboarding attempt capacity reached"
        );
        anyhow::ensure!(
            service.mapped(&self.plan),
            "offboarding service has no approved mapping"
        );
        if service == Service::GiteaBrowser {
            anyhow::ensure!(
                self.latest(Service::Gitea)
                    .is_some_and(|entry| entry.state() == "verified"),
                "browser sign-out requires verified Gitea credential revocation"
            );
        }
        let previous = self.latest(service);
        anyhow::ensure!(
            previous.is_none_or(|entry| entry.state() != "verified"),
            "offboarding service is already verified"
        );
        anyhow::ensure!(
            retry == previous.map(|entry| entry.id.as_str()),
            "retry requires the latest attempt ID after reconciling its result"
        );
        self.attempts.push(Attempt {
            id,
            service,
            retry_of: retry.map(str::to_owned),
            started_at_ms: at_ms,
            recorded: None,
        });
        Ok(())
    }

    pub(crate) fn record(&mut self, submission: Submission, at_ms: u128) -> Result<bool> {
        let index = self
            .attempts
            .iter()
            .position(|attempt| attempt.id == submission.attempt_id)
            .context("unknown offboarding attempt ID")?;
        let attempt = &self.attempts[index];
        anyhow::ensure!(
            Some(attempt.id.as_str())
                == self.latest(attempt.service).map(|entry| entry.id.as_str()),
            "offboarding result belongs to a superseded attempt"
        );
        anyhow::ensure!(
            submission.result.matches(attempt.service, &self.plan),
            "offboarding result does not match the service target or step order"
        );
        if let Some(record) = &attempt.recorded {
            anyhow::ensure!(
                record.result == submission.result,
                "offboarding result already recorded"
            );
            return Ok(false);
        }
        self.attempts[index].recorded = Some(Recorded {
            at_ms,
            result: submission.result,
        });
        Ok(true)
    }

    pub(crate) fn report(&self) -> serde_json::Value {
        let current = |service| {
            if let Some(attempt) = self.latest(service) {
                serde_json::json!({"state": attempt.state(), "attempt_id": attempt.id})
            } else {
                serde_json::json!({"state": if service.mapped(&self.plan) { "pending" } else { "unmapped" }})
            }
        };
        serde_json::json!({
            "version": 1,
            "plan": self.plan.report(),
            "smb": current(Service::Smb),
            "gitea": current(Service::Gitea),
            "gitea_browser": current(Service::GiteaBrowser),
            "attempts": self.attempts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn submission(attempt_id: &str, ssh_keys: &str) -> Submission {
        serde_json::from_value(json!({
            "attempt_id": attempt_id,
            "result": {"version": 1, "service": "gitea", "account_id": 17, "source_id": 2,
                "steps": {"mapping": "verified", "sign_in": "verified",
                    "api_tokens": "verified", "ssh_keys": ssh_keys}}
        }))
        .unwrap()
    }

    #[test]
    fn keeps_independent_service_results_and_requires_explicit_retry_after_interruption() {
        let operation = "ab".repeat(32);
        let guid = "cd".repeat(16);
        let gitea = "01".repeat(32);
        let smb = "02".repeat(32);
        let retry = "03".repeat(32);
        let mut history = History::new(Plan {
            directory_operation: operation.clone(),
            directory_guid: guid.clone(),
            directory_username: "office".into(),
            smb_sid: Some("S-1-5-21-1-2-3-1000".into()),
            gitea: Some(crate::offboarding::Gitea {
                id: 17,
                username: "legacy".into(),
                source_id: 2,
            }),
        });
        history
            .begin(Service::Gitea, gitea.clone(), None, 1)
            .unwrap();
        assert!(history
            .begin(Service::GiteaBrowser, "05".repeat(32), None, 1)
            .is_err());
        history.begin(Service::Smb, smb.clone(), None, 2).unwrap();
        history.record(submission(&gitea, "unknown"), 3).unwrap();
        let mut history: History =
            serde_json::from_slice(&serde_json::to_vec(&history).unwrap()).unwrap();
        history.validate(&operation, &guid, "office").unwrap();
        assert!(history.validate(&operation, &guid, "renamed").is_err());
        let report = history.report();
        assert_eq!(report["smb"]["state"], "unknown");
        assert_eq!(report["gitea"]["state"], "unknown");
        assert_eq!(
            report["attempts"][0]["recorded"]["result"]["steps"]["api_tokens"],
            "verified"
        );
        assert!(history.record(submission(&smb, "verified"), 4).is_err());
        assert!(!history.record(submission(&gitea, "unknown"), 4).unwrap());
        assert!(history.record(submission(&gitea, "verified"), 4).is_err());
        assert!(history
            .begin(Service::Gitea, retry.clone(), None, 4)
            .is_err());
        history
            .begin(Service::Gitea, retry.clone(), Some(&gitea), 4)
            .unwrap();
        assert!(history.record(submission(&gitea, "verified"), 5).is_err());
        history.record(submission(&retry, "verified"), 5).unwrap();
        assert!(history
            .begin(Service::Gitea, "04".repeat(32), Some(&retry), 6)
            .is_err());
        assert_eq!(history.report()["gitea"]["state"], "verified");
        assert_eq!(history.report()["smb"]["state"], "unknown");
        let browser = "05".repeat(32);
        history
            .begin(Service::GiteaBrowser, browser.clone(), None, 6)
            .unwrap();
        let receipt = serde_json::from_value(json!({
            "attempt_id": browser,
            "result": {"version": 1, "service": "gitea_browser", "account_id": 17, "source_id": 2,
                "remembered_tokens_removed": null,
                "steps": {"preflight": "verified", "stopped": "verified",
                    "remembered_logins": "unknown", "restarted": "verified", "healthy": "verified"}}
        }))
        .unwrap();
        history.record(receipt, 7).unwrap();
        history.validate(&operation, &guid, "office").unwrap();
        assert_eq!(history.report()["gitea_browser"]["state"], "unknown");
        assert_eq!(history.report()["gitea"]["state"], "verified");
    }
}
