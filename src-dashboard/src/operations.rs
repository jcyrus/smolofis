//! Durable local-root operation execution and conservative interrupted-work recovery.
use anyhow::{Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_BYTES: u64 = 1024 * 1024;
const MAX_OPERATIONS: usize = 256;
const LEGACY_JOURNAL: &str = "journal.json";
const RUNNER_JOURNAL: &str = "runner-restarts.json";
const SMB_JOURNAL: &str = "smb-restarts.json";
const APP_RESTART_JOURNAL: &str = "application-restarts.json";
const OFFICE_JOURNAL: &str = "office-permissions.json";
const JOURNAL_FILES: [&str; 5] = [
    LEGACY_JOURNAL,
    RUNNER_JOURNAL,
    SMB_JOURNAL,
    APP_RESTART_JOURNAL,
    OFFICE_JOURNAL,
];

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Queued,
    Running,
    Succeeded,
    Failed,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    MachineIdentityCheck,
    RunnerRestart,
    SmbRestart,
    GiteaRestart,
    CoolifyRestart,
    DirectoryAccountCreate,
    DirectoryAccountReset,
    DirectoryAccountDisable,
    DirectoryGroupAdd,
    DirectoryGroupRemove,
    SharedFolderCreate,
    SharedFolderAccess,
    OfficeGrantWrite,
    OfficeRevokeWrite,
    SharedFolderUnshare,
}

impl Kind {
    fn journal(self) -> &'static str {
        match self {
            Self::RunnerRestart => RUNNER_JOURNAL,
            Self::SmbRestart => SMB_JOURNAL,
            Self::GiteaRestart | Self::CoolifyRestart => APP_RESTART_JOURNAL,
            Self::OfficeGrantWrite | Self::OfficeRevokeWrite => OFFICE_JOURNAL,
            _ => LEGACY_JOURNAL,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    IdentityVerified,
    IdentityUnavailable,
    IdentityMismatch,
    AccountCreated,
    AccountAlreadyExists,
    AccountRejected,
    PasswordReset,
    AccountDisabled,
    GroupMemberAdded,
    GroupMemberRemoved,
    AccountProtected,
    ShareApplied,
    ShareStale,
    ShareRefused,
    ShareRestored,
    ShareBusy,
    RunnerRestarted,
    RunnerUnavailable,
    RunnerMaintenanceBusy,
    SmbRestarted,
    SmbUnavailable,
    SmbMaintenanceBusy,
    ApplicationRestarted,
    ApplicationUnavailable,
    ApplicationMaintenanceBusy,
    Interrupted,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Transition {
    phase: Phase,
    timestamp_ms: u128,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    id: String,
    kind: Kind,
    actor_uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    actor_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requester_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<crate::admin_worker::GroupInput>,
    transitions: Vec<Transition>,
    outcome: Option<Outcome>,
}

impl Operation {
    fn phase(&self) -> Phase {
        self.transitions.last().expect("validated operation").phase
    }

    fn disabled_target(&self) -> Option<(&str, &str)> {
        if self.kind != Kind::DirectoryAccountDisable
            || self.outcome != Some(Outcome::AccountDisabled)
        {
            return None;
        }
        Some((self.target_guid.as_deref()?, self.target.as_deref()?))
    }

    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            valid_id(&self.id) && self.actor_uid == 0,
            "invalid operation identity or actor"
        );
        anyhow::ensure!(
            match (&self.actor_guid, self.requester_uid) {
                (None, None) => true,
                (Some(guid), Some(uid)) => valid_guid(guid) && uid != 0,
                _ => false,
            },
            "invalid directory administrator attribution"
        );
        let phases: Vec<_> = self.transitions.iter().map(|entry| entry.phase).collect();
        anyhow::ensure!(
            matches!(
                phases.as_slice(),
                [Phase::Queued]
                    | [Phase::Queued, Phase::Running]
                    | [Phase::Queued, Phase::Unknown]
                    | [
                        Phase::Queued,
                        Phase::Running,
                        Phase::Succeeded | Phase::Failed | Phase::Unknown
                    ]
            ),
            "invalid operation transition sequence"
        );
        anyhow::ensure!(
            match self.kind {
                Kind::DirectoryGroupAdd | Kind::DirectoryGroupRemove => self
                    .group
                    .as_ref()
                    .is_some_and(crate::admin_worker::GroupInput::valid),
                _ => self.group.is_none(),
            },
            "invalid group operation target"
        );
        anyhow::ensure!(
            match self.kind {
                Kind::MachineIdentityCheck => self.target.is_none() && self.target_guid.is_none(),
                Kind::RunnerRestart
                | Kind::SmbRestart
                | Kind::GiteaRestart
                | Kind::CoolifyRestart => {
                    self.actor_guid.is_some()
                        && self.target_guid.is_none()
                        && self.target.as_deref()
                            == Some(match self.kind {
                                Kind::RunnerRestart => RUNNER_RESTART.target,
                                Kind::SmbRestart => SMB_RESTART.target,
                                Kind::GiteaRestart => GITEA_RESTART.target,
                                _ => COOLIFY_RESTART.target,
                            })
                }
                Kind::OfficeGrantWrite | Kind::OfficeRevokeWrite =>
                    self.actor_guid.is_some()
                        && self.target_guid.is_none()
                        && self
                            .target
                            .as_deref()
                            .is_some_and(crate::shares::valid_account),
                Kind::SharedFolderCreate | Kind::SharedFolderAccess | Kind::SharedFolderUnshare =>
                    self.actor_guid.is_some()
                        && self.target_guid.is_none()
                        && self
                            .target
                            .as_deref()
                            .is_some_and(crate::shares::valid_share_name),
                Kind::DirectoryAccountCreate
                | Kind::DirectoryAccountReset
                | Kind::DirectoryAccountDisable
                | Kind::DirectoryGroupAdd
                | Kind::DirectoryGroupRemove =>
                    self.actor_guid.is_some()
                        && match self.kind {
                            Kind::DirectoryAccountReset
                            | Kind::DirectoryAccountDisable
                            | Kind::DirectoryGroupAdd
                            | Kind::DirectoryGroupRemove =>
                                self.target_guid.as_deref().is_some_and(valid_guid),
                            _ => self.target_guid.is_none(),
                        }
                        && self
                            .target
                            .as_deref()
                            .is_some_and(crate::directory::valid_username),
            },
            "invalid operation target"
        );
        anyhow::ensure!(
            matches!(
                (self.kind, self.phase(), self.outcome),
                (_, Phase::Queued | Phase::Running, None)
                    | (
                        Kind::MachineIdentityCheck,
                        Phase::Succeeded,
                        Some(Outcome::IdentityVerified)
                    )
                    | (
                        Kind::MachineIdentityCheck,
                        Phase::Failed,
                        Some(Outcome::IdentityUnavailable | Outcome::IdentityMismatch)
                    )
                    | (
                        Kind::RunnerRestart,
                        Phase::Succeeded,
                        Some(Outcome::RunnerRestarted)
                    )
                    | (
                        Kind::RunnerRestart,
                        Phase::Failed,
                        Some(Outcome::RunnerUnavailable | Outcome::RunnerMaintenanceBusy)
                    )
                    | (
                        Kind::SmbRestart,
                        Phase::Succeeded,
                        Some(Outcome::SmbRestarted)
                    )
                    | (
                        Kind::SmbRestart,
                        Phase::Failed,
                        Some(Outcome::SmbUnavailable | Outcome::SmbMaintenanceBusy)
                    )
                    | (
                        Kind::GiteaRestart | Kind::CoolifyRestart,
                        Phase::Succeeded,
                        Some(Outcome::ApplicationRestarted)
                    )
                    | (
                        Kind::GiteaRestart | Kind::CoolifyRestart,
                        Phase::Failed,
                        Some(Outcome::ApplicationUnavailable | Outcome::ApplicationMaintenanceBusy)
                    )
                    | (
                        Kind::DirectoryAccountCreate,
                        Phase::Succeeded,
                        Some(Outcome::AccountCreated)
                    )
                    | (
                        Kind::DirectoryAccountCreate,
                        Phase::Failed,
                        Some(Outcome::AccountAlreadyExists | Outcome::AccountRejected)
                    )
                    | (
                        Kind::DirectoryAccountReset,
                        Phase::Succeeded,
                        Some(Outcome::PasswordReset)
                    )
                    | (
                        Kind::DirectoryAccountReset,
                        Phase::Failed,
                        Some(Outcome::AccountRejected | Outcome::AccountProtected)
                    )
                    | (
                        Kind::DirectoryAccountDisable,
                        Phase::Succeeded,
                        Some(Outcome::AccountDisabled)
                    )
                    | (
                        Kind::DirectoryAccountDisable,
                        Phase::Failed,
                        Some(Outcome::AccountProtected | Outcome::AccountRejected)
                    )
                    | (
                        Kind::DirectoryGroupAdd,
                        Phase::Succeeded,
                        Some(Outcome::GroupMemberAdded)
                    )
                    | (
                        Kind::DirectoryGroupRemove,
                        Phase::Succeeded,
                        Some(Outcome::GroupMemberRemoved)
                    )
                    | (
                        Kind::DirectoryGroupAdd | Kind::DirectoryGroupRemove,
                        Phase::Failed,
                        Some(Outcome::AccountProtected | Outcome::AccountRejected)
                    )
                    | (
                        Kind::SharedFolderCreate
                            | Kind::OfficeGrantWrite
                            | Kind::OfficeRevokeWrite
                            | Kind::SharedFolderAccess
                            | Kind::SharedFolderUnshare,
                        Phase::Succeeded,
                        Some(Outcome::ShareApplied)
                    )
                    | (
                        Kind::SharedFolderCreate
                            | Kind::OfficeGrantWrite
                            | Kind::OfficeRevokeWrite
                            | Kind::SharedFolderAccess
                            | Kind::SharedFolderUnshare,
                        Phase::Failed,
                        Some(Outcome::ShareStale | Outcome::ShareRefused)
                    )
                    | (
                        Kind::OfficeGrantWrite | Kind::OfficeRevokeWrite,
                        Phase::Failed,
                        Some(Outcome::ShareRestored | Outcome::ShareBusy)
                    )
                    | (_, Phase::Unknown, Some(Outcome::Interrupted))
            ),
            "inconsistent operation outcome"
        );
        Ok(())
    }

    fn transition(&mut self, phase: Phase, outcome: Option<Outcome>) -> Result<()> {
        let mut next = self.clone();
        next.transitions.push(Transition {
            phase,
            timestamp_ms: timestamp()?,
        });
        next.outcome = outcome;
        next.validate()?;
        *self = next;
        Ok(())
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u8,
    machine_id_digest: String,
    operations: Vec<Operation>,
}

impl Journal {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.version == 1
                && valid_id(&self.machine_id_digest)
                && self.operations.len() <= MAX_OPERATIONS * JOURNAL_FILES.len(),
            "unsupported or oversized operation journal"
        );
        let mut ids = std::collections::HashSet::new();
        for operation in &self.operations {
            operation.validate()?;
            anyhow::ensure!(
                ids.insert(operation.id.to_ascii_lowercase()),
                "duplicate operation ID"
            );
        }
        Ok(())
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn valid_guid(guid: &str) -> bool {
    guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit()) && guid != "0".repeat(32)
}

pub(crate) fn confirmed_disabled_identity(
    result: &serde_json::Value,
) -> Option<crate::directory::Identity> {
    let operation = Operation::deserialize(result).ok()?;
    operation.validate().ok()?;
    let (guid, _) = operation.disabled_target()?;
    crate::directory::Identity::from_guid(guid)
}

fn timestamp() -> Result<u128> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
}

fn random_id() -> Result<String> {
    let mut bytes = [0; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn protected_file(path: &Path, uid: u32) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    anyhow::ensure!(
        metadata.is_file()
            && metadata.uid() == uid
            && metadata.nlink() == 1
            && metadata.mode() & 0o777 == 0o600,
        "unsafe operation journal file"
    );
    Ok(metadata)
}

fn write_protected_file(base: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let temporary = base.join(format!(".journal-{}", random_id()?));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, base.join(name))?;
        File::open(base)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

struct Store {
    base: PathBuf,
    _lock: File,
    journal: Journal,
}

impl Store {
    fn open(base: &Path) -> Result<Self> {
        crate::enrollment::require_trusted_directory(base)?;
        let store = Self::open_checked(base, 0)?;
        anyhow::ensure!(
            store.journal.machine_id_digest == crate::enrollment::machine_id_digest()?,
            "operation journal belongs to a different appliance"
        );
        Ok(store)
    }

    // Production checks the complete ancestor chain before this helper. Tests
    // exercise descriptor/transition behavior in a caller-owned private fixture.
    fn open_checked(base: &Path, uid: u32) -> Result<Self> {
        let metadata = fs::symlink_metadata(base)?;
        anyhow::ensure!(
            metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o777 == 0o700,
            "operation directory requires owner-only access"
        );
        let path = base.join("journal.lock");
        let metadata = protected_file(&path, uid)?;
        let lock = OpenOptions::new().read(true).write(true).open(&path)?;
        let opened = lock.metadata()?;
        anyhow::ensure!(
            metadata.ino() == opened.ino() && metadata.dev() == opened.dev(),
            "operation lock changed while opening"
        );
        lock.try_lock()
            .map_err(|_| anyhow::anyhow!("another operation or recovery is active"))?;
        let mut journal = Self::read_journal(base, LEGACY_JOURNAL, uid)?;
        anyhow::ensure!(
            journal
                .operations
                .iter()
                .all(|operation| operation.kind.journal() == LEGACY_JOURNAL),
            "service restart in the legacy journal"
        );
        for name in JOURNAL_FILES.into_iter().skip(1) {
            match Self::read_journal(base, name, uid) {
                Ok(restarts) => {
                    anyhow::ensure!(
                        restarts.machine_id_digest == journal.machine_id_digest
                            && restarts
                                .operations
                                .iter()
                                .all(|op| op.kind.journal() == name),
                        "invalid service restart journal scope"
                    );
                    journal.operations.extend(restarts.operations);
                    journal.validate()?;
                }
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Self {
            base: base.to_owned(),
            _lock: lock,
            journal,
        })
    }

    fn read_journal(base: &Path, name: &str, uid: u32) -> Result<Journal> {
        let path = base.join(name);
        let metadata = protected_file(&path, uid)?;
        anyhow::ensure!(
            metadata.len() <= MAX_BYTES,
            "operation journal exceeds capacity"
        );
        let file = File::open(&path)?;
        let opened = file.metadata()?;
        anyhow::ensure!(
            metadata.ino() == opened.ino() && metadata.dev() == opened.dev(),
            "operation journal changed while opening"
        );
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        anyhow::ensure!(
            bytes.len() as u64 <= MAX_BYTES,
            "operation journal exceeds capacity"
        );
        let journal: Journal =
            serde_json::from_slice(&bytes).context("invalid operation journal")?;
        journal.validate()?;
        anyhow::ensure!(
            journal.operations.len() <= MAX_OPERATIONS,
            "operation journal exceeds capacity"
        );
        Ok(journal)
    }

    fn save(&self, name: &str) -> Result<()> {
        self.journal.validate()?;
        // Keep each restart kind in its own file for older-slot compatibility.
        let journal = Journal {
            version: self.journal.version,
            machine_id_digest: self.journal.machine_id_digest.clone(),
            operations: self
                .journal
                .operations
                .iter()
                .filter(|operation| operation.kind.journal() == name)
                .cloned()
                .collect(),
        };
        let bytes = serde_json::to_vec_pretty(&journal)?;
        anyhow::ensure!(
            bytes.len() as u64 <= MAX_BYTES,
            "operation journal exceeds capacity"
        );
        write_protected_file(&self.base, name, &bytes)
            .context("journal commit uncertain; inspect operation status before retrying")
    }

    fn ordered_journal(mut self) -> Journal {
        let mut remaining = std::mem::take(&mut self.journal.operations);
        for name in JOURNAL_FILES {
            let (entries, rest) = remaining
                .into_iter()
                .partition(|op| op.kind.journal() == name);
            self.journal.operations =
                merge_operation_order(std::mem::take(&mut self.journal.operations), entries);
            remaining = rest;
        }
        self.journal
    }

    #[cfg(test)]
    fn enqueue(&mut self) -> Result<String> {
        self.enqueue_as(None, Kind::MachineIdentityCheck, None, None, None)
    }

    fn enqueue_as(
        &mut self,
        actor: Option<(&str, u32)>,
        kind: Kind,
        target: Option<&str>,
        target_guid: Option<&str>,
        group: Option<crate::admin_worker::GroupInput>,
    ) -> Result<String> {
        if let Some((guid, uid)) = actor {
            anyhow::ensure!(valid_guid(guid) && uid != 0, "invalid directory actor");
        }
        anyhow::ensure!(
            self.journal
                .operations
                .iter()
                .filter(|operation| operation.kind.journal() == kind.journal())
                .count()
                < MAX_OPERATIONS,
            "operation journal capacity reached"
        );
        anyhow::ensure!(
            !self
                .journal
                .operations
                .iter()
                .any(|operation| matches!(operation.phase(), Phase::Queued | Phase::Running)),
            "unfinished operation requires recovery"
        );
        let id = random_id()?;
        self.journal.operations.push(Operation {
            id: id.clone(),
            kind,
            actor_uid: 0,
            actor_guid: actor.map(|(guid, _)| guid.to_ascii_lowercase()),
            requester_uid: actor.map(|(_, uid)| uid),
            target: target.map(str::to_owned),
            target_guid: target_guid.map(str::to_ascii_lowercase),
            group,
            transitions: vec![Transition {
                phase: Phase::Queued,
                timestamp_ms: timestamp()?,
            }],
            outcome: None,
        });
        self.save(kind.journal())
            .with_context(|| format!("Operation {id}"))?;
        Ok(id)
    }

    fn advance(&mut self, id: &str, phase: Phase, outcome: Option<Outcome>) -> Result<()> {
        let operation = self
            .journal
            .operations
            .iter_mut()
            .find(|operation| operation.id.eq_ignore_ascii_case(id))
            .context("unknown operation ID")?;
        operation.transition(phase, outcome)?;
        let name = operation.kind.journal();
        self.save(name).with_context(|| format!("Operation {id}"))
    }

    fn recover(&mut self) -> Result<usize> {
        let mut recovered = 0;
        let mut changed = std::collections::HashSet::new();
        for operation in &mut self.journal.operations {
            if matches!(operation.phase(), Phase::Queued | Phase::Running) {
                operation.transition(Phase::Unknown, Some(Outcome::Interrupted))?;
                recovered += 1;
                changed.insert(operation.kind.journal());
            }
        }
        for name in JOURNAL_FILES {
            if changed.contains(name) {
                self.save(name)?;
            }
        }
        Ok(recovered)
    }
}

fn merge_operation_order(earlier: Vec<Operation>, later: Vec<Operation>) -> Vec<Operation> {
    let mut result = Vec::with_capacity(earlier.len() + later.len());
    let mut later = later.into_iter().peekable();
    for operation in earlier {
        while later.peek().is_some_and(|next| {
            next.transitions[0].timestamp_ms <= operation.transitions[0].timestamp_ms
        }) {
            result.extend(later.next());
        }
        result.push(operation);
    }
    result.extend(later);
    result
}

fn initialize(base: &Path) -> Result<()> {
    crate::enrollment::require_trusted_directory(base.parent().context("journal needs a parent")?)?;
    match fs::DirBuilder::new().mode(0o700).create(base) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    crate::enrollment::require_trusted_directory(base)?;
    anyhow::ensure!(
        fs::metadata(base)?.mode() & 0o777 == 0o700,
        "operation directory requires mode 0700"
    );
    let lock_path = base.join("journal.lock");
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock_path)
    {
        Ok(file) => file.sync_all()?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    let metadata = protected_file(&lock_path, 0)?;
    let lock = OpenOptions::new().read(true).write(true).open(&lock_path)?;
    anyhow::ensure!(
        lock.metadata()?.ino() == metadata.ino() && lock.metadata()?.dev() == metadata.dev(),
        "operation lock changed"
    );
    lock.try_lock()
        .map_err(|_| anyhow::anyhow!("operation journal busy"))?;
    let path = base.join(LEGACY_JOURNAL);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(mut file) => {
            let journal = Journal {
                version: 1,
                machine_id_digest: crate::enrollment::machine_id_digest()?,
                operations: Vec::new(),
            };
            file.write_all(&serde_json::to_vec(&journal)?)?;
            file.sync_all()?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    File::open(base)?.sync_all()?;
    File::open(base.parent().context("journal needs a parent")?)?.sync_all()?;
    drop(lock);
    let _store = Store::open(base)?;
    Ok(())
}

fn check_identity() -> Outcome {
    let check = || -> Result<bool> {
        let runtime = crate::enrollment::machine_id_digest()?;
        let saved = Path::new("/etc/smolofis/identity/machine-id");
        crate::enrollment::require_trusted_file(saved)?;
        let mut bytes = String::new();
        File::open(saved)?.take(129).read_to_string(&mut bytes)?;
        let id = bytes.trim();
        anyhow::ensure!(
            id.len() == 32
                && id.bytes().all(|byte| byte.is_ascii_hexdigit())
                && id != "0".repeat(32),
            "invalid saved identity"
        );
        use sha2::{Digest, Sha256};
        let digest: String = Sha256::digest(id.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(runtime == digest)
    };
    match check() {
        Ok(true) => Outcome::IdentityVerified,
        Ok(false) => Outcome::IdentityMismatch,
        Err(_) => Outcome::IdentityUnavailable,
    }
}

fn execute(
    base: &Path,
    actor: Option<(&str, u32)>,
    account: Option<(
        crate::admin_worker::Operation,
        &crate::admin_worker::AccountInput,
    )>,
) -> Result<Operation> {
    let mut store = Store::open(base)?;
    use crate::admin_worker::Operation as Action;
    let kind = match account {
        None => Kind::MachineIdentityCheck,
        Some((Action::AccountCreate, _)) => Kind::DirectoryAccountCreate,
        Some((Action::AccountReset, _)) => Kind::DirectoryAccountReset,
        Some((Action::AccountDisable, _)) => Kind::DirectoryAccountDisable,
        Some((Action::GroupAdd, _)) => Kind::DirectoryGroupAdd,
        Some((Action::GroupRemove, _)) => Kind::DirectoryGroupRemove,
        _ => anyhow::bail!("invalid account operation"),
    };
    let id = store.enqueue_as(
        actor,
        kind,
        account.map(|(_, input)| input.username.as_str()),
        account.and_then(|(_, input)| input.guid.as_deref()),
        account.and_then(|(_, input)| input.group.clone()),
    )?;
    store.advance(&id, Phase::Running, None)?;
    let outcome = account.map_or_else(check_identity, |(action, input)| {
        change_directory_account(action, input)
    });
    let phase = match outcome {
        Outcome::IdentityVerified
        | Outcome::AccountCreated
        | Outcome::PasswordReset
        | Outcome::AccountDisabled
        | Outcome::GroupMemberAdded
        | Outcome::GroupMemberRemoved => Phase::Succeeded,
        Outcome::Interrupted => Phase::Unknown,
        _ => Phase::Failed,
    };
    store.advance(&id, phase, Some(outcome))?;
    store
        .journal
        .operations
        .last()
        .cloned()
        .context("operation missing")
}

fn change_directory_account(
    action: crate::admin_worker::Operation,
    account: &crate::admin_worker::AccountInput,
) -> Outcome {
    use crate::admin_worker::Operation as Action;
    use std::process::{Command, Stdio};
    let command = match action {
        Action::AccountCreate => "account-create",
        Action::AccountReset => "account-reset",
        Action::AccountDisable => "account-disable",
        Action::GroupAdd => "group-add",
        Action::GroupRemove => "group-remove",
        _ => return Outcome::Interrupted,
    };
    let execute = || -> Result<Option<i32>> {
        let body = zeroize::Zeroizing::new(serde_json::to_vec(account)?);
        let mut child = Command::new("/usr/bin/timeout")
            .args([
                "--kill-after=1s",
                "10s",
                "/usr/bin/python3",
                "-I",
                "/usr/local/lib/smolofis/directory-bootstrap.py",
                command,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let write = child
            .stdin
            .take()
            .context("missing account request pipe")
            .and_then(|mut stdin| Ok(stdin.write_all(&body)?));
        let status = child.wait()?;
        write?;
        Ok(status.code())
    };
    match execute() {
        Ok(Some(0)) if matches!(action, Action::AccountReset) => Outcome::PasswordReset,
        Ok(Some(0)) if matches!(action, Action::AccountDisable) => Outcome::AccountDisabled,
        Ok(Some(0)) if matches!(action, Action::GroupAdd) => Outcome::GroupMemberAdded,
        Ok(Some(0)) if matches!(action, Action::GroupRemove) => Outcome::GroupMemberRemoved,
        Ok(Some(0)) => Outcome::AccountCreated,
        Ok(Some(5)) if !matches!(action, Action::AccountCreate) => Outcome::AccountProtected,
        Ok(Some(3)) => Outcome::AccountAlreadyExists,
        Ok(Some(4)) => Outcome::AccountRejected,
        _ => Outcome::Interrupted,
    }
}

pub(crate) fn worker_share(
    base: &Path,
    actor: &str,
    uid: u32,
    change: &crate::shares::Change,
) -> Result<serde_json::Value> {
    use crate::shares::{Action, Receipt};
    crate::enrollment::require_root()?;
    anyhow::ensure!(change.valid(), "invalid share change");
    let mut store = Store::open(base)?;
    let kind = match change.action {
        Action::Create => Kind::SharedFolderCreate,
        Action::SetAccess => Kind::SharedFolderAccess,
        Action::GrantWrite => Kind::OfficeGrantWrite,
        Action::RevokeWrite => Kind::OfficeRevokeWrite,
        Action::Unshare => Kind::SharedFolderUnshare,
    };
    let id = store.enqueue_as(
        Some((actor, uid)),
        kind,
        Some(change.user.as_deref().unwrap_or(&change.name)),
        None,
        None,
    )?;
    store.advance(&id, Phase::Running, None)?;
    let (phase, outcome) = match crate::shares::worker_change(change) {
        Ok(Receipt::Applied) => (Phase::Succeeded, Outcome::ShareApplied),
        Ok(Receipt::Busy) => (Phase::Failed, Outcome::ShareBusy),
        Ok(Receipt::Restored) => (Phase::Failed, Outcome::ShareRestored),
        Ok(Receipt::Stale) => (Phase::Failed, Outcome::ShareStale),
        Ok(Receipt::Refused) => (Phase::Failed, Outcome::ShareRefused),
        Err(_) => (Phase::Unknown, Outcome::Interrupted),
    };
    store.advance(&id, phase, Some(outcome))?;
    Ok(serde_json::to_value(
        store
            .journal
            .operations
            .last()
            .context("operation missing")?,
    )?)
}

pub(crate) fn worker_ready(base: &Path) -> Result<()> {
    crate::enrollment::require_root()?;
    let _store = Store::open(base)?;
    Ok(())
}

pub(crate) struct RestartTarget {
    kind: Kind,
    target: &'static str,
    container: &'static str,
    restarted: Outcome,
    unavailable: Outcome,
    maintenance_busy: Outcome,
}

pub(crate) const RUNNER_RESTART: RestartTarget = RestartTarget {
    kind: Kind::RunnerRestart,
    target: "runner",
    container: "smolofis-gitea-runner",
    restarted: Outcome::RunnerRestarted,
    unavailable: Outcome::RunnerUnavailable,
    maintenance_busy: Outcome::RunnerMaintenanceBusy,
};

pub(crate) const SMB_RESTART: RestartTarget = RestartTarget {
    kind: Kind::SmbRestart,
    target: "smb",
    container: "smolofis-standalone-smb",
    restarted: Outcome::SmbRestarted,
    unavailable: Outcome::SmbUnavailable,
    maintenance_busy: Outcome::SmbMaintenanceBusy,
};

pub(crate) const GITEA_RESTART: RestartTarget = RestartTarget {
    kind: Kind::GiteaRestart,
    target: "gitea",
    container: "smolofis-gitea",
    restarted: Outcome::ApplicationRestarted,
    unavailable: Outcome::ApplicationUnavailable,
    maintenance_busy: Outcome::ApplicationMaintenanceBusy,
};

pub(crate) const COOLIFY_RESTART: RestartTarget = RestartTarget {
    kind: Kind::CoolifyRestart,
    target: "coolify",
    container: "smolofis-coolify",
    ..GITEA_RESTART
};

pub(crate) fn worker_restart_service(
    base: &Path,
    actor: &str,
    uid: u32,
    target: &RestartTarget,
) -> Result<serde_json::Value> {
    crate::enrollment::require_root()?;
    let mut store = Store::open(base)?;
    let id = store.enqueue_as(
        Some((actor, uid)),
        target.kind,
        Some(target.target),
        None,
        None,
    )?;
    store.advance(&id, Phase::Running, None)?;
    let outcome = restart_service(
        Path::new("/run/smolofis-gitea-maintenance.lock"),
        target,
        |args| restart_command(target, args),
    );
    let phase = match outcome {
        matched if matched == target.restarted => Phase::Succeeded,
        Outcome::Interrupted => Phase::Unknown,
        _ => Phase::Failed,
    };
    store.advance(&id, phase, Some(outcome))?;
    Ok(serde_json::to_value(
        store
            .journal
            .operations
            .last()
            .context("operation missing")?,
    )?)
}

fn restart_service(
    lock_path: &Path,
    target: &RestartTarget,
    mut command: impl FnMut(&[&str]) -> Option<Vec<u8>>,
) -> Outcome {
    // Hold the same lock as backups, restore and infrastructure start/stop.
    // Never create a second lock if the infrastructure has not initialized it.
    let Ok(lock) = File::open(lock_path) else {
        return target.unavailable;
    };
    if lock.try_lock().is_err() {
        return target.maintenance_busy;
    }
    const STATE: &[&str] = &["container", "inspect", "--format", "{{.State.Status}}"];
    match command(STATE).as_deref() {
        Some(b"running\n" | b"exited\n" | b"created\n") => (),
        _ => return target.unavailable,
    }
    if command(&["container", "restart", "--timeout", "8"]).is_none() {
        return Outcome::Interrupted;
    }
    match command(STATE).as_deref() {
        Some(b"running\n") => target.restarted,
        _ => Outcome::Interrupted,
    }
}

fn restart_command(target: &RestartTarget, args: &[&str]) -> Option<Vec<u8>> {
    let output = std::process::Command::new("/usr/bin/timeout")
        .args([
            "--kill-after=1s",
            "11s",
            "/usr/bin/docker",
            "--host",
            "unix:///var/run/docker.sock",
        ])
        .args(args)
        .arg(target.container)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

pub(crate) fn worker_run(
    base: &Path,
    guid: &str,
    uid: u32,
    account: Option<(
        crate::admin_worker::Operation,
        &crate::admin_worker::AccountInput,
    )>,
) -> Result<serde_json::Value> {
    crate::enrollment::require_root()?;
    Ok(serde_json::to_value(execute(
        base,
        Some((guid, uid)),
        account,
    )?)?)
}

pub(crate) fn worker_read(base: &Path, id: Option<&str>) -> Result<serde_json::Value> {
    crate::enrollment::require_root()?;
    let store = Store::open(base)?;
    match id {
        Some(id) => {
            anyhow::ensure!(valid_id(id), "invalid operation ID");
            let operation = store
                .journal
                .operations
                .iter()
                .find(|operation| operation.id.eq_ignore_ascii_case(id));
            Ok(serde_json::to_value(operation)?)
        }
        None => Ok(serde_json::to_value(store.ordered_journal())?),
    }
}

fn read_offboarding_history(
    base: &Path,
    name: &str,
) -> Result<Option<crate::offboarding_history::History>> {
    use crate::offboarding_history::MAX_BYTES;
    let path = base.join(name);
    let metadata = match protected_file(&path, 0) {
        Ok(metadata) => metadata,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error),
    };
    let file = File::open(path)?;
    let opened = file.metadata()?;
    anyhow::ensure!(
        metadata.ino() == opened.ino() && metadata.dev() == opened.dev(),
        "offboarding history changed while opening"
    );
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "offboarding history exceeds capacity"
    );
    Ok(Some(
        serde_json::from_slice(&bytes).context("invalid offboarding history")?,
    ))
}

fn offboarding_command(action: &str, base: &Path, id: &str, extra: &[String]) -> Result<()> {
    use crate::offboarding_history::{History, Service, Submission, MAX_BYTES, MAX_RECEIPT_BYTES};
    enum Request<'a> {
        Plan,
        Status,
        Begin(Service, Option<&'a str>),
        Record(Submission),
    }
    let request = match (action, extra) {
        ("--operation-offboarding-plan", []) => Request::Plan,
        ("--operation-offboarding-status", []) => Request::Status,
        ("--operation-offboarding-begin", [service, retry @ ..]) if retry.len() <= 1 => {
            Request::Begin(Service::parse(service)?, retry.first().map(String::as_str))
        }
        ("--operation-offboarding-record", []) => {
            let mut bytes = Vec::new();
            std::io::stdin()
                .take(MAX_RECEIPT_BYTES + 1)
                .read_to_end(&mut bytes)?;
            anyhow::ensure!(
                bytes.len() as u64 <= MAX_RECEIPT_BYTES,
                "offboarding receipt exceeds capacity"
            );
            Request::Record(serde_json::from_slice(&bytes).context("invalid offboarding receipt")?)
        }
        _ => anyhow::bail!(
            "offboarding requires an operation ID and, for begin, a service and optional retry ID"
        ),
    };
    anyhow::ensure!(valid_id(id), "operation ID requires 64 hex characters");
    let store = Store::open(base)?;
    let operation = store
        .journal
        .operations
        .iter()
        .find(|operation| operation.id.eq_ignore_ascii_case(id))
        .context("unknown operation ID")?;
    let (guid, username) = operation
        .disabled_target()
        .context("offboarding needs a completed account disable")?;
    let id = &operation.id;
    if matches!(request, Request::Plan) {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &crate::offboarding::review(id, guid, username)?.report()
            )?
        );
        return Ok(());
    }
    let name = format!("offboarding-{}.json", id.to_ascii_lowercase());
    let history = read_offboarding_history(base, &name)?;
    if let Some(history) = &history {
        history.validate(id, guid, username)?;
    }
    if matches!(request, Request::Status) {
        let report = history.map_or_else(
            || serde_json::json!({"version": 1, "directory_operation": id, "state": "not_started"}),
            |history| history.report(),
        );
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let mut history = match (history, &request) {
        (Some(history), _) => history,
        (None, Request::Begin(..)) => History::new(crate::offboarding::review(id, guid, username)?),
        _ => anyhow::bail!("offboarding has no recorded attempts"),
    };
    let (report, changed) = match request {
        Request::Begin(service, retry) => {
            let attempt = random_id()?;
            history.begin(service, attempt.clone(), retry, timestamp()?)?;
            (
                serde_json::json!({"attempt_id": attempt, "service": service, "history": history.report()}),
                true,
            )
        }
        Request::Record(submission) => {
            let changed = history.record(submission, timestamp()?)?;
            (history.report(), changed)
        }
        _ => unreachable!(),
    };
    if changed {
        history.validate(id, guid, username)?;
        let bytes = serde_json::to_vec_pretty(&history)?;
        anyhow::ensure!(
            bytes.len() as u64 <= MAX_BYTES,
            "offboarding history exceeds capacity"
        );
        write_protected_file(base, &name, &bytes)
            .context("offboarding commit uncertain; inspect offboarding status before retrying")?;
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn command(args: &[String]) -> Result<()> {
    crate::enrollment::require_root()?;
    match args {
        [action, base] if action == "--operation-init" => {
            initialize(Path::new(base))?;
            println!("{{\"version\":1,\"initialized\":true}}");
        }
        [action, base] if action == "--operation-run" => {
            let operation = execute(Path::new(base), None, None)?;
            println!("{}", serde_json::to_string_pretty(&operation)?);
            anyhow::ensure!(operation.phase() == Phase::Succeeded, "Operation {} failed; inspect its recorded outcome", operation.id);
        }
        [action, base] if action == "--operation-recover" => {
            let mut store = Store::open(Path::new(base))?;
            let recovered = store.recover()?;
            println!("{}", serde_json::json!({"version":1,"recovered":recovered}));
        }
        [action, base] if action == "--operation-list" => {
            let store = Store::open(Path::new(base))?;
            println!("{}", serde_json::to_string_pretty(&store.ordered_journal())?);
        }
        [action, base, id] if action == "--operation-status" => {
            anyhow::ensure!(valid_id(id), "operation ID requires 64 hex characters");
            let store = Store::open(Path::new(base))?;
            let operation = store.journal.operations.iter().find(|operation| operation.id.eq_ignore_ascii_case(id)).context("unknown operation ID")?;
            println!("{}", serde_json::to_string_pretty(operation)?);
        }
        [action, base, id, extra @ ..] if action.starts_with("--operation-offboarding-") => {
            offboarding_command(action, Path::new(base), id, extra)?;
        }
        _ => anyhow::bail!("usage: --operation-init|--operation-run|--operation-recover|--operation-list /absolute/journal-directory | --operation-status|--operation-offboarding-plan|--operation-offboarding-status|--operation-offboarding-begin|--operation-offboarding-record /absolute/journal-directory operation-id [service [retry-id]]"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn runner_restart_checks_maintenance_and_requires_a_running_result() {
        let (fixture, _) = fixture();
        let path = fixture.0.join("journal.lock");
        let held = File::open(&path).unwrap();
        held.try_lock().unwrap();
        assert_eq!(
            restart_service(&path, &RUNNER_RESTART, |_| panic!(
                "runner command during maintenance"
            )),
            Outcome::RunnerMaintenanceBusy
        );
        drop(held);
        for (final_status, expected) in [
            (b"running\n".as_slice(), Outcome::RunnerRestarted),
            (b"exited\n".as_slice(), Outcome::Interrupted),
        ] {
            let mut calls = Vec::new();
            assert_eq!(
                restart_service(&path, &RUNNER_RESTART, |args| {
                    calls.push(args[1].to_owned());
                    Some(match calls.len() {
                        1 => b"running\n".to_vec(),
                        2 => Vec::new(),
                        3 => final_status.to_vec(),
                        _ => panic!("unexpected runner command"),
                    })
                }),
                expected
            );
            assert_eq!(calls, ["inspect", "restart", "inspect"]);
        }
    }

    #[test]
    fn runner_restart_journal_accepts_only_a_fixed_target_and_typed_outcome() {
        let (fixture, uid) = fixture();
        let mut store = Store::open_checked(&fixture.0, uid).unwrap();
        let actor = "ab".repeat(16);
        assert!(store
            .enqueue_as(
                Some((&actor, 65534)),
                Kind::RunnerRestart,
                Some("other"),
                None,
                None
            )
            .is_err());
        // A refused write rolls back on reopen. The on-disk journal remains valid.
        drop(store);
        let mut store = Store::open_checked(&fixture.0, uid).unwrap();
        let id = store
            .enqueue_as(
                Some((&actor, 65534)),
                Kind::RunnerRestart,
                Some("runner"),
                None,
                None,
            )
            .unwrap();
        store.advance(&id, Phase::Running, None).unwrap();
        assert!(store
            .advance(&id, Phase::Succeeded, Some(Outcome::IdentityVerified))
            .is_err());
        store
            .advance(&id, Phase::Succeeded, Some(Outcome::RunnerRestarted))
            .unwrap();
        assert_eq!(
            store
                .journal
                .operations
                .last()
                .unwrap()
                .actor_guid
                .as_deref(),
            Some(actor.as_str())
        );
    }

    #[test]
    fn smb_restart_uses_maintenance_lock_and_its_own_journal() {
        let (fixture, uid) = fixture();
        let base = &fixture.0;
        let legacy = fs::read(base.join(LEGACY_JOURNAL)).unwrap();
        let mut store = Store::open_checked(base, uid).unwrap();
        let actor = "ab".repeat(16);
        let runner = store
            .enqueue_as(
                Some((&actor, 65534)),
                Kind::RunnerRestart,
                Some("runner"),
                None,
                None,
            )
            .unwrap();
        store.advance(&runner, Phase::Running, None).unwrap();
        store
            .advance(&runner, Phase::Succeeded, Some(Outcome::RunnerRestarted))
            .unwrap();
        let runner_bytes = fs::read(base.join(RUNNER_JOURNAL)).unwrap();
        assert_eq!(
            restart_service(&base.join("journal.lock"), &SMB_RESTART, |_| {
                panic!("SMB command during maintenance")
            }),
            Outcome::SmbMaintenanceBusy
        );
        let smb = store
            .enqueue_as(
                Some((&actor, 65534)),
                Kind::SmbRestart,
                Some("smb"),
                None,
                None,
            )
            .unwrap();
        store.advance(&smb, Phase::Running, None).unwrap();
        assert!(store
            .advance(&smb, Phase::Succeeded, Some(Outcome::RunnerRestarted))
            .is_err());
        store
            .advance(&smb, Phase::Succeeded, Some(Outcome::SmbRestarted))
            .unwrap();
        drop(store);
        let restored = Store::open_checked(base, uid).unwrap();
        assert_eq!(restored.journal.operations.len(), 2);
        assert_eq!(
            restored.journal.operations[1].outcome,
            Some(Outcome::SmbRestarted)
        );
        assert_eq!(fs::read(base.join(LEGACY_JOURNAL)).unwrap(), legacy);
        assert_eq!(fs::read(base.join(RUNNER_JOURNAL)).unwrap(), runner_bytes);
    }

    #[test]
    fn application_restarts_keep_the_smb_journal_readable() {
        let (fixture, uid) = fixture();
        let base = &fixture.0;
        let mut store = Store::open_checked(base, uid).unwrap();
        let actor = "ab".repeat(16);
        let smb = store
            .enqueue_as(
                Some((&actor, 65534)),
                Kind::SmbRestart,
                Some("smb"),
                None,
                None,
            )
            .unwrap();
        store.advance(&smb, Phase::Running, None).unwrap();
        store
            .advance(&smb, Phase::Succeeded, Some(Outcome::SmbRestarted))
            .unwrap();
        let smb_bytes = fs::read(base.join(SMB_JOURNAL)).unwrap();
        for target in [&GITEA_RESTART, &COOLIFY_RESTART] {
            let op = store
                .enqueue_as(
                    Some((&actor, 65534)),
                    target.kind,
                    Some(target.target),
                    None,
                    None,
                )
                .unwrap();
            store.advance(&op, Phase::Running, None).unwrap();
            assert!(store
                .advance(&op, Phase::Succeeded, Some(Outcome::SmbRestarted))
                .is_err());
            store
                .advance(&op, Phase::Succeeded, Some(Outcome::ApplicationRestarted))
                .unwrap();
        }
        drop(store);
        assert_eq!(fs::read(base.join(SMB_JOURNAL)).unwrap(), smb_bytes);
        assert_eq!(
            Store::open_checked(base, uid)
                .unwrap()
                .journal
                .operations
                .len(),
            3
        );
    }

    #[test]
    fn restart_records_survive_legacy_writes_and_recover_without_replay() {
        let (fixture, uid) = fixture();
        let legacy_path = fixture.0.join(LEGACY_JOURNAL);
        let runner_path = fixture.0.join(RUNNER_JOURNAL);
        let legacy = fs::read(&legacy_path).unwrap();
        let mut store = Store::open_checked(&fixture.0, uid).unwrap();
        let id = store
            .enqueue_as(
                Some((&"ab".repeat(16), 65534)),
                Kind::RunnerRestart,
                Some("runner"),
                None,
                None,
            )
            .unwrap();
        store.advance(&id, Phase::Running, None).unwrap();
        drop(store);
        assert_eq!(fs::read(&legacy_path).unwrap(), legacy);
        let running = fs::read(&runner_path).unwrap();

        // An older slot replaces only the legacy file and leaves the restart
        // history in place. Its next operation is readable on returning.
        let mut legacy: Journal = serde_json::from_slice(&legacy).unwrap();
        legacy.operations.push(Operation {
            id: "cd".repeat(32),
            kind: Kind::MachineIdentityCheck,
            actor_uid: 0,
            actor_guid: None,
            requester_uid: None,
            target: None,
            target_guid: None,
            group: None,
            transitions: vec![Transition {
                phase: Phase::Queued,
                timestamp_ms: timestamp().unwrap(),
            }],
            outcome: None,
        });
        write_protected_file(
            &fixture.0,
            LEGACY_JOURNAL,
            &serde_json::to_vec(&legacy).unwrap(),
        )
        .unwrap();
        assert_eq!(fs::read(&runner_path).unwrap(), running);

        let mut store = Store::open_checked(&fixture.0, uid).unwrap();
        assert_eq!(store.recover().unwrap(), 2);
        assert_eq!(store.recover().unwrap(), 0);
        let combined = store.ordered_journal();
        assert_eq!(combined.operations.len(), 2);
        assert!(combined
            .operations
            .iter()
            .all(|operation| operation.outcome == Some(Outcome::Interrupted)));
        let legacy: Journal = serde_json::from_slice(&fs::read(legacy_path).unwrap()).unwrap();
        let runner: Journal = serde_json::from_slice(&fs::read(runner_path).unwrap()).unwrap();
        assert_eq!((legacy.operations.len(), runner.operations.len()), (1, 1));
        assert_eq!(legacy.operations[0].kind, Kind::MachineIdentityCheck);
        assert_eq!(runner.operations[0].id, id);
    }

    #[test]
    fn journal_records_account_target_and_typed_outcome() {
        let (fixture, uid) = fixture();
        let mut store = Store::open_checked(&fixture.0, uid).unwrap();
        let id = store
            .enqueue_as(
                Some((&"ab".repeat(16), 65534)),
                Kind::DirectoryAccountCreate,
                Some("office-user"),
                None,
                None,
            )
            .unwrap();
        store.advance(&id, Phase::Running, None).unwrap();
        assert!(store
            .advance(&id, Phase::Succeeded, Some(Outcome::IdentityVerified))
            .is_err());
        store
            .advance(&id, Phase::Succeeded, Some(Outcome::AccountCreated))
            .unwrap();
        let record = serde_json::to_value(store.journal.operations.last().unwrap()).unwrap();
        assert_eq!(record["target"], "office-user");
        assert_eq!(record["kind"], "directory_account_create");
        assert_eq!(record["outcome"], "account_created");
        assert!(record.get("password").is_none());

        let guid = "cd".repeat(16);
        let id = store
            .enqueue_as(
                Some((&"ab".repeat(16), 65534)),
                Kind::DirectoryAccountReset,
                Some("office-user"),
                Some(&guid),
                None,
            )
            .unwrap();
        store.advance(&id, Phase::Running, None).unwrap();
        store
            .advance(&id, Phase::Succeeded, Some(Outcome::PasswordReset))
            .unwrap();
        let record = serde_json::to_value(store.journal.operations.last().unwrap()).unwrap();
        assert_eq!(record["kind"], "directory_account_reset");
        assert_eq!(record["target_guid"], guid);
        assert!(record.get("password").is_none());
        assert!(confirmed_disabled_identity(&record).is_none());

        let id = store
            .enqueue_as(
                Some((&"ab".repeat(16), 65534)),
                Kind::DirectoryAccountDisable,
                Some("office-user"),
                Some(&guid),
                None,
            )
            .unwrap();
        store.advance(&id, Phase::Running, None).unwrap();
        assert!(store
            .advance(&id, Phase::Succeeded, Some(Outcome::PasswordReset))
            .is_err());
        store
            .advance(&id, Phase::Succeeded, Some(Outcome::AccountDisabled))
            .unwrap();
        let record = serde_json::to_value(store.journal.operations.last().unwrap()).unwrap();
        assert_eq!(record["kind"], "directory_account_disable");
        assert_eq!(record["target_guid"], guid);
        assert_eq!(record["outcome"], "account_disabled");
        assert!(
            confirmed_disabled_identity(&record) == Some(crate::directory::Identity([0xcd; 16]))
        );
        let mut invalid = record;
        invalid["outcome"] = serde_json::json!("interrupted");
        assert!(confirmed_disabled_identity(&invalid).is_none());

        let group = crate::admin_worker::GroupInput {
            guid: "de".repeat(16),
            name: "Office staff".into(),
        };
        let id = store
            .enqueue_as(
                Some((&"ab".repeat(16), 65534)),
                Kind::DirectoryGroupAdd,
                Some("office-user"),
                Some(&guid),
                Some(group.clone()),
            )
            .unwrap();
        store.advance(&id, Phase::Running, None).unwrap();
        assert!(store
            .advance(&id, Phase::Succeeded, Some(Outcome::GroupMemberRemoved))
            .is_err());
        store
            .advance(&id, Phase::Succeeded, Some(Outcome::GroupMemberAdded))
            .unwrap();
        drop(store);
        let reopened = Store::open_checked(&fixture.0, uid).unwrap();
        let record = serde_json::to_value(reopened.journal.operations.last().unwrap()).unwrap();
        assert_eq!(record["kind"], "directory_group_add");
        assert_eq!(record["target_guid"], guid);
        assert_eq!(record["group"]["guid"], group.guid);
        assert_eq!(record["group"]["name"], group.name);
        assert_eq!(record["outcome"], "group_member_added");
    }

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn fixture() -> (Fixture, u32) {
        let base =
            std::env::temp_dir().join(format!("smolofis-operations-{}", random_id().unwrap()));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let journal = Journal {
            version: 1,
            machine_id_digest: "ab".repeat(32),
            operations: Vec::new(),
        };
        fs::write(
            base.join("journal.json"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        fs::write(base.join("journal.lock"), b"").unwrap();
        for name in ["journal.json", "journal.lock"] {
            fs::set_permissions(base.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let uid = fs::metadata(&base).unwrap().uid();
        (Fixture(base), uid)
    }

    #[test]
    fn restart_recovers_unfinished_work_without_replaying_or_changing_completed_results() {
        let (fixture, uid) = fixture();
        let base = &fixture.0;
        let mut store = Store::open_checked(base, uid).unwrap();
        let first = store.enqueue().unwrap();
        store.advance(&first, Phase::Running, None).unwrap();
        store
            .advance(&first, Phase::Succeeded, Some(Outcome::IdentityVerified))
            .unwrap();
        let completed = serde_json::to_vec(&store.journal.operations[0]).unwrap();
        let second = store.enqueue().unwrap();
        store.advance(&second, Phase::Running, None).unwrap();
        drop(store);
        let mut reopened = Store::open_checked(base, uid).unwrap();
        assert!(reopened.enqueue().is_err());
        assert_eq!(reopened.recover().unwrap(), 1);
        assert_eq!(
            serde_json::to_vec(&reopened.journal.operations[0]).unwrap(),
            completed
        );
        assert_eq!(reopened.journal.operations[1].phase(), Phase::Unknown);
        let bytes = fs::read(base.join("journal.json")).unwrap();
        assert_eq!(reopened.recover().unwrap(), 0);
        assert_eq!(fs::read(base.join("journal.json")).unwrap(), bytes);
        assert!(reopened.advance(&second, Phase::Running, None).is_err());
        let third = reopened.enqueue().unwrap();
        drop(reopened);
        let mut reopened = Store::open_checked(base, uid).unwrap();
        assert_eq!(reopened.recover().unwrap(), 1);
        assert_eq!(reopened.journal.operations.last().unwrap().id, third);
        assert_eq!(
            reopened.journal.operations.last().unwrap().phase(),
            Phase::Unknown
        );
    }

    #[test]
    fn worker_attribution_preserves_legacy_root_records_and_rejects_partial_or_invalid_actors() {
        let (fixture, uid) = fixture();
        let mut store = Store::open_checked(&fixture.0, uid).unwrap();
        assert!(store
            .enqueue_as(
                Some(("bad", 65534)),
                Kind::MachineIdentityCheck,
                None,
                None,
                None
            )
            .is_err());
        assert!(store
            .enqueue_as(
                Some((&"ab".repeat(16), 0)),
                Kind::MachineIdentityCheck,
                None,
                None,
                None
            )
            .is_err());
        let id = store
            .enqueue_as(
                Some((&"AB".repeat(16), 65534)),
                Kind::MachineIdentityCheck,
                None,
                None,
                None,
            )
            .unwrap();
        store.advance(&id, Phase::Running, None).unwrap();
        store
            .advance(&id, Phase::Succeeded, Some(Outcome::IdentityVerified))
            .unwrap();
        let operation = &mut store.journal.operations[0];
        assert_eq!(operation.actor_uid, 0);
        assert_eq!(
            operation.actor_guid.as_deref(),
            Some("abababababababababababababababab")
        );
        assert_eq!(operation.requester_uid, Some(65534));
        operation.requester_uid = None;
        assert!(operation.validate().is_err());
        operation.actor_guid = None;
        assert!(operation.validate().is_ok());
    }

    #[test]
    fn rejects_unpaired_outcomes_and_terminal_rewrites() {
        let (fixture, uid) = fixture();
        let mut store = Store::open_checked(&fixture.0, uid).unwrap();
        let id = store.enqueue().unwrap();
        assert!(store
            .advance(&id, Phase::Succeeded, Some(Outcome::IdentityVerified))
            .is_err());
        store.advance(&id, Phase::Running, None).unwrap();
        assert!(store
            .advance(&id, Phase::Failed, Some(Outcome::IdentityVerified))
            .is_err());
        store
            .advance(&id, Phase::Failed, Some(Outcome::IdentityMismatch))
            .unwrap();
        assert!(store
            .advance(&id, Phase::Succeeded, Some(Outcome::IdentityVerified))
            .is_err());
        assert!(store
            .advance(&"cd".repeat(32), Phase::Running, None)
            .is_err());
    }

    #[test]
    fn serialization_permissions_and_capacity_fail_closed() {
        let (fixture, uid) = fixture();
        let base = &fixture.0;
        let held = Store::open_checked(base, uid).unwrap();
        assert!(Store::open_checked(base, uid).is_err());
        drop(held);
        let path = base.join("journal.json");
        let good = fs::read(&path).unwrap();
        for bad in [b"partial".as_slice(), b"{\"version\":99}"] {
            fs::write(&path, bad).unwrap();
            assert!(Store::open_checked(base, uid).is_err());
            assert_eq!(fs::read(&path).unwrap(), bad);
        }
        fs::write(&path, &good).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Store::open_checked(base, uid).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let hard = base.join("hardlink");
        fs::hard_link(&path, &hard).unwrap();
        assert!(Store::open_checked(base, uid).is_err());
        fs::remove_file(hard).unwrap();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(base.join("journal.lock"), &path).unwrap();
        assert!(Store::open_checked(base, uid).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, &good).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut store = Store::open_checked(base, uid).unwrap();
        let id = store.enqueue().unwrap();
        store.advance(&id, Phase::Running, None).unwrap();
        store
            .advance(&id, Phase::Succeeded, Some(Outcome::IdentityVerified))
            .unwrap();
        let first = store.journal.operations[0].clone();
        store.journal.operations = (0..MAX_OPERATIONS)
            .map(|index| {
                let mut operation = first.clone();
                operation.id = format!("{index:064x}");
                operation
            })
            .collect();
        store.save(LEGACY_JOURNAL).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(store.enqueue().is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        store.journal.operations[1].id = store.journal.operations[0].id.clone();
        assert!(store.save(LEGACY_JOURNAL).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
}
