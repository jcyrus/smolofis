//! Read-only office diagnostics. These checks are independent of boot readiness.

use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Serialize;

use crate::auth::VerifiedAdmin;
use crate::system::{AppState, ServiceHealth};

const TIMEOUT: Duration = Duration::from_secs(2);
const RUNNER_SAMPLE: &str = "/run/smolofis-runner-health/state";
const MAX_SAMPLE_AGE: Duration = Duration::from_secs(60);

#[derive(Serialize)]
struct Check {
    id: &'static str,
    health: &'static str,
    label: &'static str,
    detail: &'static str,
}

pub async fn office_checks(
    State(state): State<Arc<AppState>>,
    admin: Option<Extension<VerifiedAdmin>>,
) -> Response {
    if admin.is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let snapshot = state.snapshot().await;
    let core_health = |id| {
        snapshot
            .services
            .iter()
            .find(|service| service.id == id)
            .map(|service| service.health)
    };
    let (directory, smb, runner, (backup, alerts)) = tokio::join!(
        directory_check(),
        smb_check("127.0.0.1:445".parse().expect("fixed loopback address")),
        runner_check(core_health("docker"), core_health("gitea")),
        crate::backup_health::current(),
    );
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "state": crate::handlers::state_payload(&state, &snapshot),
            "checks": [directory, smb, runner, backup, alerts],
        })),
    )
        .into_response()
}

async fn directory_check() -> Check {
    let mut command = tokio::process::Command::new("/usr/bin/systemctl");
    command
        .args([
            "show",
            "--property=LoadState,ActiveState,UnitFileState",
            "smolofis-directory.service",
        ])
        .kill_on_drop(true);
    let output = tokio::time::timeout(TIMEOUT, command.output()).await;
    let Ok(Ok(output)) = output else {
        return Check {
            id: "directory",
            health: "unknown",
            label: "Check unavailable",
            detail: "The server could not read the local directory service state.",
        };
    };
    directory_state(
        &String::from_utf8_lossy(&output.stdout),
        output.status.success(),
    )
}

fn directory_state(properties: &str, success: bool) -> Check {
    let property = |name| {
        properties
            .lines()
            .filter_map(|line| line.split_once('='))
            .find_map(|(key, value)| (key == name).then_some(value))
    };
    let (health, label, detail) = match (
        property("LoadState"),
        property("ActiveState"),
        property("UnitFileState"),
    ) {
        (Some("not-found" | "masked"), _, _) => (
            "unknown",
            "Not enabled",
            "The local office directory service is absent or masked.",
        ),
        (Some("loaded"), Some("active" | "reloading"), _) if success => (
            "online",
            "Active",
            "The local directory service is active. This check reads its system service state.",
        ),
        (Some("loaded"), Some("activating"), _) if success => (
            "pending",
            "Starting",
            "The local directory service is starting.",
        ),
        (Some("loaded"), Some("inactive"), Some("disabled")) if success => (
            "unknown",
            "Not enabled",
            "The local directory service is disabled and inactive.",
        ),
        (Some("loaded"), Some("failed"), _) if success => (
            "offline",
            "Failed",
            "Office sign-in may be affected. Ask your server administrator to check why the directory stopped.",
        ),
        (Some("loaded"), Some("inactive" | "deactivating"), _) if success => (
            "offline",
            "Inactive",
            "The local directory service is inactive or failed. Office sign-in may be affected.",
        ),
        _ => (
            "unknown",
            "Check unavailable",
            "The server could not read the local directory service state.",
        ),
    };
    Check {
        id: "directory",
        health,
        label,
        detail,
    }
}

async fn smb_check(address: std::net::SocketAddr) -> Check {
    let (health, label, detail) = match tokio::time::timeout(TIMEOUT, tokio::net::TcpStream::connect(address)).await {
        Ok(Ok(_)) => ("online", "Listening", "The local SMB port accepts connections. Test a shared folder from a client to verify access."),
        Ok(Err(err)) if err.kind() == ErrorKind::ConnectionRefused => ("unknown", "No local listener", "The local SMB port refused the connection. SMB may be disabled or hosted on another address or server."),
        Err(_) => ("unknown", "Check timed out", "The local listener did not answer in time. Try the share from a client to check whether file access is affected."),
        Ok(Err(_)) => ("unknown", "Check unavailable", "The server could not test the local SMB listener. Try the share from a client."),
    };
    Check {
        id: "smb",
        health,
        label,
        detail,
    }
}

async fn runner_check(docker: Option<ServiceHealth>, gitea: Option<ServiceHealth>) -> Check {
    // Read the sample off the async executor. The root-owned sampler writes
    // atomically, so one file descriptor supplies both the age and the state.
    let sample = if docker == Some(ServiceHealth::Online) {
        tokio::task::spawn_blocking(|| read_runner_sample(Path::new(RUNNER_SAMPLE)))
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    runner_state(docker, gitea, sample.as_deref())
}

fn read_runner_sample(path: &Path) -> Option<String> {
    use std::io::Read;

    let file = std::fs::File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file()
        || metadata.len() > 32
        || metadata.modified().ok()?.elapsed().ok()? > MAX_SAMPLE_AGE
    {
        return None;
    }
    let mut sample = String::new();
    file.take(33).read_to_string(&mut sample).ok()?;
    Some(sample)
}

fn runner_state(
    docker: Option<ServiceHealth>,
    gitea: Option<ServiceHealth>,
    sample: Option<&str>,
) -> Check {
    let (health, label, detail) = match (docker, sample, gitea) {
        (Some(ServiceHealth::Offline), _, _) => ("unknown", "Waiting for Docker", "Docker is unavailable. The runner cannot execute jobs without it."),
        (Some(ServiceHealth::Pending), _, _) => ("pending", "Checking", "Waiting for the first Docker check."),
        (_, Some("running\n"), Some(ServiceHealth::Offline)) => ("offline", "Gitea unavailable", "The runner container is running. Gitea is unavailable, so the runner may be unable to receive jobs."),
        (_, Some("running\n"), _) => ("online", "Running", "The runner container is running. Check Gitea Actions to verify job execution."),
        (_, Some("absent\n"), _) => ("unknown", "Not installed", "Docker reports no container for the bundled Gitea runner."),
        (_, Some("paused\n"), _) => ("offline", "Inactive", "The runner is paused and cannot run jobs. Check whether maintenance is still in progress."),
        (_, Some("created\n" | "exited\n" | "dead\n" | "removing\n"), _) => ("offline", "Inactive", "The runner cannot run jobs. Check Gitea Actions for queued jobs and ask your server administrator to inspect the runner."),
        (_, Some("restarting\n"), _) => ("pending", "Restarting", "Docker reports that the runner container is restarting."),
        _ => ("unknown", "Check unavailable", "The server has no recent runner status from Docker."),
    };
    Check {
        id: "runner",
        health,
        label,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_directory_is_distinguished_from_failure() {
        let check = |active, unit_file| {
            directory_state(
                &format!("LoadState=loaded\nActiveState={active}\nUnitFileState={unit_file}\n"),
                true,
            )
        };
        assert_eq!(check("inactive", "disabled").label, "Not enabled");
        assert_eq!(check("failed", "disabled").health, "offline");
        assert_eq!(check("active", "disabled").health, "online");
        assert_eq!(directory_state("", false).label, "Check unavailable");
    }

    #[test]
    fn runner_status_respects_dependencies_and_accepts_only_known_states() {
        let online = Some(ServiceHealth::Online);
        let offline = Some(ServiceHealth::Offline);
        assert_eq!(
            runner_state(offline, online, Some("running\n")).label,
            "Waiting for Docker"
        );
        assert_eq!(
            runner_state(online, offline, Some("running\n")).label,
            "Gitea unavailable"
        );
        assert_eq!(
            runner_state(online, online, Some("exited\n")).health,
            "offline"
        );
        assert_eq!(
            runner_state(online, online, Some("absent\n")).label,
            "Not installed"
        );
        assert_eq!(
            runner_state(online, online, Some("unexpected\n")).label,
            "Check unavailable"
        );
    }

    #[tokio::test]
    async fn smb_reports_local_listener_without_assuming_share_availability() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        assert_eq!(smb_check(address).await.label, "Listening");
        drop(listener);
        assert_eq!(smb_check(address).await.label, "No local listener");
    }
}
