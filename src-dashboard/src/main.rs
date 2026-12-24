//! smolofis-panel — the SmolOfis appliance control plane.
//!
//! Launched by systemd as early as possible in the boot sequence so the
//! browser sees an "Initializing system…" page within seconds of power-on,
//! then flips to the live dashboard once Docker, Gitea and Coolify report
//! healthy.

#[cfg(unix)]
mod admin_worker;
mod audit;
mod audit_archive;
mod auth;
mod backup_health;
mod config;
mod console;
mod directory;
mod domain;
mod enrollment;
mod file_service;
mod handlers;
mod management;
mod me;
mod offboarding;
mod offboarding_history;
mod operations;
mod service_health;
mod setup;
mod shares;
mod system;
mod transport;

use std::sync::Arc;

use anyhow::Context;
use axum::routing::get;
use axum::Router;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        // Recovery reads CLI reports as JSON, even when dependencies log warnings.
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .compact()
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let private_preview = args.as_slice() == ["--private-console"];
    if !args.is_empty() && !private_preview {
        if args.as_slice() == ["--console-setup-check"] {
            return setup::command().await;
        }
        if args.len() == 3 && args[0] == "--console-access-check" {
            return transport::check(
                std::path::Path::new(&args[1]),
                std::path::Path::new(&args[2]),
            )
            .await;
        }
        if args[0].starts_with("--operation-") {
            return operations::command(&args);
        }
        if args[0].starts_with("--auth-") {
            return enrollment::command(&args).await;
        }
        #[cfg(unix)]
        if args.len() == 4 && args[0] == "--admin-worker" {
            let uid = args[2]
                .parse::<u32>()
                .context("panel UID must be numeric")?;
            return admin_worker::serve_configured(
                std::path::Path::new(&args[1]),
                uid,
                Some(std::path::PathBuf::from(&args[3])),
            )
            .await;
        }
        #[cfg(unix)]
        if args.len() == 3 && args[0] == "--admin-worker" {
            let uid = args[2]
                .parse::<u32>()
                .context("panel UID must be numeric")?;
            return admin_worker::serve(std::path::Path::new(&args[1]), uid).await;
        }
        anyhow::bail!("usage: smolofis-panel [--admin-worker /absolute/socket/path panel-uid]");
    }

    let mut config = config::Config::from_env();
    let mut lan = false;
    if private_preview {
        // The separate private service cannot be widened by environment overrides.
        config.console_enabled = true;
        // Only the root-owned LAN opt-in widens it, so Traefik can reach it over a
        // Docker bridge. smolofis-console-firewall.service, which this unit
        // requires, drops 8091 on every other interface.
        lan = enrollment::opt_in_marker(std::path::Path::new(CONSOLE_LAN_MARKER))?;
        config.bind_addr = if lan {
            "0.0.0.0:8091"
        } else {
            "127.0.0.1:8091"
        }
        .parse()
        .expect("fixed console address");
    } else {
        // Environment-configured consoles stay on loopback.
        config.validate()?;
    }
    info!(
        version = env!("CARGO_PKG_VERSION"),
        bind = %config.bind_addr,
        "smolofis-panel starting"
    );

    let management_enabled = std::env::var("SMOLOFIS_MANAGEMENT_ENABLED")
        .unwrap_or_else(|_| "false".to_owned())
        .parse::<bool>()
        .context("SMOLOFIS_MANAGEMENT_ENABLED requires true or false")?;
    let state = Arc::new(system::AppState::new(config.clone()));
    system::spawn_poller(Arc::clone(&state));

    let mut app = Router::new()
        .route("/", get(handlers::dashboard))
        .route("/api/state", get(handlers::api_state))
        .route("/api/status", get(handlers::api_status))
        .route("/healthz", get(handlers::healthz))
        .route("/trust", get(handlers::trust))
        .route("/trust/{file}", get(handlers::trust_file))
        .route("/assets/app.css", get(handlers::asset_css))
        .route("/assets/fonts/{file}", get(handlers::asset_font))
        .merge(console::routes(config.console_enabled, management_enabled));
    let auth_config = if private_preview {
        Some(std::ffi::OsString::from("/etc/smolofis/panel-auth.json"))
    } else {
        std::env::var_os("SMOLOFIS_AUTH_CONFIG")
    };
    let auth_state = if private_preview {
        Some(std::ffi::OsString::from(
            "/etc/smolofis/panel-enrollment.json",
        ))
    } else {
        std::env::var_os("SMOLOFIS_AUTH_STATE")
    };
    anyhow::ensure!(
        !management_enabled || (auth_config.is_some() && auth_state.is_some()),
        "management requires configured authentication and device enrollment"
    );
    anyhow::ensure!(
        auth_state.is_none() || auth_config.is_some(),
        "enrollment state requires authentication configuration"
    );
    if let Some(path) = auth_config {
        anyhow::ensure!(
            config.console_enabled,
            "authentication preview requires the console flag"
        );
        let auth = auth::Auth::load_with_enrollment(
            std::path::Path::new(&path),
            auth_state.as_deref().map(std::path::Path::new),
        )?;
        if private_preview && lan {
            // LAN-only appliances may omit Tailscale while keeping HTTPS + enrollment.
            auth.require_secure_enrolled()?;
        } else if private_preview || management_enabled {
            transport::private_host(auth.private_transport_origin()?)?;
        }
        if management_enabled {
            app = app.merge(management::routes(admin_worker::directory_writes_enabled()));
        }
        app = app
            .merge(auth::routes())
            .merge(me::routes())
            .layer(axum::middleware::from_fn(auth::guard))
            .layer(axum::Extension(auth));
    }
    let app = app.with_state(state);

    let listener = tokio::net::TcpListener::bind(config.bind_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind {} (set SMOLOFIS_BIND to use another address)",
                config.bind_addr
            )
        })?;
    info!("dashboard listening on http://{}", config.bind_addr);

    // The peer address decides who may see host telemetry (handlers::Exposure).
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("http server terminated unexpectedly")?;

    info!("smolofis-panel shut down cleanly");
    Ok(())
}

/// Resolves on SIGINT or SIGTERM so systemd stops are graceful.
/// Persistent opt-in: serve the enrolled console to Traefik for LAN HTTPS (step 3b).
const CONSOLE_LAN_MARKER: &str = "/etc/smolofis/console-lan";

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install SIGINT handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT, shutting down"),
        _ = terminate => info!("received SIGTERM, shutting down"),
    }
}
