//! Experimental, read-only console. Registration is opt-in and the main
//! configuration validator requires a loopback bind until release acceptance.

use std::sync::Arc;

use askama::Template;
use axum::extract::{OriginalUri, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use tracing::error;

use crate::handlers::{fmt_gib, fmt_uptime, pct};
use crate::system::{AppState, BootPhase, ServiceHealth};

const CSS: &[u8] = include_bytes!("../assets/console.css");
const JS: &[u8] = include_bytes!("../assets/console.js");
const SHARES_JS: &[u8] = include_bytes!("../assets/shares.js");
const OPERATIONS_JS: &[u8] = include_bytes!("../assets/operations.js");
const PAGES: &[&str] = &[
    "/console",
    "/console/",
    "/console/people",
    "/console/shares",
    "/console/services",
    "/console/settings",
];

#[derive(Clone)]
struct ManagementUi(bool);

pub fn routes(enabled: bool, management_enabled: bool) -> Router<Arc<AppState>> {
    let mut router = Router::new();
    if enabled {
        for path in PAGES {
            router = router.route(path, get(page));
        }
        router = router
            .route(
                "/api/console/service-health",
                get(crate::service_health::office_checks),
            )
            .route("/assets/console.css", get(css))
            .route("/assets/console.js", get(js));
    }
    if enabled && management_enabled {
        router = router.route("/assets/operations.js", get(operations_js));
        if crate::shares::enabled() {
            router = router.route("/assets/shares.js", get(shares_js));
        }
    }
    router.layer(axum::Extension(ManagementUi(management_enabled)))
}

struct ServiceView {
    id: &'static str,
    name: &'static str,
    role: &'static str,
    health: &'static str,
    label: &'static str,
    detail: String,
    latency: String,
    impact: &'static str,
    url: Option<String>,
}

#[derive(Template)]
#[template(path = "console.html")]
struct ConsoleTemplate {
    signed_in: bool,
    backup: Option<(crate::backup_health::Check, crate::backup_health::Check)>,
    directory_enabled: bool,
    account_writes: bool,
    share_writes: bool,
    share_controls: bool,
    inventory: Option<crate::directory::Inventory>,
    /// How people sign in to the office file service, for People.
    connection: Option<crate::file_service::Connection>,
    /// Shared folders shows the file service's configuration (`connection`).
    member_folders: bool,
    shares: crate::shares::Inventory,
    operation_csrf: String,
    runner_restart: bool,
    smb_restart: bool,
    app_restarts: bool,
    page: &'static str,
    title: &'static str,
    description: &'static str,
    hostname: String,
    phase: &'static str,
    phase_title: &'static str,
    phase_detail: &'static str,
    phase_label: &'static str,
    online: usize,
    total: usize,
    cpu: String,
    cpu_pct: u8,
    memory: String,
    mem_pct: u8,
    disk: String,
    disk_pct: u8,
    uptime: String,
    image_version: String,
    boot_mode: String,
    tailscale_ip: String,
    services: Vec<ServiceView>,
}

async fn page(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    auth: Option<axum::Extension<Arc<crate::auth::Auth>>>,
    axum::Extension(management): axum::Extension<ManagementUi>,
    admin: Option<axum::Extension<crate::auth::VerifiedAdmin>>,
) -> Response {
    let (page, title, description) = match uri.path().trim_end_matches('/') {
        "/console" => (
            "home",
            "Office overview",
            "The essentials for keeping your office running.",
        ),
        "/console/shares" => (
            "shares",
            "Shared folders",
            "A home for the files your team works with.",
        ),
        "/console/people" => (
            "people",
            "People & access",
            "Give each person their own sign-in and choose which shared folders they can open.",
        ),
        "/console/services" => (
            "services",
            "Service health",
            "See what is running and understand what needs attention.",
        ),
        "/console/settings" => (
            "settings",
            "Settings",
            "Your appliance, connections, and appearance.",
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let snap = state.snapshot().await;
    let m = &snap.metrics;
    let sampled = !m.hostname.is_empty();
    let (phase_title, phase_detail, phase_label) = match snap.phase {
        BootPhase::Ready => (
            "Core services are running",
            "Git hosting and deployment tools are responding.",
            "Online",
        ),
        BootPhase::Initializing => (
            "Getting the office ready",
            "Core services are starting. Their status will update automatically.",
            "Starting",
        ),
        BootPhase::Degraded => (
            "A service needs attention",
            "One or more core services are not responding. Check their details to find out more.",
            "Needs attention",
        ),
        BootPhase::Live => (
            "You're running from USB",
            "Install SmolOfis to a disk to start Git hosting and deployment tools.",
            "Live mode",
        ),
    };
    let custom_domain = crate::domain::load();
    let services: Vec<_> = snap.services.iter().map(|service| {
        let port = match service.id {
            "gitea" => state.config.gitea_public_port,
            "coolify" => state.config.coolify_public_port,
            _ => 0,
        };
        ServiceView {
            id: service.id,
            name: service.name,
            role: service.role,
            health: service.health.as_str(),
            label: match service.health {
                ServiceHealth::Online => "Online",
                ServiceHealth::Pending => "Starting",
                ServiceHealth::Offline => "Unavailable",
            },
            detail: service.detail.clone(),
            latency: service.latency_ms.map(|ms| format!("{ms} ms")).unwrap_or_else(|| "Not measured".into()),
            impact: match service.id {
                "docker" => "The container engine runs Git hosting and deployment services. If it is unavailable, those tools may be unavailable too.",
                "gitea" => "Gitea hosts repositories and the interface for Git workflows. If it is unavailable, your team may not be able to reach its repositories.",
                _ => "Coolify manages application deployments. If it is unavailable, its management interface may not respond; deployed applications have their own health checks.",
            },
            url: (port != 0).then(|| service_url(&headers, service.id, port, custom_domain.as_ref())),
        }
    }).collect();
    let directory_enabled = management.0 && auth.is_some() && admin.is_some();
    let account_writes = directory_enabled && crate::admin_worker::directory_writes_enabled();
    let share_controls = directory_enabled && crate::shares::enabled();
    // The office file service's own configuration: where its folders are and
    // which groups open them. Shared folders shows it when the console does not
    // manage folders itself.
    let connection =
        if directory_enabled && matches!(page, "home" | "shares" | "people" | "settings") {
            crate::file_service::connection()
        } else {
            None
        };
    let member_folders = page == "shares" && !share_controls && connection.is_some();
    let inventory = match (page, directory_enabled, auth.as_deref(), admin.as_deref()) {
        ("people", true, Some(auth), Some(admin)) => auth.directory_inventory(admin).await.ok(),
        ("shares", true, Some(auth), Some(admin)) if member_folders => {
            auth.directory_inventory(admin).await.ok()
        }
        _ => None,
    };
    let directory_unavailable = page == "people" && directory_enabled && inventory.is_none();
    let share_writes = page == "shares" && share_controls;
    let shares = if share_writes {
        crate::shares::live_inventory(admin.as_deref().expect("verified administrator").guid())
            .await
    } else if directory_enabled && matches!(page, "home" | "shares" | "settings") {
        crate::shares::inventory()
    } else {
        crate::shares::Inventory::Disconnected
    };
    let template = ConsoleTemplate {
        signed_in: admin.is_some(),
        backup: if admin.is_some() && page == "home" {
            Some(crate::backup_health::current().await)
        } else {
            None
        },
        directory_enabled,
        account_writes,
        share_writes,
        share_controls,
        connection,
        member_folders,
        inventory,
        shares,
        runner_restart: page == "services"
            && directory_enabled
            && crate::admin_worker::runner_restart_enabled(),
        smb_restart: page == "services"
            && directory_enabled
            && crate::admin_worker::smb_restart_enabled(),
        app_restarts: page == "services"
            && directory_enabled
            && crate::admin_worker::app_restarts_enabled(),
        operation_csrf: admin
            .filter(|_| {
                management.0
                    && (page == "services" || (page == "people" && account_writes) || share_writes)
            })
            .map(|admin| admin.csrf().to_owned())
            .unwrap_or_default(),
        page,
        title,
        description,
        hostname: if sampled {
            m.hostname.clone()
        } else {
            "SmolOfis".into()
        },
        phase: snap.phase.as_str(),
        phase_title,
        phase_detail,
        phase_label,
        online: services.iter().filter(|s| s.health == "online").count(),
        total: services.len(),
        cpu: if sampled {
            format!("{:.1}%", m.cpu_percent)
        } else {
            "Checking…".into()
        },
        cpu_pct: if m.cpu_percent.is_finite() {
            m.cpu_percent.clamp(0.0, 100.0).round() as u8
        } else {
            0
        },
        memory: capacity(m.mem_used, m.mem_total),
        mem_pct: pct(m.mem_used, m.mem_total),
        disk: capacity(m.disk_used, m.disk_total),
        disk_pct: pct(m.disk_used, m.disk_total),
        uptime: if sampled {
            fmt_uptime(m.uptime_secs)
        } else {
            "Checking…".into()
        },
        image_version: state.config.image_version.clone(),
        boot_mode: state.config.boot_slot.clone().unwrap_or_else(|| {
            if snap.phase == BootPhase::Live {
                "USB live image".into()
            } else {
                "Development / live image".into()
            }
        }),
        tailscale_ip: m
            .tailscale_ip
            .clone()
            .unwrap_or_else(|| "Not detected".into()),
        services,
    };
    match template.render() {
        Ok(html) => (
            if directory_unavailable { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::OK },
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::REFERRER_POLICY, "same-origin"),
            ],
            Html(html),
        ).into_response(),
        Err(err) => {
            error!(%err, "console template render failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "console render error").into_response()
        }
    }
}

fn capacity(used: u64, total: u64) -> String {
    if total == 0 {
        "Checking…".into()
    } else {
        format!("{} / {} GiB", fmt_gib(used), fmt_gib(total))
    }
}

pub(crate) fn service_url(
    headers: &HeaderMap,
    service_id: &str,
    port: u16,
    custom: Option<&crate::domain::DomainConfig>,
) -> String {
    let host_header = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if let Some(urls) = crate::domain::service_urls_for_host(custom, host_header) {
        match service_id {
            "gitea" => return urls.gitea,
            "coolify" => return urls.coolify,
            _ => {}
        }
    }
    app_url(headers, port)
}

fn app_url(headers: &HeaderMap, port: u16) -> String {
    let authority = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<axum::http::uri::Authority>().ok());
    let host = authority
        .as_ref()
        .map(|value| value.host())
        .unwrap_or("localhost");
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("http://{host}:{port}/")
}

async fn css() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        CSS,
    )
}

async fn js() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        JS,
    )
}

async fn operations_js() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        OPERATIONS_JS,
    )
}

async fn shares_js() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        SHARES_JS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn people_page(connection: Option<crate::file_service::Connection>) -> String {
        console_page("people", connection, true)
    }

    fn console_page(
        page: &'static str,
        connection: Option<crate::file_service::Connection>,
        directory: bool,
    ) -> String {
        let account = crate::directory::Account {
            name: "hongtien".into(),
            enabled: true,
            staff: true,
            managed_guid: Some("0123456789abcdef0123456789abcdef".into()),
            memberships: vec!["Office Editors".into()],
        };
        let member_folders = page == "shares" && connection.is_some();
        ConsoleTemplate {
            signed_in: true,
            backup: None,
            directory_enabled: true,
            account_writes: true,
            share_writes: false,
            share_controls: false,
            inventory: directory.then(|| crate::directory::Inventory {
                accounts: vec![account],
                groups: vec!["Office Editors".into()],
                managed_groups: ["Office Viewers", "Office Editors", "Public Editors"]
                    .into_iter()
                    .map(|name| crate::admin_worker::GroupInput {
                        guid: "0".repeat(32),
                        name: name.into(),
                    })
                    .collect(),
                limited: false,
            }),
            connection,
            member_folders,
            shares: crate::shares::Inventory::Disconnected,
            operation_csrf: "00".into(),
            runner_restart: false,
            smb_restart: false,
            app_restarts: false,
            page,
            title: "Console",
            description: "Who can sign in.",
            hostname: "smolofis".into(),
            phase: "ready",
            phase_title: "",
            phase_detail: "",
            phase_label: "",
            online: 0,
            total: 0,
            cpu: String::new(),
            cpu_pct: 0,
            memory: String::new(),
            mem_pct: 0,
            disk: String::new(),
            disk_pct: 0,
            uptime: String::new(),
            image_version: String::new(),
            boot_mode: String::new(),
            tailscale_ip: String::new(),
            services: Vec::new(),
        }
        .render()
        .unwrap()
    }

    #[test]
    fn shared_folders_tell_the_truth_from_the_file_service() {
        let html = console_page("shares", Some(crate::file_service::tests::sample()), true);
        assert!(!html.contains("aren’t connected"));
        assert!(html.contains("<h2 id=\"folder-1\">Office</h2>"));
        assert!(html.contains("<dt>Can edit</dt><dd>hongtien</dd>"));
        assert!(html.contains("<dt>Can view</dt><dd>No one else.</dd>"));
        assert!(html.contains(
            "<dt>Without signing in</dt><dd>Anyone on the office network can view.</dd>"
        ));
        assert!(html.contains(r"<code>\\192.168.1.17\Public</code>"));
        assert!(html.contains(r#"href="/console/people""#));
        // Without the directory the page names the groups instead of guessing.
        let html = console_page("shares", Some(crate::file_service::tests::sample()), false);
        assert!(
            html.contains("Members of Office Editors") && html.contains("Names are unavailable")
        );
        // Without the file service's configuration, the old state stays.
        let html = console_page("shares", None, true);
        assert!(html.contains("aren’t connected"));
        let home = console_page("home", Some(crate::file_service::tests::sample()), true);
        assert!(
            home.contains("2 folders")
                && !home.contains("Not connected</span><svg class=\"icon task-arrow\"")
        );
    }

    #[test]
    fn people_shows_the_sign_in_user_name_and_folder_addresses() {
        let connection = crate::file_service::tests::sample();
        let html = people_page(Some(connection));
        assert!(html.contains(r#"data-signin-domain="SMOLOFIS""#));
        assert!(html.contains(r"<code>SMOLOFIS\hongtien</code>"));
        assert!(html.contains(r"<code>\\192.168.1.17\Office</code>"));
        assert!(html.contains("<code>smb://192.168.1.17/Public</code>"));
        assert!(html.contains("How hongtien connects"));
        // Without the file service's connection details nothing is guessed.
        let html = people_page(None);
        assert!(!html.contains("data-signin-domain") && !html.contains("connects</h3>"));
        assert!(html.contains("They sign in to shared folders with this username and password."));
    }

    #[test]
    fn service_links_use_custom_domain_for_matching_console_host() {
        let cfg = crate::domain::DomainConfig {
            version: 1,
            base_domain: "office.example.com".into(),
            gitea_cookie_secure: true,
            services: crate::domain::DomainServices {
                console: "office.example.com".into(),
                gitea: "git.office.example.com".into(),
                coolify: "coolify.office.example.com".into(),
            },
        };
        let mut custom_headers = HeaderMap::new();
        custom_headers.insert(header::HOST, "office.example.com".parse().unwrap());
        assert_eq!(
            service_url(&custom_headers, "gitea", 3000, Some(&cfg)),
            "https://git.office.example.com/"
        );
        assert_eq!(
            service_url(&custom_headers, "coolify", 8000, Some(&cfg)),
            "https://coolify.office.example.com/"
        );

        let mut ts_headers = HeaderMap::new();
        ts_headers.insert(header::HOST, "smolofis.tailnet.ts.net".parse().unwrap());
        assert_eq!(
            service_url(&ts_headers, "gitea", 3000, Some(&cfg)),
            "http://smolofis.tailnet.ts.net:3000/"
        );
    }

    #[test]
    fn service_links_replace_ports_and_handle_ipv6() {
        for (host, expected) in [
            ("127.0.0.1:8090", "http://127.0.0.1:3000/"),
            ("smolofis.local", "http://smolofis.local:3000/"),
            ("[::1]:8090", "http://[::1]:3000/"),
            ("bad host", "http://localhost:3000/"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, host.parse().unwrap());
            assert_eq!(app_url(&headers, 3000), expected);
        }
    }

    #[tokio::test]
    async fn preview_routes_are_absent_by_default_and_render_when_enabled() {
        for enabled in [false, true] {
            let mut config = crate::config::Config::from_env();
            config.console_enabled = enabled;
            config.bind_addr = "127.0.0.1:0".parse().unwrap();
            let state = Arc::new(AppState::new(config));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let app = routes(enabled, false).with_state(state);
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = reqwest::Client::new();
            for path in PAGES
                .iter()
                .copied()
                .chain(["/assets/console.css", "/assets/console.js"])
            {
                let response = client
                    .get(format!("http://{address}{path}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    if enabled {
                        StatusCode::OK
                    } else {
                        StatusCode::NOT_FOUND
                    },
                    "{path}"
                );
                if enabled && path.starts_with("/console") {
                    assert!(response
                        .headers()
                        .contains_key(header::CONTENT_SECURITY_POLICY));
                    let body = response.text().await.unwrap();
                    assert!(body.contains("Read-only preview"));
                    assert!(!body.contains("data-office-service="));
                    assert!(!body.contains("data-run-identity"));
                    assert!(body.contains("/assets/console.js"));
                }
            }
            assert_eq!(
                client
                    .get(format!("http://{address}/assets/operations.js"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND
            );
            server.abort();
        }
    }
}
