//! HTTP handlers: the Askama-rendered dashboard, the JSON state API the
//! frontend polls, embedded static assets (stylesheet + fonts, so the
//! appliance stays fully styled offline), and a liveness endpoint for
//! systemd/uptime checks.
//!
//! Host telemetry is only shown to loopback peers, signed-in administrators,
//! and on the Live USB image. Everyone else, including LAN visitors that
//! reach the panel through Traefik, gets a landing page and `/api/status`.

use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{ConnectInfo, FromRequestParts, Path, State};
use axum::http::{header, request::Parts, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Json, Response};
use serde_json::json;
use tracing::error;

use crate::system::{AppState, BootPhase, Metrics, ServiceStatus, Snapshot};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Stylesheet (compiled Tailwind + @font-face) baked into the binary so the
/// appliance needs no internet and no loose files on disk.
const APP_CSS: &[u8] = include_bytes!("../assets/app.css");

/// Vendored woff2 font files (latin subset), also baked in.
const FONTS: &[(&str, &[u8])] = &[
    (
        "chakra-petch-500.woff2",
        include_bytes!("../assets/fonts/chakra-petch-500.woff2"),
    ),
    (
        "chakra-petch-600.woff2",
        include_bytes!("../assets/fonts/chakra-petch-600.woff2"),
    ),
    (
        "chakra-petch-700.woff2",
        include_bytes!("../assets/fonts/chakra-petch-700.woff2"),
    ),
    (
        "ibm-plex-mono-400.woff2",
        include_bytes!("../assets/fonts/ibm-plex-mono-400.woff2"),
    ),
    (
        "ibm-plex-mono-500.woff2",
        include_bytes!("../assets/fonts/ibm-plex-mono-500.woff2"),
    ),
    (
        "ibm-plex-mono-600.woff2",
        include_bytes!("../assets/fonts/ibm-plex-mono-600.woff2"),
    ),
];

/// Assets are immutable for a given binary; let browsers cache them hard.
const CACHE_FOREVER: &str = "public, max-age=31536000, immutable";

/// Pre-formatted, template-friendly view of one core service.
struct ServiceCard {
    id: &'static str,
    name: &'static str,
    role: &'static str,
    health: &'static str,
    badge: &'static str,
    detail: String,
    /// Host-mapped port for the quick link; 0 means "no external UI".
    port: u16,
    /// Explicit HTTPS URL when served under a configured custom domain.
    url: Option<String>,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    phase: &'static str,
    phase_label: &'static str,
    hostname: String,
    image_version: String,
    boot_slot: String,
    cpu: String,
    mem_used: String,
    mem_total: String,
    mem_pct: u8,
    disk_used: String,
    disk_total: String,
    disk_pct: u8,
    uptime: String,
    load_one: String,
    tailscale_ip: Option<String>,
    services: Vec<ServiceCard>,
}

/// Status-only page for visitors who may not see host telemetry.
#[derive(Template)]
#[template(path = "landing.html")]
struct LandingTemplate {
    phase: &'static str,
    phase_label: &'static str,
    gitea_port: u16,
    coolify_port: u16,
    gitea_url: Option<String>,
    coolify_url: Option<String>,
}

/// The device web CA's public files, written by `smolofis-admin web-ca`.
const WEB_CA_PUBLIC: &str = "web-ca-public";

/// GET /trust: how to install the device web CA, with its fingerprint.
#[derive(Template)]
#[template(path = "trust.html")]
struct TrustTemplate {
    fingerprint: Option<String>,
    permitted: Option<String>,
}

fn web_ca_file(state: &AppState, name: &str) -> Option<Vec<u8>> {
    let base = state.config.data_path.as_deref()?.join(WEB_CA_PUBLIC);
    std::fs::read(base.join(name)).ok()
}

/// A SHA-256 fingerprint as `AA:BB:...`, or nothing if the file is not one.
fn parse_fingerprint(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?.trim();
    let pairs: Vec<&str> = text.split(':').collect();
    (pairs.len() == 32
        && pairs
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())))
    .then(|| text.to_ascii_uppercase())
}

pub async fn trust(State(state): State<Arc<AppState>>) -> Response {
    let fingerprint =
        web_ca_file(&state, "fingerprint.txt").and_then(|raw| parse_fingerprint(&raw));
    let permitted = web_ca_file(&state, "permitted.txt").and_then(|raw| {
        let text = std::str::from_utf8(&raw).ok()?;
        let names: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        (!names.is_empty()).then(|| names.join(", "))
    });
    render(
        TrustTemplate {
            fingerprint,
            permitted,
        }
        .render(),
    )
}

/// GET /trust/{file}: the CA certificate or the Apple configuration profile.
pub async fn trust_file(State(state): State<Arc<AppState>>, Path(file): Path<String>) -> Response {
    let content_type = match file.as_str() {
        "smolofis-ca.crt" => "application/x-x509-ca-cert",
        "smolofis-ca.mobileconfig" => "application/x-apple-aspen-config",
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    match web_ca_file(&state, &file) {
        Some(body) => (
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Whether the requester may see host telemetry.
///
/// Full access needs a loopback TCP peer (an SSH tunnel, a local tool, the
/// Tailscale Serve proxy in front of the private console) or a session the
/// authentication guard has already verified. A missing peer address fails
/// closed. Requests that Traefik forwards arrive from a Docker bridge
/// address, so LAN visitors never count as local.
pub struct Exposure {
    full: bool,
}

impl<S: Send + Sync> FromRequestParts<S> for Exposure {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let admin = parts
            .extensions
            .get::<crate::auth::VerifiedAdmin>()
            .is_some();
        let local = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|ConnectInfo(peer)| peer.ip().to_canonical().is_loopback());
        Ok(Self {
            full: admin || local,
        })
    }
}

impl Exposure {
    /// The Live USB image has no data partition or device secrets, and its
    /// dashboard exists for installation diagnostics.
    fn shows_telemetry(&self, snap: &Snapshot) -> bool {
        self.full || snap.phase == BootPhase::Live
    }
}

/// GET / — server-renders the full dashboard with current values so the
/// first paint is real data; the embedded script keeps it live afterwards.
/// Visitors without telemetry access get the landing page instead.
pub async fn dashboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    exposure: Exposure,
) -> Response {
    let snap = state.snapshot().await;
    let custom_domain = crate::domain::load();
    let host_header = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let custom_urls = crate::domain::service_urls_for_host(custom_domain.as_ref(), host_header);
    if !exposure.shows_telemetry(&snap) {
        let landing = LandingTemplate {
            phase: snap.phase.as_str(),
            phase_label: landing_label(snap.phase),
            gitea_port: state.config.gitea_public_port,
            coolify_port: state.config.coolify_public_port,
            gitea_url: custom_urls.as_ref().map(|u| u.gitea.clone()),
            coolify_url: custom_urls.as_ref().map(|u| u.coolify.clone()),
        };
        return render(landing.render());
    }
    let m = &snap.metrics;
    let template = DashboardTemplate {
        phase: snap.phase.as_str(),
        phase_label: snap.phase.label(),
        hostname: m.hostname.clone(),
        image_version: state.config.image_version.clone(),
        boot_slot: slot_label(&state),
        cpu: format!("{:.1}", m.cpu_percent),
        mem_used: fmt_gib(m.mem_used),
        mem_total: fmt_gib(m.mem_total),
        mem_pct: pct(m.mem_used, m.mem_total),
        disk_used: fmt_gib(m.disk_used),
        disk_total: fmt_gib(m.disk_total),
        disk_pct: pct(m.disk_used, m.disk_total),
        uptime: fmt_uptime(m.uptime_secs),
        load_one: format!("{:.2}", m.load_one),
        tailscale_ip: m.tailscale_ip.clone(),
        services: service_cards(&state, &snap, custom_urls.as_ref()),
    };
    render(template.render())
}

fn render(result: askama::Result<String>) -> Response {
    match result {
        Ok(html) => Html(html).into_response(),
        Err(err) => {
            error!(%err, "dashboard template render failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "template render error").into_response()
        }
    }
}

fn landing_label(phase: BootPhase) -> &'static str {
    match phase {
        BootPhase::Initializing => "Starting up",
        BootPhase::Ready => "Running normally",
        BootPhase::Degraded => "Needs attention",
        BootPhase::Live => "Running from USB",
    }
}

/// GET /api/state — full machine-readable snapshot, polled by the frontend.
/// Returns 404 to requesters without telemetry access.
pub async fn api_state(State(state): State<Arc<AppState>>, exposure: Exposure) -> Response {
    let snap = state.snapshot().await;
    if !exposure.shows_telemetry(&snap) {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(state_payload(&state, &snap)).into_response()
}

/// GET /api/status — readiness for anyone: the boot phase and each core
/// service's health. Gitea and Coolify already answer on their own public
/// ports, so this reveals nothing a LAN visitor could not probe directly.
pub async fn api_status(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let snap = state.snapshot().await;
    Json(status_payload(&snap))
}

fn status_payload(snap: &Snapshot) -> serde_json::Value {
    let services: Vec<_> = snap
        .services
        .iter()
        .map(|s| json!({ "id": s.id, "health": s.health }))
        .collect();
    json!({ "phase": snap.phase, "services": services })
}

pub(crate) fn state_payload(state: &AppState, snap: &crate::system::Snapshot) -> serde_json::Value {
    json!({
        "phase": snap.phase,
        "phase_label": snap.phase.label(),
        "services": snap.services,
        "metrics": api_metrics(&snap.metrics),
        "updated_at": snap.updated_at,
        "panel": {
            "version": VERSION,
            "image_version": state.config.image_version,
            "boot_slot": state.config.boot_slot,
        },
        "links": {
            "gitea_port": state.config.gitea_public_port,
            "coolify_port": state.config.coolify_public_port,
        },
    })
}

/// GET /healthz — liveness for external monitors.
pub async fn healthz() -> &'static str {
    "ok"
}

/// GET /assets/app.css — the embedded stylesheet.
pub async fn asset_css() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, CACHE_FOREVER),
        ],
        APP_CSS,
    )
}

/// GET /assets/fonts/{file} — embedded woff2 fonts.
pub async fn asset_font(Path(file): Path<String>) -> Response {
    match FONTS.iter().find(|(name, _)| *name == file) {
        Some((_, bytes)) => (
            [
                (header::CONTENT_TYPE, "font/woff2"),
                (header::CACHE_CONTROL, CACHE_FOREVER),
            ],
            *bytes,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "unknown font asset").into_response(),
    }
}

fn slot_label(state: &AppState) -> String {
    state
        .config
        .boot_slot
        .clone()
        .unwrap_or_else(|| "live".to_string())
}

fn api_metrics(m: &Metrics) -> serde_json::Value {
    json!({
        "cpu_percent": m.cpu_percent,
        "mem_used": m.mem_used,
        "mem_total": m.mem_total,
        "mem_pct": pct(m.mem_used, m.mem_total),
        "mem_used_h": fmt_gib(m.mem_used),
        "mem_total_h": fmt_gib(m.mem_total),
        "disk_used": m.disk_used,
        "disk_total": m.disk_total,
        "disk_pct": pct(m.disk_used, m.disk_total),
        "disk_used_h": fmt_gib(m.disk_used),
        "disk_total_h": fmt_gib(m.disk_total),
        "uptime_secs": m.uptime_secs,
        "uptime_h": fmt_uptime(m.uptime_secs),
        "load_one": m.load_one,
        "hostname": m.hostname,
        "tailscale_ip": m.tailscale_ip,
        "persistent": m.persistent,
    })
}

fn service_cards(
    state: &AppState,
    snap: &Snapshot,
    custom_urls: Option<&crate::domain::ServiceUrls>,
) -> Vec<ServiceCard> {
    snap.services
        .iter()
        .map(|s: &ServiceStatus| ServiceCard {
            id: s.id,
            name: s.name,
            role: s.role,
            health: s.health.as_str(),
            badge: match s.health.as_str() {
                "online" => "ONLINE",
                "offline" => "OFFLINE",
                _ => "STARTING",
            },
            detail: s.detail.clone(),
            port: match s.id {
                "gitea" => state.config.gitea_public_port,
                "coolify" => state.config.coolify_public_port,
                _ => 0,
            },
            url: custom_urls.and_then(|urls| match s.id {
                "gitea" => Some(urls.gitea.clone()),
                "coolify" => Some(urls.coolify.clone()),
                _ => None,
            }),
        })
        .collect()
}

pub(crate) fn pct(used: u64, total: u64) -> u8 {
    if total == 0 {
        return 0;
    }
    ((used as f64 / total as f64) * 100.0)
        .round()
        .clamp(0.0, 100.0) as u8
}

pub(crate) fn fmt_gib(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / 1_073_741_824.0)
}

pub(crate) fn fmt_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m {}s", secs % 60)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn fingerprints_must_be_sha256_hex_pairs() {
        let good = (0..32)
            .map(|i| format!("{i:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(
            parse_fingerprint(format!("{good}\n").as_bytes()),
            Some(good.to_ascii_uppercase())
        );
        assert_eq!(parse_fingerprint(b"<script>"), None);
        assert_eq!(parse_fingerprint(&good.as_bytes()[..good.len() - 3]), None);
    }

    use super::*;

    use axum::routing::get;
    use axum::Router;

    const LAN_PEER: &str = "192.0.2.10:51234";
    const SECRET_HOST: &str = "office-box-7f3a";
    const SECRET_TAILNET: &str = "100.64.0.99";

    #[derive(Clone, Copy)]
    enum Peer {
        /// The real loopback address from `into_make_service_with_connect_info`.
        Loopback,
        /// A LAN visitor, as Traefik or another host would appear.
        Lan,
        /// No connection info at all, which must fail closed.
        Unknown,
    }

    async fn serve(peer: Peer, phase: BootPhase) -> (String, tokio::task::JoinHandle<()>) {
        let mut config = crate::config::Config::from_env();
        config.bind_addr = "127.0.0.1:0".parse().unwrap();
        let state = Arc::new(AppState::new(config));
        state
            .edit_snapshot(|snap| {
                snap.phase = phase;
                snap.metrics.hostname = SECRET_HOST.to_string();
                snap.metrics.tailscale_ip = Some(SECRET_TAILNET.to_string());
            })
            .await;
        let mut app = Router::new()
            .route("/", get(dashboard))
            .route("/api/state", get(api_state))
            .route("/api/status", get(api_status))
            .with_state(state);
        if matches!(peer, Peer::Lan) {
            app = app.layer(axum::middleware::from_fn(
                |mut request: axum::extract::Request, next: axum::middleware::Next| async move {
                    request
                        .extensions_mut()
                        .insert(ConnectInfo(LAN_PEER.parse::<SocketAddr>().unwrap()));
                    next.run(request).await
                },
            ));
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            match peer {
                Peer::Unknown => axum::serve(listener, app).await.unwrap(),
                _ => axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap(),
            }
        });
        (base, task)
    }

    async fn get_text(url: String) -> (StatusCode, String) {
        let response = reqwest::get(url).await.unwrap();
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
        (status, response.text().await.unwrap())
    }

    #[tokio::test]
    async fn lan_visitors_get_the_landing_page_without_telemetry() {
        for peer in [Peer::Lan, Peer::Unknown] {
            for phase in [
                BootPhase::Initializing,
                BootPhase::Ready,
                BootPhase::Degraded,
            ] {
                let (base, task) = serve(peer, phase).await;
                let (status, page) = get_text(format!("{base}/")).await;
                assert_eq!(status, StatusCode::OK);
                assert!(page.contains("Your office server."), "{page}");
                assert!(!page.contains(SECRET_HOST) && !page.contains(SECRET_TAILNET));
                let (status, _) = get_text(format!("{base}/api/state")).await;
                assert_eq!(status, StatusCode::NOT_FOUND);
                task.abort();
            }
        }
    }

    #[tokio::test]
    async fn status_reports_only_phase_and_service_health() {
        let (base, task) = serve(Peer::Lan, BootPhase::Ready).await;
        let (status, body) = get_text(format!("{base}/api/status")).await;
        assert_eq!(status, StatusCode::OK);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(object.len(), 2, "{body}");
        assert_eq!(value["phase"], "ready");
        for service in value["services"].as_array().unwrap() {
            let keys: Vec<_> = service.as_object().unwrap().keys().cloned().collect();
            assert_eq!(keys, ["health", "id"]);
        }
        assert!(!body.contains(SECRET_HOST) && !body.contains(SECRET_TAILNET));
        task.abort();
    }

    #[tokio::test]
    async fn loopback_peers_keep_full_telemetry() {
        let (base, task) = serve(Peer::Loopback, BootPhase::Ready).await;
        let (status, page) = get_text(format!("{base}/")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            page.contains(SECRET_HOST),
            "dashboard should render for loopback"
        );
        let (status, body) = get_text(format!("{base}/api/state")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(SECRET_TAILNET));
        task.abort();
    }

    #[tokio::test]
    async fn live_usb_keeps_full_telemetry_for_lan_visitors() {
        let (base, task) = serve(Peer::Lan, BootPhase::Live).await;
        let (status, body) = get_text(format!("{base}/api/state")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"phase\":\"live\""), "{body}");
        let (_, page) = get_text(format!("{base}/")).await;
        assert!(page.contains(SECRET_HOST));
        task.abort();
    }

    #[test]
    fn pct_is_zero_when_total_is_zero() {
        assert_eq!(pct(0, 0), 0);
        assert_eq!(pct(5, 0), 0);
    }

    #[test]
    fn pct_rounds_to_nearest_whole_percent() {
        assert_eq!(pct(1, 2), 50);
        assert_eq!(pct(3, 4), 75);
        assert_eq!(pct(1, 3), 33);
    }

    #[test]
    fn pct_clamps_to_100() {
        assert_eq!(pct(10, 5), 100);
    }

    #[test]
    fn fmt_gib_converts_bytes_to_gibibytes() {
        assert_eq!(fmt_gib(0), "0.0");
        assert_eq!(fmt_gib(1_073_741_824), "1.0");
        assert_eq!(fmt_gib(8_589_934_592), "8.0");
    }

    #[test]
    fn fmt_uptime_picks_the_right_granularity() {
        assert_eq!(fmt_uptime(0), "0m 0s");
        assert_eq!(fmt_uptime(90), "1m 30s");
        assert_eq!(fmt_uptime(3_661), "1h 1m");
        assert_eq!(fmt_uptime(90_061), "1d 1h 1m");
    }
}
