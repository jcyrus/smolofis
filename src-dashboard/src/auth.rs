//! Directory sessions with per-request role verification.
use crate::{
    directory::{AdDirectory, Directory, DirectoryConfig, Identity, PasswordError, Profile, Role},
    system::AppState,
};
use anyhow::Context;
use askama::Template;
use axum::{
    extract::{DefaultBodyLimit, Extension, Request},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Router,
};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const SESSION_COOKIE: &str = "smolofis_session";
const LOGIN_COOKIE: &str = "smolofis_login";
const IDLE: Duration = Duration::from_secs(1800);
const ABSOLUTE: Duration = Duration::from_secs(28800);
const DIRECTORY_TIMEOUT: Duration = Duration::from_secs(5);
/// A password change makes two connections, so it gets longer than a check.
const PASSWORD_TIMEOUT: Duration = Duration::from_secs(10);
const CAPACITY: usize = 256;

const MAX_ORIGINS: usize = 8;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    origins: Option<Vec<String>>,
    directory: DirectoryConfig,
}

/// The configured console origins: `origins` (a list), or the legacy single
/// `origin`. Exactly one of the two must be present. Enrollment binds the
/// configuration file's digest, so a changed list needs a new enrollment.
pub(crate) fn configured_origins(
    origin: Option<String>,
    origins: Option<Vec<String>>,
) -> anyhow::Result<Vec<String>> {
    let list = match (origin, origins) {
        (Some(origin), None) => vec![origin],
        (None, Some(origins)) => origins,
        _ => anyhow::bail!("set either origin or origins in the authentication configuration"),
    };
    anyhow::ensure!(
        !list.is_empty() && list.len() <= MAX_ORIGINS,
        "configure between 1 and {MAX_ORIGINS} console origins"
    );
    let mut sorted = list.clone();
    sorted.sort_unstable();
    sorted.dedup();
    anyhow::ensure!(
        sorted.len() == list.len(),
        "console origins must be distinct"
    );
    Ok(list)
}

#[derive(Clone)]
struct Session {
    generation: Option<String>,
    identity: Identity,
    /// The name typed at sign-in: the key of the shared attempt limit.
    username: String,
    csrf: String,
    created: Instant,
    last_used: Instant,
}
#[derive(Clone)]
pub(crate) struct VerifiedAdmin {
    identity: Identity,
    csrf: String,
    generation: Option<String>,
}
impl VerifiedAdmin {
    pub(crate) fn csrf(&self) -> &str {
        &self.csrf
    }
    pub(crate) fn guid(&self) -> String {
        self.identity
            .0
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

/// Any signed-in person, administrator or staff, acting on their own account.
#[derive(Clone)]
pub(crate) struct SignedIn {
    identity: Identity,
    username: String,
    csrf: String,
    generation: Option<String>,
    session: [u8; 32],
    role: Role,
}
impl SignedIn {
    pub(crate) fn csrf(&self) -> &str {
        &self.csrf
    }
    pub(crate) fn is_admin(&self) -> bool {
        self.role == Role::Admin
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PasswordFailure {
    Throttled,
    Directory(PasswordError),
}

struct Attempt {
    start: Instant,
    count: u32,
}
struct Store {
    sessions: HashMap<[u8; 32], Session>,
    attempts: HashMap<String, Attempt>,
    global: Attempt,
    last_revocation: Option<Instant>,
}

pub struct Auth {
    audit: Option<crate::audit::Audit>,
    enrollment: Option<crate::enrollment::Gate>,
    /// Canonical origins and their `host[:port]` authorities, index-aligned.
    origins: Vec<String>,
    authorities: Vec<String>,
    secure: bool,
    directory: Arc<dyn Directory>,
    store: Mutex<Store>,
    slots: tokio::sync::Semaphore,
}

fn token() -> Result<String, StatusCode> {
    let mut bytes = [0; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}
fn key(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}
fn valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|c| c.is_ascii_hexdigit())
}

// Ambiguous duplicate cookies are rejected rather than choosing an attacker-
// controlled ordering. Request headers never reach logs.
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        for pair in value.to_str().ok()?.split(';') {
            if let Some((key, value)) = pair.trim().split_once('=') {
                if key == name {
                    if found.is_some() || !valid_token(value) {
                        return None;
                    }
                    found = Some(value.to_owned());
                }
            }
        }
    }
    found
}

impl Auth {
    pub fn load(path: &Path) -> anyhow::Result<Arc<Self>> {
        Self::load_with_enrollment(path, None)
    }

    pub fn load_with_enrollment(path: &Path, state: Option<&Path>) -> anyhow::Result<Arc<Self>> {
        let bytes = if state.is_some() {
            crate::enrollment::read_configuration(path)?
        } else {
            std::fs::read(path).context("read authentication configuration")?
        };
        let config: FileConfig =
            serde_json::from_slice(&bytes).context("invalid authentication configuration")?;
        if state.is_some() {
            crate::enrollment::require_trusted_file(&config.directory.ca_file)?;
            crate::enrollment::require_trusted_file(&config.directory.reader_password_file)?;
        }
        let directory = Arc::new(AdDirectory::new(config.directory)?);
        let mut auth = Self::new(
            configured_origins(config.origin, config.origins)?,
            directory,
        )?;
        if let Some(path) = std::env::var_os("SMOLOFIS_AUDIT_FILE") {
            auth.audit = Some(crate::audit::Audit::open(Path::new(&path))?);
        }
        auth.enrollment = state
            .map(|state| crate::enrollment::Gate::load(state, path, &bytes))
            .transpose()?;
        Ok(Arc::new(auth))
    }

    fn new(origins: Vec<String>, directory: Arc<dyn Directory>) -> anyhow::Result<Self> {
        let origins = configured_origins(None, Some(origins))?;
        let mut authorities = Vec::with_capacity(origins.len());
        let mut schemes = Vec::with_capacity(origins.len());
        for origin in &origins {
            let url = url::Url::parse(origin)?;
            anyhow::ensure!(
                url.origin().ascii_serialization() == *origin
                    && matches!(url.scheme(), "https" | "http"),
                "auth origin must be a canonical HTTP(S) origin without a trailing slash"
            );
            let local = url.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            anyhow::ensure!(
                url.scheme() == "https" || local,
                "HTTP auth is restricted to local development"
            );
            authorities.push(
                origin
                    .split_once("://")
                    .context("missing auth origin scheme")?
                    .1
                    .to_owned(),
            );
            schemes.push(url.scheme() == "https");
        }
        // Cookies are either all Secure or none, so the schemes must agree.
        anyhow::ensure!(
            schemes.iter().all(|&https| https == schemes[0]),
            "console origins must all use HTTPS, or all be local HTTP"
        );
        Ok(Self {
            audit: None,
            enrollment: None,
            secure: schemes[0],
            origins,
            authorities,
            directory,
            store: Mutex::new(Store {
                sessions: HashMap::new(),
                attempts: HashMap::new(),
                global: Attempt {
                    start: Instant::now(),
                    count: 0,
                },
                last_revocation: None,
            }),
            slots: tokio::sync::Semaphore::new(8),
        })
    }

    fn set_cookie(&self, response: &mut Response, name: &str, value: &str, age: u32) {
        let secure = if self.secure { "; Secure" } else { "" };
        let value =
            format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}");
        response.headers_mut().append(
            header::SET_COOKIE,
            value.parse().expect("generated cookie is ASCII"),
        );
    }

    /// The request's Origin is a configured origin, and it is the origin of the
    /// host the request was sent to: a page served from one console address
    /// cannot submit to another.
    fn same_origin(&self, headers: &HeaderMap) -> bool {
        let origin = headers.get(header::ORIGIN).and_then(|h| h.to_str().ok());
        let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
        match (origin, host) {
            (Some(origin), Some(host)) => self
                .origins
                .iter()
                .zip(&self.authorities)
                .any(|(known, authority)| known == origin && authority == host),
            _ => false,
        }
    }

    fn known_host(&self, host: Option<&str>) -> bool {
        host.is_some_and(|host| self.authorities.iter().any(|authority| authority == host))
    }

    fn allow_attempt(&self, username: &str) -> bool {
        let now = Instant::now();
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        store
            .attempts
            .retain(|_, attempt| now.duration_since(attempt.start) < Duration::from_secs(60));
        if now.duration_since(store.global.start) >= Duration::from_secs(60) {
            store.global = Attempt {
                start: now,
                count: 0,
            };
        }
        if store.global.count >= 20 || store.attempts.len() >= CAPACITY {
            return false;
        }
        store.global.count += 1;
        let attempt = store
            .attempts
            .entry(username.to_ascii_lowercase())
            .or_insert(Attempt {
                start: now,
                count: 0,
            });
        attempt.count += 1;
        attempt.count <= 5
    }

    async fn session(&self, headers: &HeaderMap) -> Result<([u8; 32], Session, Role), StatusCode> {
        let generation = self.generation()?;
        let token = cookie(headers, SESSION_COOKIE).ok_or(StatusCode::UNAUTHORIZED)?;
        let digest = key(&token);
        let now = Instant::now();
        let session = {
            let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
            store.sessions.retain(|_, session| {
                session.generation == generation
                    && now.duration_since(session.last_used) < IDLE
                    && now.duration_since(session.created) < ABSOLUTE
            });
            store
                .sessions
                .get(&digest)
                .cloned()
                .ok_or(StatusCode::UNAUTHORIZED)?
        };
        if session.generation != generation {
            self.store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .remove(&digest);
            return Err(StatusCode::UNAUTHORIZED);
        }
        let _slot = self
            .slots
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let role = match tokio::time::timeout(
            DIRECTORY_TIMEOUT,
            self.directory.authorized(&session.identity),
        )
        .await
        {
            Ok(Ok(Some(role))) => role,
            Ok(Ok(None)) => {
                self.revoke_sessions(&session.identity)?;
                return Err(StatusCode::UNAUTHORIZED);
            }
            _ => return Err(StatusCode::SERVICE_UNAVAILABLE),
        };
        if self.generation()? != generation {
            return Err(StatusCode::UNAUTHORIZED);
        }
        // Concurrent logout must win over a request that was checking LDAP.
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let current = store
            .sessions
            .get_mut(&digest)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if current.created.elapsed() >= ABSOLUTE || current.last_used.elapsed() >= IDLE {
            return Err(StatusCode::UNAUTHORIZED);
        }
        current.last_used = Instant::now();
        Ok((digest, session, role))
    }

    pub(crate) fn revoke_sessions(&self, identity: &Identity) -> Result<(), StatusCode> {
        self.revoke_sessions_except(identity, None)
    }

    fn revoke_sessions_except(
        &self,
        identity: &Identity,
        keep: Option<&[u8; 32]>,
    ) -> Result<(), StatusCode> {
        let removed = {
            let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
            store.last_revocation = Some(Instant::now());
            let previous = store.sessions.len();
            store
                .sessions
                .retain(|key, session| &session.identity != identity || Some(key) == keep);
            previous != store.sessions.len()
        };
        if removed {
            tracing::info!(event = "session_revoked", "sessions revoked");
            self.record(crate::audit::Event::SessionRevoked, Some(identity))?;
        }
        Ok(())
    }

    fn record(
        &self,
        event: crate::audit::Event,
        identity: Option<&Identity>,
    ) -> Result<(), StatusCode> {
        if let Some(audit) = &self.audit {
            audit
                .record(event, identity)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        }
        Ok(())
    }
    fn generation(&self) -> Result<Option<String>, StatusCode> {
        self.enrollment
            .as_ref()
            .map(|gate| gate.generation())
            .transpose()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    pub fn require_secure_enrolled(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.secure && self.enrollment.is_some(),
            "private HTTPS requires secure authentication and local enrollment"
        );
        self.generation()
            .map_err(|_| anyhow::anyhow!("local enrollment is locked or unavailable"))?;
        Ok(())
    }

    pub fn private_transport_origin(&self) -> anyhow::Result<&str> {
        self.require_secure_enrolled()?;
        tailnet_origin(&self.origins)
    }
}

/// Tailscale Serve publishes exactly one origin: the node's MagicDNS name.
fn tailnet_origin(origins: &[String]) -> anyhow::Result<&str> {
    let mut tailnet = origins
        .iter()
        .filter(|origin| crate::transport::private_host(origin).is_ok());
    let origin = tailnet
        .next()
        .context("no console origin is this node's MagicDNS name under ts.net")?;
    anyhow::ensure!(
        tailnet.next().is_none(),
        "configure only one console origin under ts.net"
    );
    Ok(origin)
}

pub async fn verify_first_admin(
    path: &Path,
    username: &str,
    password: &str,
) -> anyhow::Result<Identity> {
    let config: FileConfig = serde_json::from_slice(&crate::enrollment::read_configuration(path)?)?;
    crate::enrollment::require_trusted_file(&config.directory.ca_file)?;
    crate::enrollment::require_trusted_file(&config.directory.reader_password_file)?;
    let auth = Auth::load(path)?;
    tokio::time::timeout(
        DIRECTORY_TIMEOUT,
        auth.directory.authenticate(username, password),
    )
    .await
    .map_err(|_| anyhow::anyhow!("directory verification timed out"))?
    .ok()
    // Staff can sign in too, but only an administrator may enroll the device.
    .and_then(|(identity, role)| (role == Role::Admin).then_some(identity))
    .context("directory administrator verification failed")
}

impl Auth {
    pub(crate) async fn directory_inventory(
        &self,
        admin: &VerifiedAdmin,
    ) -> Result<crate::directory::Inventory, ()> {
        let _slot = self.slots.try_acquire().map_err(|_| ())?;
        let inventory = tokio::time::timeout(DIRECTORY_TIMEOUT, self.directory.inventory())
            .await
            .map_err(|_| ())??;
        if self.generation().map_err(|_| ())? != admin.generation {
            return Err(());
        }
        Ok(inventory)
    }

    pub(crate) fn authorize_operation(
        &self,
        headers: &HeaderMap,
        admin: &VerifiedAdmin,
        csrf: &str,
    ) -> Result<(), StatusCode> {
        self.authorize_form(headers, &admin.csrf, &admin.generation, csrf)
    }

    /// The same checks for a person changing their own account.
    pub(crate) fn authorize_self(
        &self,
        headers: &HeaderMap,
        person: &SignedIn,
        csrf: &str,
    ) -> Result<(), StatusCode> {
        self.authorize_form(headers, &person.csrf, &person.generation, csrf)
    }

    fn authorize_form(
        &self,
        headers: &HeaderMap,
        expected: &str,
        generation: &Option<String>,
        csrf: &str,
    ) -> Result<(), StatusCode> {
        if !self.same_origin(headers) || !valid_token(csrf) || expected != csrf {
            return Err(StatusCode::FORBIDDEN);
        }
        if &self.generation()? != generation {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok(())
    }

    pub(crate) async fn profile(&self, person: &SignedIn) -> Result<Profile, ()> {
        let _slot = self.slots.try_acquire().map_err(|_| ())?;
        tokio::time::timeout(DIRECTORY_TIMEOUT, self.directory.profile(&person.identity))
            .await
            .map_err(|_| ())?
    }

    /// Change the person's own password with their current one, then end their
    /// other sessions. Attempts share the sign-in limit, so a stolen session
    /// gives no extra guesses at the password.
    pub(crate) async fn change_password(
        &self,
        person: &SignedIn,
        current: &str,
        new: &str,
    ) -> Result<(), PasswordFailure> {
        if !self.allow_attempt(&person.username) {
            return Err(PasswordFailure::Throttled);
        }
        let _slot = self
            .slots
            .try_acquire()
            .map_err(|_| PasswordFailure::Directory(PasswordError::Unavailable))?;
        let result = tokio::time::timeout(
            PASSWORD_TIMEOUT,
            self.directory
                .change_password(&person.identity, current, new),
        )
        .await
        .unwrap_or(Err(PasswordError::Unknown));
        if matches!(result, Ok(()) | Err(PasswordError::Unknown)) {
            // The password may have changed, so sessions opened with the old one end.
            let revoked = self.revoke_sessions_except(&person.identity, Some(&person.session));
            let recorded = match result {
                Ok(()) => self.record(crate::audit::Event::PasswordChanged, Some(&person.identity)),
                Err(_) => Ok(()),
            };
            if revoked.and(recorded).is_err() {
                // The change cannot be undone, so report it truthfully anyway.
                tracing::error!("a password change could not be written to the audit log");
            }
        }
        if result.is_ok() {
            tracing::info!(
                event = "password_changed",
                "a person changed their password"
            );
        }
        result.map_err(PasswordFailure::Directory)
    }
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/login", get(login_page).post(login))
        .route("/auth/account", get(account))
        .route("/auth/logout", post(logout))
        .layer(DefaultBodyLimit::max(8192))
}

/// The only protected paths staff may open. Everything else needs an
/// administrator, so a route added later is closed to staff by default.
fn member_path(path: &str) -> bool {
    matches!(path, "/me" | "/me/" | "/me/password" | "/auth/account")
}

pub async fn guard(
    Extension(auth): Extension<Arc<Auth>>,
    mut request: Request,
    next: Next,
) -> Response {
    if request.uri().path() == "/healthz" && request.method() == Method::GET {
        return next.run(request).await;
    }
    if !auth.known_host(
        request
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok()),
    ) {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    let path = request.uri().path();
    let public = path == "/auth/login" || path == "/auth/logout" || path.starts_with("/assets/");
    let mut response = if public {
        next.run(request).await
    } else {
        match auth.session(request.headers()).await {
            Ok((_, _, Role::Member)) if path == "/" && request.method() == Method::GET => {
                Redirect::to("/me").into_response()
            }
            Ok((_, _, Role::Member)) if !member_path(path) => {
                (StatusCode::FORBIDDEN, "Only office administrators can open this page.")
                    .into_response()
            }
            Ok((key, session, role)) => {
                if role == Role::Admin {
                    request.extensions_mut().insert(VerifiedAdmin {
                        identity: session.identity.clone(),
                        csrf: session.csrf.clone(),
                        generation: session.generation.clone(),
                    });
                }
                request.extensions_mut().insert(SignedIn {
                    identity: session.identity,
                    username: session.username,
                    csrf: session.csrf,
                    generation: session.generation,
                    session: key,
                    role,
                });
                next.run(request).await
            }
            Err(StatusCode::UNAUTHORIZED)
                if request.method() == Method::GET && !path.starts_with("/api/") =>
            {
                Redirect::to("/auth/login").into_response()
            }
            Err(status) => (
                status,
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    "Account verification is unavailable or locked locally. Contact your appliance operator."
                } else {
                    "Sign-in required."
                },
            )
                .into_response(),
        }
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::REFERRER_POLICY, "same-origin".parse().unwrap());
    response
}

#[derive(Template)]
#[template(path = "auth.html")]
struct AuthTemplate<'a> {
    csrf: &'a str,
    error: &'a str,
    /// The signed-in person's role on the session page; `None` on the sign-in page.
    account: Option<Role>,
}
fn form(csrf: &str, error: &str, account: Option<Role>, status: StatusCode) -> Response {
    let mut response = match (AuthTemplate {
        csrf,
        error,
        account,
    })
    .render()
    {
        Ok(html) => (status, Html(html)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'".parse().unwrap());
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    response
}

async fn login_page(Extension(auth): Extension<Arc<Auth>>) -> Response {
    match token() {
        Ok(csrf) => {
            let mut response = form(&csrf, "", None, StatusCode::OK);
            auth.set_cookie(&mut response, LOGIN_COOKIE, &csrf, 600);
            response
        }
        Err(status) => status.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    username: String,
    password: String,
    csrf: String,
}
async fn login(
    Extension(auth): Extension<Arc<Auth>>,
    headers: HeaderMap,
    Form(input): Form<Login>,
) -> Response {
    let password = Zeroizing::new(input.password);
    if !auth.same_origin(&headers) || cookie(&headers, LOGIN_COOKIE).as_deref() != Some(&input.csrf)
    {
        return (
            StatusCode::FORBIDDEN,
            "Sign-in form expired. Reload the sign-in page and try again.",
        )
            .into_response();
    }
    if !crate::directory::valid_username(&input.username)
        || password.is_empty()
        || password.len() > 1024
    {
        return form(
            &input.csrf,
            "Sign-in failed. Check your username and password.",
            None,
            StatusCode::UNAUTHORIZED,
        );
    }
    if !auth.allow_attempt(&input.username) {
        let mut response = form(
            &input.csrf,
            "Too many sign-in attempts. Wait one minute and try again.",
            None,
            StatusCode::TOO_MANY_REQUESTS,
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, "60".parse().unwrap());
        return response;
    }
    let generation = match auth.generation() {
        Ok(generation) => generation,
        Err(status) => return (status, "Console access is locked or enrollment is unavailable. Contact your appliance operator.").into_response(),
    };
    let Ok(_slot) = auth.slots.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let started = Instant::now();
    let (identity, role) = match tokio::time::timeout(
        DIRECTORY_TIMEOUT,
        auth.directory.authenticate(&input.username, &password),
    )
    .await
    {
        Ok(Ok(found)) => found,
        _ => {
            tracing::info!(event = "login_denied", "sign-in failed");
            if let Err(status) = auth.record(crate::audit::Event::LoginDenied, None) {
                return status.into_response();
            }
            return form(&input.csrf, "Sign-in failed. Check your username and password. If the directory is unavailable, try again shortly.", None, StatusCode::UNAUTHORIZED);
        }
    };
    let (Ok(session_token), Ok(csrf)) = (token(), token()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if auth.generation().ok() != Some(generation.clone()) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let now = Instant::now();
    if let Err(status) = auth.record(crate::audit::Event::LoginAllowed, Some(&identity)) {
        return status.into_response();
    }
    {
        let mut store = auth.store.lock().unwrap_or_else(|e| e.into_inner());
        // An authentication already in flight must not publish a cookie after revocation.
        if store
            .last_revocation
            .is_some_and(|revoked| revoked >= started)
        {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        store.sessions.retain(|_, session| {
            session.generation == generation
                && now.duration_since(session.last_used) < IDLE
                && now.duration_since(session.created) < ABSOLUTE
        });
        if let Some(old) = cookie(&headers, SESSION_COOKIE) {
            store.sessions.remove(&key(&old));
        }
        if store.sessions.len() >= CAPACITY {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        store.sessions.insert(
            key(&session_token),
            Session {
                generation,
                identity,
                username: input.username,
                csrf,
                created: now,
                last_used: now,
            },
        );
    }
    tracing::info!(event = "login_allowed", "signed in");
    let mut response = Redirect::to(match role {
        Role::Admin => "/console",
        Role::Member => "/me",
    })
    .into_response();
    auth.set_cookie(
        &mut response,
        SESSION_COOKIE,
        &session_token,
        ABSOLUTE.as_secs() as u32,
    );
    auth.set_cookie(&mut response, LOGIN_COOKIE, "", 0);
    response
}

async fn account(Extension(auth): Extension<Arc<Auth>>, headers: HeaderMap) -> Response {
    match auth.session(&headers).await {
        Ok((_, session, role)) => form(&session.csrf, "", Some(role), StatusCode::OK),
        Err(status) => status.into_response(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Logout {
    csrf: String,
}
async fn logout(
    Extension(auth): Extension<Arc<Auth>>,
    headers: HeaderMap,
    Form(input): Form<Logout>,
) -> Response {
    // Logout remains possible when the directory is offline: revoke locally.
    if !auth.same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(token) = cookie(&headers, SESSION_COOKIE) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let mut store = auth.store.lock().unwrap_or_else(|e| e.into_inner());
    let Some(session) = store.sessions.get(&key(&token)) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !valid_token(&input.csrf) || session.csrf != input.csrf {
        return StatusCode::FORBIDDEN.into_response();
    }
    let identity = session.identity.clone();
    store.sessions.remove(&key(&token));
    let audit_result = auth.record(crate::audit::Event::Logout, Some(&identity));
    tracing::info!(event = "logout", "signed out");
    let mut response = Redirect::to("/auth/login").into_response();
    auth.set_cookie(&mut response, SESSION_COOKIE, "", 0);
    if audit_result.is_err() {
        *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};
    #[derive(Default)]
    struct LoginGate {
        authenticated: tokio::sync::Notify,
        finish: tokio::sync::Notify,
    }

    struct FakeDirectory(AtomicU8, AtomicU8, Option<LoginGate>);
    impl FakeDirectory {
        fn ready() -> Self {
            Self(AtomicU8::new(1), AtomicU8::new(1), None)
        }
    }
    impl Directory for FakeDirectory {
        fn inventory(&self) -> crate::directory::Outcome<'_, crate::directory::Inventory> {
            use crate::directory::{Account, Inventory};
            Box::pin(async move {
                match self.1.load(Ordering::SeqCst) {
                    0 => Ok(Inventory {
                        accounts: Vec::new(),
                        groups: Vec::new(),
                        managed_groups: Vec::new(),
                        limited: false,
                    }),
                    1 => Ok(Inventory {
                        accounts: vec![
                            Account {
                                name: "<example>".into(),
                                enabled: false,
                                staff: false,
                                managed_guid: None,
                                memberships: Vec::new(),
                            },
                            Account {
                                name: "office-example".into(),
                                enabled: true,
                                staff: true,
                                managed_guid: Some("cd".repeat(16)),
                                memberships: vec!["Office staff".into(), "Public Editors".into()],
                            },
                        ],
                        groups: vec!["Office staff".into(), "Public Editors".into()],
                        managed_groups: vec![
                            crate::admin_worker::GroupInput {
                                guid: "de".repeat(16),
                                name: "Office staff".into(),
                            },
                            crate::admin_worker::GroupInput {
                                guid: "ef".repeat(16),
                                name: "Public Editors".into(),
                            },
                        ],
                        limited: true,
                    }),
                    _ => Err(()),
                }
            })
        }
        fn authenticate<'a>(
            &'a self,
            username: &'a str,
            password: &'a str,
        ) -> crate::directory::Outcome<'a, (Identity, Role)> {
            Box::pin(async move {
                if password != "correct" || self.0.load(Ordering::SeqCst) != 1 {
                    return Err(());
                }
                let identity = match username {
                    "admin" => Ok((Identity([7; 16]), Role::Admin)),
                    "other-admin" => Ok((Identity([8; 16]), Role::Admin)),
                    "staff" => Ok((STAFF, Role::Member)),
                    _ => Err(()),
                }?;
                if let Some(gate) = &self.2 {
                    gate.authenticated.notify_one();
                    gate.finish.notified().await;
                }
                Ok(identity)
            })
        }
        fn authorized<'a>(
            &'a self,
            identity: &'a Identity,
        ) -> crate::directory::Outcome<'a, Option<Role>> {
            Box::pin(async move {
                match self.0.load(Ordering::SeqCst) {
                    1 if identity == &STAFF => Ok(Some(Role::Member)),
                    1 => Ok(Some(Role::Admin)),
                    0 => Ok(None),
                    _ => Err(()),
                }
            })
        }
        fn profile<'a>(&'a self, _: &'a Identity) -> crate::directory::Outcome<'a, Profile> {
            Box::pin(async move {
                Ok(Profile {
                    name: "office-example".into(),
                    groups: Vec::new(),
                    rules: crate::directory::PasswordRules {
                        min_length: Some(7),
                        ..Default::default()
                    },
                    change_wait: Duration::ZERO,
                })
            })
        }
        fn change_password<'a>(
            &'a self,
            _: &'a Identity,
            current: &'a str,
            new: &'a str,
        ) -> crate::directory::PasswordOutcome<'a> {
            Box::pin(async move {
                match (current, new) {
                    ("correct", "unknown") => Err(PasswordError::Unknown),
                    ("correct", "short") => Err(PasswordError::Rules),
                    ("correct", _) => Ok(()),
                    _ => Err(PasswordError::Current),
                }
            })
        }
    }
    const STAFF: Identity = Identity([9; 16]);
    struct Server {
        auth: Arc<Auth>,
        directory: Arc<FakeDirectory>,
        client: reqwest::Client,
        origin: String,
        task: tokio::task::JoinHandle<()>,
    }
    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    impl Server {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let directory = Arc::new(FakeDirectory::ready());
            let auth = Arc::new(Auth::new(vec![origin.clone()], directory.clone()).unwrap());
            let app = Router::new()
                .route("/", get(|| async { "private" }))
                .route("/api/state", get(crate::handlers::api_state))
                .route("/healthz", get(|| async { "ok" }))
                .merge(crate::console::routes(true, true))
                .merge(crate::management::routes(true))
                .merge(routes())
                .merge(crate::me::routes())
                .layer(axum::middleware::from_fn(guard))
                .layer(Extension(auth.clone()))
                .with_state(Arc::new(AppState::new(crate::config::Config::from_env())));
            let task = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            Self {
                auth,
                directory,
                client: reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap(),
                origin,
                task,
            }
        }
        async fn request(&self, path: &str, cookie: &str) -> reqwest::Response {
            self.client
                .get(format!("{}{path}", self.origin))
                .header(header::COOKIE, cookie)
                .send()
                .await
                .unwrap()
        }
        async fn login(&self) -> String {
            self.login_replacing("").await
        }
        async fn login_replacing(&self, existing: &str) -> String {
            self.login_as("admin", existing).await
        }
        async fn login_as(&self, username: &str, existing: &str) -> String {
            let page = self.request("/auth/login", "").await;
            // Native form POSTs need this policy to preserve their Origin.
            assert_eq!(page.headers()[header::REFERRER_POLICY], "same-origin");
            let cookie = page.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let csrf = cookie.split_once('=').unwrap().1;
            let body = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("username", username)
                .append_pair("password", "correct")
                .append_pair("csrf", csrf)
                .finish();
            let response = self
                .client
                .post(format!("{}/auth/login", self.origin))
                .header(header::ORIGIN, &self.origin)
                .header(header::COOKIE, format!("{cookie}; {existing}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            let cookie = response
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .find(|h| h.to_str().unwrap().starts_with(SESSION_COOKIE))
                .unwrap()
                .to_str()
                .unwrap();
            assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
            cookie.split(';').next().unwrap().to_owned()
        }
    }

    impl Server {
        async fn csrf(&self, cookie: &str) -> String {
            let page = self.request("/auth/account", cookie).await;
            let page = page.text().await.unwrap();
            let rest = page.split("name=\"csrf\" value=\"").nth(1).unwrap();
            rest.split('"').next().unwrap().to_owned()
        }
        async fn change(
            &self,
            cookie: &str,
            origin: &str,
            csrf: &str,
            current: &str,
            new: &str,
        ) -> (StatusCode, String) {
            let body = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("csrf", csrf)
                .append_pair("current", current)
                .append_pair("new", new)
                .append_pair("confirm", new)
                .finish();
            let response = self
                .client
                .post(format!("{}/me/password", self.origin))
                .header(header::ORIGIN, origin)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(body)
                .send()
                .await
                .unwrap();
            (response.status(), response.text().await.unwrap())
        }
    }

    #[tokio::test]
    async fn staff_reach_only_their_own_page() {
        let server = Server::start().await;
        let anonymous = server.request("/me", "").await;
        assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
        assert_eq!(anonymous.headers()[header::LOCATION], "/auth/login");

        let staff = server.login_as("staff", "").await;
        for path in [
            "/console",
            "/console/",
            "/console/people",
            "/console/shares",
            "/console/services",
            "/console/settings",
            "/api/state",
            "/api/console/service-health",
            "/api/operations",
            "/api/operations/bad-id",
            // Unknown paths are closed too, so a later route starts out closed.
            "/me/other",
            "/anything",
        ] {
            let status = server.request(path, &staff).await.status();
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        }
        let csrf = server.csrf(&staff).await;
        for operation in ["account-create", "account-reset", "identity-check"] {
            let response = server
                .client
                .post(format!("{}/api/operations/{operation}", server.origin))
                .header(header::ORIGIN, &server.origin)
                .header(header::COOKIE, &staff)
                .header(header::CONTENT_TYPE, "application/json")
                .body(serde_json::json!({ "csrf": csrf }).to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{operation}");
        }
        // The front page shows host telemetry to loopback peers such as
        // Tailscale Serve, so staff are sent to their own page instead.
        let front = server.request("/", &staff).await;
        assert_eq!(front.status(), StatusCode::SEE_OTHER);
        assert_eq!(front.headers()[header::LOCATION], "/me");

        let page = server.request("/me", &staff).await;
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
        let html = page.text().await.unwrap();
        assert!(html.contains("office-example") && html.contains("at least 7 characters"));
        assert!(!html.contains("/console\""));
        let session = server.request("/auth/account", &staff).await;
        assert!(!session.text().await.unwrap().contains("administrator"));

        // Administrators keep the console and get their own page as well.
        let admin = server.login().await;
        let page = server.request("/me", &admin).await.text().await.unwrap();
        assert!(page.contains("href=\"/console\""));
        assert_eq!(
            server.request("/console", &admin).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn sign_in_leads_each_role_to_its_own_page() {
        let server = Server::start().await;
        for (username, landing) in [("admin", "/console"), ("staff", "/me")] {
            let csrf = "a".repeat(64);
            let response = server
                .client
                .post(format!("{}/auth/login", server.origin))
                .header(header::ORIGIN, &server.origin)
                .header(header::COOKIE, format!("{LOGIN_COOKIE}={csrf}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("username={username}&password=correct&csrf={csrf}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.headers()[header::LOCATION], landing);
        }
    }

    #[tokio::test]
    async fn a_password_change_ends_the_persons_other_sessions_only() {
        for (new, expected) in [
            ("replacement", StatusCode::OK),
            // An unconfirmed change may have happened, so old sessions end too.
            ("unknown", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let server = Server::start().await;
            let elsewhere = server.login_as("staff", "").await;
            let admin = server.login().await;
            let here = server.login_as("staff", "").await;
            let csrf = server.csrf(&here).await;
            let (status, html) = server
                .change(&here, &server.origin, &csrf, "correct", new)
                .await;
            assert_eq!(status, expected);
            assert_eq!(
                html.contains("Reconnect your shared folders"),
                expected == StatusCode::OK
            );
            assert_eq!(
                server.request("/me", &elsewhere).await.status(),
                StatusCode::SEE_OTHER
            );
            assert_eq!(server.request("/me", &here).await.status(), StatusCode::OK);
            assert_eq!(server.request("/me", &admin).await.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn refused_password_changes_keep_sessions_and_are_throttled() {
        let server = Server::start().await;
        let other = server.login_as("staff", "").await;
        let cookie = server.login_as("staff", "").await;
        let csrf = server.csrf(&cookie).await;
        let origin = server.origin.clone();
        for (origin, csrf) in [
            ("https://other.invalid", csrf.as_str()),
            (origin.as_str(), "wrong"),
        ] {
            let (status, _) = server
                .change(&cookie, origin, csrf, "correct", "replacement")
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        // A form error costs no attempt; two sign-ins and three tries use all five.
        for (current, new, text) in [
            ("correct", "correct", "differs from your current one"),
            ("wrong", "replacement", "current password isn"),
            ("correct", "short", "accept that password"),
            ("wrong", "replacement", "current password isn"),
        ] {
            let (status, html) = server.change(&cookie, &origin, &csrf, current, new).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert!(html.contains(text), "missing {text}");
        }
        let (status, html) = server
            .change(&cookie, &origin, &csrf, "correct", "replacement")
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(html.contains("Too many attempts"));
        assert_eq!(server.request("/me", &other).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn office_checks_require_admin_and_leave_the_core_state_contract_intact() {
        let server = Server::start().await;
        let endpoint = "/api/console/service-health";
        assert_eq!(
            server.request(endpoint, "").await.status(),
            StatusCode::UNAUTHORIZED
        );
        let cookie = server.login().await;
        let response = server.request(endpoint, &cookie).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let response: serde_json::Value =
            serde_json::from_str(&response.text().await.unwrap()).unwrap();
        let checks = response["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 5);
        assert_eq!(response["state"]["services"].as_array().unwrap().len(), 3);
        for (check, id) in checks
            .iter()
            .zip(["directory", "smb", "runner", "backup", "alerts"])
        {
            assert_eq!(check["id"], id);
            assert_eq!(check.as_object().unwrap().len(), 4);
        }
        let state = server.request("/api/state", &cookie).await;
        let state: serde_json::Value = serde_json::from_str(&state.text().await.unwrap()).unwrap();
        assert_eq!(state["services"].as_array().unwrap().len(), 3);
        assert!(state.get("office_checks").is_none());
        assert!(state.get("backup").is_none() && state.get("checks").is_none());
        assert!(state.get("alerts").is_none());
        for page in ["/console", "/console/services"] {
            let page = server.request(page, &cookie).await.text().await.unwrap();
            assert!(page.contains(r#"data-office-service="backup""#));
            assert!(page.contains(r#"data-office-service="alerts""#));
        }
    }

    #[tokio::test]
    async fn people_inventory_requires_auth_and_reports_distinct_results() {
        let server = Server::start().await;
        let anonymous = server.request("/console/people", "").await;
        assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
        let cookie = server.login().await;
        let populated = server.request("/console/people", &cookie).await;
        assert_eq!(populated.status(), StatusCode::OK);
        assert_eq!(populated.headers()[header::CACHE_CONTROL], "no-store");
        let html = populated.text().await.unwrap();
        for value in [
            "&#60;example&#62;",
            "Office staff",
            "Disabled",
            "partial list",
        ] {
            assert!(html.contains(value), "missing {value}");
        }
        assert!(!html.contains("<example>"));
        // Staff are the people list; built-in accounts stay in the collapsed details.
        let (people, system) = html.split_once("System accounts and groups").unwrap();
        assert!(people.contains(r#"data-name="office-example""#));
        assert!(!people.contains("&#60;example&#62;"));
        assert!(system.contains("&#60;example&#62;"));
        // A "<Share> Editors" group becomes a folder column with that person's access.
        assert!(people.contains(r#"<span class="col-access">Public</span>"#));
        assert!(people.contains("Can edit"));
        server.directory.1.store(0, Ordering::SeqCst);
        let empty = server.request("/console/people", &cookie).await;
        assert_eq!(empty.status(), StatusCode::OK);
        let empty = empty.text().await.unwrap();
        assert!(empty.contains("No one has been added yet"));
        assert!(empty.contains("No system accounts found."));
        server.directory.1.store(2, Ordering::SeqCst);
        let unavailable = server.request("/console/people", &cookie).await;
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(unavailable
            .text()
            .await
            .unwrap()
            .contains("Directory unavailable"));
    }

    #[tokio::test]
    async fn account_create_checks_session_and_csrf_before_dispatch() {
        let server = Server::start().await;
        let body = serde_json::json!({"csrf": "0".repeat(64), "account": {
            "username": "office-example", "password": "synthetic-example"
        }});
        let post = |cookie: &str| {
            server
                .client
                .post(format!("{}/api/operations/account-create", server.origin))
                .header(header::ORIGIN, &server.origin)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.to_string())
                .send()
        };
        assert_eq!(post("").await.unwrap().status(), StatusCode::UNAUTHORIZED);
        let cookie = server.login().await;
        assert_eq!(post(&cookie).await.unwrap().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn operation_api_rejects_unauthenticated_csrf_actor_forgery_and_revoked_sessions() {
        let server = Server::start().await;
        assert_eq!(
            server.request("/api/operations", "").await.status(),
            StatusCode::UNAUTHORIZED
        );
        let cookie = server.login().await;
        let account = server
            .request("/auth/account", &cookie)
            .await
            .text()
            .await
            .unwrap();
        let csrf = account
            .split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let console = server
            .request("/console/services", &cookie)
            .await
            .text()
            .await
            .unwrap();
        assert!(console.contains(&format!("data-csrf=\"{csrf}\"")));
        assert!(console.contains("data-run-identity"));
        assert!(console.contains("/assets/operations.js"));
        let url = format!("{}/api/operations/identity-check", server.origin);
        for (origin, supplied, extra, expected) in [
            ("https://other.invalid", csrf, false, StatusCode::FORBIDDEN),
            (
                server.origin.as_str(),
                "wrong",
                false,
                StatusCode::FORBIDDEN,
            ),
            (
                server.origin.as_str(),
                csrf,
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            let mut input = serde_json::json!({"csrf":supplied});
            if extra {
                input["actor_guid"] = serde_json::json!("ab".repeat(16));
            }
            let response = server
                .client
                .post(&url)
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(input.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
        assert_eq!(
            server
                .request("/api/operations/bad-id", &cookie)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        server.directory.0.store(0, Ordering::SeqCst);
        assert_eq!(
            server.request("/api/operations", &cookie).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn audit_failure_prevents_session_issuance() {
        use std::fs::OpenOptions;
        for partial_tail in [false, true] {
            let path =
                std::env::temp_dir().join(format!("smolofis-auth-audit-{}", rand::random::<u64>()));
            let file = OpenOptions::new()
                .create_new(true)
                .read(true)
                .append(true)
                .open(&path)
                .unwrap();
            if partial_tail {
                std::fs::write(&path, b"{\"version\":1").unwrap();
            } else {
                use std::os::unix::fs::FileExt;
                file.set_len(16 * 1024 * 1024).unwrap();
                OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .write_at(b"\n", 16 * 1024 * 1024 - 1)
                    .unwrap();
            }
            let original_length = std::fs::metadata(&path).unwrap().len();
            let mut auth = Auth::new(
                vec!["http://127.0.0.1:8090".into()],
                Arc::new(FakeDirectory::ready()),
            )
            .unwrap();
            auth.audit = Some(crate::audit::Audit::from_test_file(file));
            let auth = Arc::new(auth);
            let csrf = "a".repeat(64);
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, "http://127.0.0.1:8090".parse().unwrap());
            headers.insert(header::HOST, "127.0.0.1:8090".parse().unwrap());
            headers.insert(
                header::COOKIE,
                format!("{LOGIN_COOKIE}={csrf}").parse().unwrap(),
            );
            let response = login(
                Extension(auth.clone()),
                headers,
                Form(Login {
                    username: "admin".into(),
                    password: "correct".into(),
                    csrf,
                }),
            )
            .await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(response.headers().get(header::SET_COOKIE).is_none());
            assert!(auth.store.lock().unwrap().sessions.is_empty());
            assert_eq!(std::fs::metadata(&path).unwrap().len(), original_length);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[tokio::test]
    async fn reauthentication_rotates_and_invalidates_the_previous_token() {
        let server = Server::start().await;
        let old = server.login().await;
        let new = server.login_replacing(&old).await;
        assert_ne!(old, new);
        assert_eq!(
            server.request("/api/state", &old).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            server.request("/api/state", &new).await.status(),
            StatusCode::OK
        );
        assert_eq!(server.auth.store.lock().unwrap().sessions.len(), 1);
    }

    #[tokio::test]
    async fn stale_enrollment_sessions_do_not_exhaust_new_login_capacity() {
        let server = Server::start().await;
        {
            let mut store = server.auth.store.lock().unwrap();
            for index in 0..CAPACITY {
                store.sessions.insert(
                    key(&format!("old-session-{index}")),
                    Session {
                        generation: Some("previous enrollment".into()),
                        identity: Identity([7; 16]),
                        username: "admin".into(),
                        csrf: "old csrf".into(),
                        created: Instant::now(),
                        last_used: Instant::now(),
                    },
                );
            }
        }
        let cookie = server.login().await;
        assert_eq!(
            server.request("/api/state", &cookie).await.status(),
            StatusCode::OK
        );
        assert_eq!(server.auth.store.lock().unwrap().sessions.len(), 1);
    }

    #[tokio::test]
    async fn protects_telemetry_and_validates_login_origin_and_host() {
        let server = Server::start().await;
        assert_eq!(
            server.request("/api/state", "").await.status(),
            StatusCode::UNAUTHORIZED
        );
        let response = server.request("/", "").await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/auth/login");
        assert_eq!(
            server
                .client
                .get(format!("{}/healthz", server.origin))
                .header(header::HOST, "untrusted.test")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            server
                .client
                .get(format!("{}/auth/login", server.origin))
                .header(header::HOST, "untrusted.test")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::MISDIRECTED_REQUEST
        );
        let response = server
            .client
            .post(format!("{}/auth/login", server.origin))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("username=admin&password=correct&csrf=wrong")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            server
                .client
                .post(format!("{}/auth/login", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body("x".repeat(9000))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let cookie = server.login().await;
        let response = server.request("/api/state", &cookie).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn directory_changes_revoke_sessions_without_resurrecting_them() {
        let server = Server::start().await;
        let cookie = server.login().await;
        let dormant = server.login().await;
        let other = server.login_as("other-admin", "").await;
        server.directory.0.store(2, Ordering::SeqCst);
        assert_eq!(
            server.request("/api/state", &cookie).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        server.directory.0.store(1, Ordering::SeqCst);
        assert_eq!(
            server.request("/api/state", &cookie).await.status(),
            StatusCode::OK
        );
        server.directory.0.store(0, Ordering::SeqCst);
        assert_eq!(
            server.request("/api/state", &cookie).await.status(),
            StatusCode::UNAUTHORIZED
        );
        server.directory.0.store(1, Ordering::SeqCst);
        assert_eq!(
            server.request("/api/state", &cookie).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            server.request("/api/state", &dormant).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            server.request("/api/state", &other).await.status(),
            StatusCode::OK
        );
        let fresh = server.login().await;
        assert_eq!(
            server.request("/api/state", &fresh).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn revocation_prevents_a_concurrent_login_from_issuing_a_cookie() {
        let mut directory = FakeDirectory::ready();
        directory.2 = Some(LoginGate::default());
        let directory = Arc::new(directory);
        let origin = "http://127.0.0.1:8091";
        let auth = Arc::new(Auth::new(vec![origin.to_owned()], directory.clone()).unwrap());
        let csrf = "a".repeat(64);
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, origin.parse().unwrap());
        headers.insert(header::HOST, "127.0.0.1:8091".parse().unwrap());
        headers.insert(
            header::COOKIE,
            format!("{LOGIN_COOKIE}={csrf}").parse().unwrap(),
        );
        let request = tokio::spawn(login(
            Extension(auth.clone()),
            headers,
            Form(Login {
                username: "admin".into(),
                password: "correct".into(),
                csrf,
            }),
        ));
        let gate = directory.2.as_ref().unwrap();
        tokio::time::timeout(DIRECTORY_TIMEOUT, gate.authenticated.notified())
            .await
            .unwrap();
        auth.revoke_sessions(&Identity([7; 16])).unwrap();
        gate.finish.notify_one();
        let response = request.await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert!(auth.store.lock().unwrap().sessions.is_empty());
    }

    #[tokio::test]
    async fn logout_requires_csrf_and_works_during_directory_outage() {
        let server = Server::start().await;
        let cookie = server.login().await;
        let account = server
            .request("/auth/account", &cookie)
            .await
            .text()
            .await
            .unwrap();
        let csrf = account
            .split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let post = |csrf: &str| {
            server
                .client
                .post(format!("{}/auth/logout", server.origin))
                .header(header::ORIGIN, &server.origin)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("csrf={csrf}"))
        };
        assert_eq!(
            post("wrong").send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        server.directory.0.store(2, Ordering::SeqCst);
        let response = post(csrf).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
        server.directory.0.store(1, Ordering::SeqCst);
        assert_eq!(
            server.request("/api/state", &cookie).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn sessions_expire_and_reject_ambiguous_cookies() {
        let server = Server::start().await;
        let cookie = server.login().await;
        assert_eq!(
            server
                .request("/api/state", &format!("{cookie}; {cookie}"))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        server
            .auth
            .store
            .lock()
            .unwrap()
            .sessions
            .values_mut()
            .next()
            .unwrap()
            .last_used = Instant::now() - IDLE;
        assert_eq!(
            server.request("/api/state", &cookie).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let cookie = server.login().await;
        server
            .auth
            .store
            .lock()
            .unwrap()
            .sessions
            .values_mut()
            .next()
            .unwrap()
            .created = Instant::now() - ABSOLUTE;
        assert_eq!(
            server.request("/api/state", &cookie).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn origin_list_accepts_the_legacy_key_and_bounds_the_list() {
        let one = |s: &str| Some(vec![s.to_owned()]);
        assert_eq!(
            configured_origins(Some("https://a.test".into()), None).unwrap(),
            vec!["https://a.test"]
        );
        assert_eq!(
            configured_origins(None, one("https://a.test"))
                .unwrap()
                .len(),
            1
        );
        assert!(configured_origins(Some("https://a.test".into()), one("https://b.test")).is_err());
        assert!(configured_origins(None, None).is_err());
        assert!(configured_origins(None, Some(vec![])).is_err());
        let many = (0..9).map(|i| format!("https://o{i}.test")).collect();
        assert!(configured_origins(None, Some(many)).is_err());
        let twice = vec!["https://a.test".to_owned(), "https://a.test".to_owned()];
        assert!(configured_origins(None, Some(twice)).is_err());
    }

    #[test]
    fn several_origins_bind_each_origin_to_its_own_host() {
        let directory = Arc::new(FakeDirectory::ready());
        let lan = "https://smolofis.local";
        let tailnet = "https://smolofis.example.ts.net";
        let ip = "https://192.168.1.254";
        let auth = Auth::new(
            vec![tailnet.into(), lan.into(), ip.into()],
            directory.clone(),
        )
        .unwrap();
        assert!(auth.secure);
        let request = |origin: &str, host: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, origin.parse().unwrap());
            headers.insert(header::HOST, host.parse().unwrap());
            headers
        };
        assert!(auth.same_origin(&request(lan, "smolofis.local")));
        assert!(auth.same_origin(&request(ip, "192.168.1.254")));
        assert!(auth.same_origin(&request(tailnet, "smolofis.example.ts.net")));
        // A page from one console address cannot submit to another.
        assert!(!auth.same_origin(&request(lan, "192.168.1.254")));
        assert!(!auth.same_origin(&request("https://evil.test", "smolofis.local")));
        let mut no_host = HeaderMap::new();
        no_host.insert(header::ORIGIN, lan.parse().unwrap());
        assert!(!auth.same_origin(&no_host));
        assert!(auth.known_host(Some("smolofis.local")));
        assert!(auth.known_host(Some("192.168.1.254")));
        assert!(!auth.known_host(Some("192.168.1.17")));
        assert!(!auth.known_host(None));
        // Secure and non-secure cookies cannot be mixed.
        assert!(Auth::new(vec![lan.into(), "http://127.0.0.1:8091".into()], directory).is_err());
    }

    #[test]
    fn the_private_transport_uses_the_single_tailnet_origin() {
        let lan = "https://smolofis.local".to_owned();
        let tailnet = "https://smolofis.tail72ba9d.ts.net".to_owned();
        assert_eq!(
            tailnet_origin(&[lan.clone(), tailnet.clone()]).unwrap(),
            tailnet
        );
        assert!(tailnet_origin(std::slice::from_ref(&lan)).is_err());
        let other = "https://other.tail72ba9d.ts.net".to_owned();
        assert!(tailnet_origin(&[tailnet, other]).is_err());
    }

    #[test]
    fn require_secure_enrolled_rejects_http_and_unenrolled() {
        let directory = Arc::new(FakeDirectory::ready());
        let https_auth =
            Auth::new(vec!["https://office.example.com".into()], directory.clone()).unwrap();
        assert!(https_auth.require_secure_enrolled().is_err());
        let http_auth = Auth::new(vec!["http://127.0.0.1:8091".into()], directory).unwrap();
        assert!(http_auth.require_secure_enrolled().is_err());
    }

    #[test]
    fn origin_and_throttling_are_bounded() {
        let directory = Arc::new(FakeDirectory::ready());
        for origin in [
            "http://office.test",
            "https://office.test/",
            "https://user@office.test",
            "https://office.test/path",
        ] {
            assert!(Auth::new(vec![origin.into()], directory.clone()).is_err());
        }
        let auth = Auth::new(vec!["https://office.test".into()], directory).unwrap();
        for _ in 0..5 {
            assert!(auth.allow_attempt("Admin"));
        }
        assert!(!auth.allow_attempt("admin"));
        for i in 0..14 {
            assert!(auth.allow_attempt(&format!("u{i}")));
        }
        assert!(!auth.allow_attempt("another"));
        let mut response = StatusCode::OK.into_response();
        auth.set_cookie(&mut response, SESSION_COOKIE, "", 0);
        assert!(response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("; Secure"));
    }

    /// Explicit browser fixture only; never compiled into the appliance binary.
    #[tokio::test]
    #[ignore = "manual browser fixture with a synthetic directory"]
    async fn browser_fixture() {
        let server = Server::start().await;
        let path = std::env::var("SMOLOFIS_AUTH_BROWSER_ORIGIN_FILE")
            .expect("set an output path for the local browser fixture origin");
        std::fs::write(path, &server.origin).unwrap();
        println!("Synthetic directory browser fixture ready");
        tokio::signal::ctrl_c().await.unwrap();
    }
}
