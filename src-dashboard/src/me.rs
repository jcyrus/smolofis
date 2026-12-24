//! Staff self-service: a signed-in person's own password, folders and apps.
//! Nothing here reaches the privileged worker; the directory applies a password
//! change under the person's own credentials.
use crate::{
    auth::{Auth, PasswordFailure, SignedIn},
    directory::{PasswordError, PasswordRules, Profile},
    file_service::{Connection, MemberFolder},
    system::AppState,
};
use askama::Template;
use axum::{
    extract::{DefaultBodyLimit, Extension, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Form, Router,
};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use zeroize::Zeroize;

const JS: &[u8] = include_bytes!("../assets/me.js");

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/me", get(page))
        .route("/me/", get(page))
        .route("/me/password", post(change_password))
        .route("/assets/me.js", get(js))
        .layer(DefaultBodyLimit::max(8192))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Notice {
    None,
    Changed,
    Error(&'static str),
}

struct Launcher {
    url: String,
    /// Set when sign-in works only at the custom domain's address.
    sign_in_at: Option<String>,
}

#[derive(Template)]
#[template(path = "me.html")]
struct MeTemplate<'a> {
    csrf: &'a str,
    admin: bool,
    profile: &'a Profile,
    rules: Vec<String>,
    wait: Option<String>,
    notice: Notice,
    connection: Option<&'a Connection>,
    folders: Vec<MemberFolder<'a>>,
    gitea: Option<Launcher>,
}

fn rules(rules: &PasswordRules) -> Vec<String> {
    let mut text = Vec::new();
    if let Some(length) = rules.min_length.filter(|length| *length > 0) {
        text.push(format!("Use at least {length} characters."));
    }
    if rules.complexity {
        text.push(
            "Mix at least three of these: capital letters, small letters, numbers, symbols.".into(),
        );
        text.push("Leave out your username.".into());
    }
    match rules.history {
        None | Some(0) => (),
        Some(1) => text.push("Choose one that differs from your last password.".into()),
        Some(count) => text.push(format!(
            "Choose one you haven't used for your last {count} passwords."
        )),
    }
    text
}

/// Rounded up, so the change works once the stated time has passed.
fn wait_text(wait: Duration) -> Option<String> {
    let minutes = wait.as_secs().div_ceil(60);
    let (count, unit) = match minutes {
        0 => return None,
        1..=90 => (minutes, "minute"),
        _ => (minutes.div_ceil(60), "hour"),
    };
    Some(format!(
        "{count} {unit}{}",
        if count == 1 { "" } else { "s" }
    ))
}

fn gitea(headers: &HeaderMap, port: u16) -> Option<Launcher> {
    let domain = crate::domain::load();
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
    (port != 0).then(|| Launcher {
        url: crate::console::service_url(headers, "gitea", port, domain.as_ref()),
        sign_in_at: crate::domain::gitea_sign_in_elsewhere(domain.as_ref(), host),
    })
}

async fn render(
    state: &AppState,
    auth: &Auth,
    person: &SignedIn,
    headers: &HeaderMap,
    notice: Notice,
    status: StatusCode,
) -> Response {
    let Ok(profile) = auth.profile(person).await else {
        // Never leave someone guessing about a change that did happen.
        let text = match notice {
            Notice::Changed => {
                "Your password was changed. The office directory is busy; reload this page shortly."
            }
            Notice::Error(text) => text,
            Notice::None => "The office directory is unavailable. Try again shortly.",
        };
        let status = match notice {
            Notice::None => StatusCode::SERVICE_UNAVAILABLE,
            _ => status,
        };
        return (status, text).into_response();
    };
    let connection = crate::file_service::connection();
    let template = MeTemplate {
        csrf: person.csrf(),
        admin: person.is_admin(),
        rules: rules(&profile.rules),
        wait: wait_text(profile.change_wait),
        notice,
        folders: connection
            .as_ref()
            .map(|connection| connection.member_folders(&profile.groups))
            .unwrap_or_default(),
        connection: connection.as_ref(),
        gitea: gitea(headers, state.config.gitea_public_port),
        profile: &profile,
    };
    match template.render() {
        Ok(html) => (
            status,
            [
                (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            Html(html),
        )
            .into_response(),
        Err(error) => {
            tracing::error!(%error, "account page render failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn page(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<Arc<Auth>>,
    Extension(person): Extension<SignedIn>,
    headers: HeaderMap,
) -> Response {
    render(
        &state,
        &auth,
        &person,
        &headers,
        Notice::None,
        StatusCode::OK,
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordForm {
    csrf: String,
    current: String,
    new: String,
    confirm: String,
}

impl Drop for PasswordForm {
    fn drop(&mut self) {
        self.current.zeroize();
        self.new.zeroize();
        self.confirm.zeroize();
    }
}

/// Checks that need no directory. The length limit and the ban on control
/// characters match what an administrator's reset accepts.
fn invalid(form: &PasswordForm) -> Option<&'static str> {
    if form.current.is_empty() || form.current.len() > 1024 {
        Some("Enter your current password.")
    } else if form.new.is_empty() {
        Some("Enter a new password.")
    } else if form.new != form.confirm {
        Some("The new passwords don't match. Type the new password twice.")
    } else if form.new == form.current {
        Some("Choose a new password that differs from your current one.")
    } else if form.new.len() > 128 || form.new.chars().any(char::is_control) {
        Some("Choose a shorter password without control characters.")
    } else {
        None
    }
}

async fn change_password(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<Arc<Auth>>,
    Extension(person): Extension<SignedIn>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Response {
    if let Err(status) = auth.authorize_self(&headers, &person, &form.csrf) {
        return (
            status,
            "This form expired. Go back, reload the page and try again.",
        )
            .into_response();
    }
    let (status, notice) = if let Some(error) = invalid(&form) {
        (StatusCode::UNPROCESSABLE_ENTITY, Notice::Error(error))
    } else {
        match auth.change_password(&person, &form.current, &form.new).await {
            Ok(()) => (StatusCode::OK, Notice::Changed),
            Err(PasswordFailure::Throttled) => (
                StatusCode::TOO_MANY_REQUESTS,
                Notice::Error("Too many attempts. Wait one minute and try again."),
            ),
            Err(PasswordFailure::Directory(error)) => match error {
                PasswordError::Current => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Notice::Error("Your current password isn't right. Your password was not changed."),
                ),
                PasswordError::Rules => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Notice::Error("The directory didn't accept that password. Check the rules below. Your password was not changed."),
                ),
                PasswordError::Unavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Notice::Error("The office directory is unavailable. Your password was not changed. Try again shortly."),
                ),
                PasswordError::Unknown => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Notice::Error("The directory didn't confirm the change. Sign out, then try your new password first and your old one second."),
                ),
            },
        }
    };
    let mut response = render(&state, &auth, &person, &headers, notice, status).await;
    if status == StatusCode::TOO_MANY_REQUESTS {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
    }
    response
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

#[cfg(test)]
mod tests {
    use super::*;

    fn form(current: &str, new: &str, confirm: &str) -> PasswordForm {
        PasswordForm {
            csrf: String::new(),
            current: current.to_owned(),
            new: new.to_owned(),
            confirm: confirm.to_owned(),
        }
    }

    #[test]
    fn password_form_is_checked_before_the_directory_is_asked() {
        assert!(invalid(&form("old", "new-one", "new-one")).is_none());
        for (bad, reason) in [
            (form("", "new", "new"), "current password"),
            (form(&"x".repeat(1025), "new", "new"), "current password"),
            (form("old", "", ""), "Enter a new"),
            (form("old", "new", "other"), "don't match"),
            (form("same", "same", "same"), "differs"),
            (form("old", "a\u{7}b", "a\u{7}b"), "control"),
            (form("old", &"x".repeat(129), &"x".repeat(129)), "shorter"),
        ] {
            assert!(invalid(&bad).unwrap().contains(reason), "{reason}");
        }
    }

    #[test]
    fn rules_and_waiting_time_are_stated_plainly() {
        let all = rules(&PasswordRules {
            min_length: Some(7),
            complexity: true,
            history: Some(24),
        });
        assert_eq!(all.len(), 4);
        assert!(all[0].contains("7 characters") && all[3].contains("24"));
        assert!(rules(&PasswordRules::default()).is_empty());
        let wait = |secs| wait_text(Duration::from_secs(secs));
        assert_eq!(wait(0), None);
        assert_eq!(wait(1).as_deref(), Some("1 minute"));
        assert_eq!(wait(5400).as_deref(), Some("90 minutes"));
        assert_eq!(wait(82_800).as_deref(), Some("23 hours"));
    }

    fn page(connection: Option<&Connection>, groups: &[&str], gitea: Launcher) -> String {
        let groups: Vec<String> = groups.iter().map(|group| group.to_string()).collect();
        MeTemplate {
            csrf: "token",
            admin: false,
            rules: vec!["Use at least 7 characters.".into()],
            wait: None,
            notice: Notice::Changed,
            folders: connection
                .map(|connection| connection.member_folders(&groups))
                .unwrap_or_default(),
            connection,
            gitea: Some(gitea),
            profile: &Profile {
                name: "office-example".into(),
                groups: groups.clone(),
                rules: PasswordRules::default(),
                change_wait: Duration::ZERO,
            },
        }
        .render()
        .unwrap()
    }

    #[test]
    fn the_page_shows_only_the_persons_folders_and_how_to_open_them() {
        let connection = crate::file_service::tests::sample();
        let launcher = |sign_in_at: Option<&str>| Launcher {
            url: "http://192.168.10.20:3000/".into(),
            sign_in_at: sign_in_at.map(str::to_owned),
        };
        let html = page(Some(&connection), &["Office Editors"], launcher(None));
        for expected in [
            r"SMOLOFIS\office-example",
            r"\Office</code>",
            r"/Office</code>",
            "Can edit",
            "View only",
            "Reconnect your shared folders",
            "http://192.168.10.20:3000/",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        assert!(!html.contains("href=\"/console\""));
        // Without a group only the guest-readable folder remains, view-only.
        let html = page(
            Some(&connection),
            &[],
            launcher(Some("https://git.office.example.com/")),
        );
        assert!(!html.contains("/Office</code>") && html.contains("/Public</code>"));
        assert!(!html.contains("Can edit"));
        assert!(html.contains("https://git.office.example.com/"));
        assert!(page(None, &[], launcher(None)).contains("aren't set up yet"));
    }

    /// Plain HTTP must never carry the sign-in cookie or a password.
    #[test]
    fn the_shipped_route_redirects_plain_http_account_pages() {
        let route = include_str!("../../config/traefik/smolofis-console.yaml");
        let redirect = route
            .split("smolofis-console-redirect:")
            .nth(1)
            .and_then(|rest| {
                rest.split("  middlewares:\n    smolofis-console-https:")
                    .next()
            })
            .unwrap();
        assert!(redirect.contains("- http\n") && redirect.contains("- smolofis-console-https"));
        for path in [
            "PathPrefix(`/console`)",
            "PathPrefix(`/auth`)",
            "Path(`/me`)",
            "PathPrefix(`/me/`)",
        ] {
            assert!(redirect.contains(path), "missing {path}");
        }
    }
}
