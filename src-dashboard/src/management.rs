//! Opt-in authenticated administration API for journaled identity diagnostics.
use crate::{
    admin_worker::{self, AccountInput, Operation},
    auth::{Auth, VerifiedAdmin},
    system::AppState,
};
use axum::{
    extract::{DefaultBodyLimit, Extension, Path},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

pub(crate) fn routes(directory_writes: bool) -> Router<Arc<AppState>> {
    let router = Router::new()
        .route("/api/operations", get(list))
        .route("/api/operations/{operation_id}", get(status))
        .route("/api/operations/identity-check", post(identity_check));
    let router = if admin_worker::runner_restart_enabled() {
        router.route("/api/operations/runner-restart", post(runner_restart))
    } else {
        router
    };
    let router = if admin_worker::smb_restart_enabled() {
        router.route("/api/operations/smb-restart", post(smb_restart))
    } else {
        router
    };
    let router = if directory_writes {
        router
            .route("/api/operations/account-create", post(account_create))
            .route("/api/operations/account-reset", post(account_reset))
            .route("/api/operations/account-disable", post(account_disable))
            .route("/api/operations/group-add", post(group_add))
            .route("/api/operations/group-remove", post(group_remove))
    } else {
        router
    };
    let router = router.layer(DefaultBodyLimit::max(1024));
    if crate::shares::enabled() {
        router.merge(
            Router::new()
                .route("/api/operations/share-change", post(share_change))
                .layer(DefaultBodyLimit::max(2048)),
        )
    } else {
        router
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareInput {
    csrf: String,
    change: crate::shares::Change,
}

async fn share_change(
    Extension(auth): Extension<Arc<Auth>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(input): Json<ShareInput>,
) -> Response {
    if let Err(status) = auth.authorize_operation(&headers, &admin, &input.csrf) {
        return status.into_response();
    }
    if !input.change.valid() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match admin_worker::change_share(input.change, admin.guid()).await {
        Ok(operation) => (StatusCode::CREATED, Json(operation)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn result(
    operation: Operation,
    admin: VerifiedAdmin,
    id: Option<String>,
    created: bool,
) -> Response {
    match admin_worker::call(operation, admin.guid(), id).await {
        Ok(data) if data.is_null() => StatusCode::NOT_FOUND.into_response(),
        Ok(data) => (if created { StatusCode::CREATED } else { StatusCode::OK }, Json(data)).into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "Operation service unavailable. Inspect operation history before retrying a submitted operation.").into_response(),
    }
}

async fn list(Extension(admin): Extension<VerifiedAdmin>) -> Response {
    result(Operation::JobList, admin, None, false).await
}

async fn status(Extension(admin): Extension<VerifiedAdmin>, Path(id): Path<String>) -> Response {
    if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    result(Operation::JobStatus, admin, Some(id), false).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckInput {
    csrf: String,
}

async fn identity_check(
    Extension(auth): Extension<Arc<Auth>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(input): Json<CheckInput>,
) -> Response {
    if let Err(status) = auth.authorize_operation(&headers, &admin, &input.csrf) {
        return status.into_response();
    }
    result(Operation::IdentityCheck, admin, None, true).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestartInput {
    csrf: String,
    confirm: bool,
}

async fn runner_restart(
    Extension(auth): Extension<Arc<Auth>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(input): Json<RestartInput>,
) -> Response {
    restart(Operation::RunnerRestart, &auth, admin, &headers, input).await
}

async fn smb_restart(
    Extension(auth): Extension<Arc<Auth>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(input): Json<RestartInput>,
) -> Response {
    restart(Operation::SmbRestart, &auth, admin, &headers, input).await
}

async fn restart(
    operation: Operation,
    auth: &Auth,
    admin: VerifiedAdmin,
    headers: &HeaderMap,
    input: RestartInput,
) -> Response {
    if let Err(status) = auth.authorize_operation(headers, &admin, &input.csrf) {
        return status.into_response();
    }
    if !input.confirm {
        return StatusCode::BAD_REQUEST.into_response();
    }
    result(operation, admin, None, true).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeAccountInput {
    csrf: String,
    account: AccountInput,
}

async fn account_create(
    Extension(auth): Extension<Arc<Auth>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(input): Json<ChangeAccountInput>,
) -> Response {
    account_change(&auth, admin, &headers, input, Operation::AccountCreate).await
}

async fn account_reset(
    Extension(auth): Extension<Arc<Auth>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(input): Json<ChangeAccountInput>,
) -> Response {
    account_change(&auth, admin, &headers, input, Operation::AccountReset).await
}

async fn account_disable(
    Extension(auth): Extension<Arc<Auth>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(input): Json<ChangeAccountInput>,
) -> Response {
    account_change(&auth, admin, &headers, input, Operation::AccountDisable).await
}

async fn group_remove(
    Extension(auth): Extension<Arc<Auth>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(input): Json<ChangeAccountInput>,
) -> Response {
    account_change(&auth, admin, &headers, input, Operation::GroupRemove).await
}

async fn group_add(
    Extension(auth): Extension<Arc<Auth>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(input): Json<ChangeAccountInput>,
) -> Response {
    account_change(&auth, admin, &headers, input, Operation::GroupAdd).await
}

async fn account_change(
    auth: &Auth,
    admin: VerifiedAdmin,
    headers: &HeaderMap,
    input: ChangeAccountInput,
    operation: Operation,
) -> Response {
    if let Err(status) = auth.authorize_operation(headers, &admin, &input.csrf) {
        return status.into_response();
    }
    let actor = admin.guid();
    if !operation.valid_account(&input.account, &actor) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match admin_worker::change_account(operation, input.account, actor).await {
        Ok(data) => {
            if matches!(operation, Operation::AccountDisable) {
                if let Some(identity) = crate::operations::confirmed_disabled_identity(&data) {
                    if let Err(status) = auth.revoke_sessions(&identity) {
                        return status.into_response();
                    }
                }
            }
            (StatusCode::CREATED, Json(data)).into_response()
        }
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
