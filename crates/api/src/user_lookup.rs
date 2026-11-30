//! `GET /api/v1/users/lookup` — find people to invite (meetings outside a
//! project may invite any active user) and resolve ids to names.
//!
//! Open to every signed-in user, so it returns only what an avatar needs:
//! id, username, full name and avatar — never email or account state.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use intellipilot_core::user::UserLookup;
use intellipilot_db::users as udb;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::auth::{AuthUser, request_id};
use crate::problem::Problem;
use crate::state::AppState;

const DEFAULT_LIMIT: i64 = 20;
const MAX_LIMIT: i64 = 50;
/// Most ids one `ids=` lookup may resolve.
const MAX_IDS: usize = 200;
/// Longest search text accepted.
const MAX_Q: usize = 100;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LookupQuery {
    /// Text contained in the username or full name (active users only).
    #[serde(default)]
    pub q: Option<String>,
    /// Comma-separated user ids to resolve (instead of `q`).
    #[serde(default)]
    pub ids: Option<String>,
    /// Results for `q` (default 20, at most 50).
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LookupResponse {
    pub users: Vec<UserLookup>,
}

fn invalid(rid: &str, detail: &str) -> Response {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation_failed",
        "Validation failed",
        Some(detail.to_owned()),
        rid,
    )
    .into_response_with_status(StatusCode::UNPROCESSABLE_ENTITY)
}

fn internal(rid: &str) -> Response {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "Internal Server Error",
        None,
        rid,
    )
    .into_response_with_status(StatusCode::INTERNAL_SERVER_ERROR)
}

/// `GET /api/v1/users/lookup?q=` or `?ids=a,b,c`
#[utoipa::path(
    get, path = "/api/v1/users/lookup", tag = "users",
    params(LookupQuery),
    responses((status = 200, body = LookupResponse), (status = 422))
)]
pub async fn lookup(
    State(state): State<AppState>,
    _user: AuthUser,
    headers: HeaderMap,
    Query(q): Query<LookupQuery>,
) -> Response {
    let rid = request_id(&headers);
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&rid);
    };
    let users = if let Some(ids) = q.ids.as_deref().filter(|s| !s.trim().is_empty()) {
        let parsed: Result<Vec<Uuid>, _> =
            ids.split(',').map(|s| Uuid::parse_str(s.trim())).collect();
        let Ok(mut ids) = parsed else {
            return invalid(&rid, "ids must be comma-separated uuids");
        };
        ids.sort_unstable();
        ids.dedup();
        if ids.len() > MAX_IDS {
            return invalid(&rid, "at most 200 ids per lookup");
        }
        udb::lookup_by_ids(&client, &ids).await
    } else {
        let text = q.q.as_deref().unwrap_or_default().trim();
        if text.is_empty() {
            return Json(LookupResponse { users: Vec::new() }).into_response();
        }
        if text.chars().count() > MAX_Q {
            return invalid(&rid, "q is too long");
        }
        let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
        udb::lookup_by_text(&client, text, limit).await
    };
    users.map_or_else(
        |_| internal(&rid),
        |users| Json(LookupResponse { users }).into_response(),
    )
}
