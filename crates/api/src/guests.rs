//! External guests in meeting calls (phase 4).
//!
//! A guest has no Pilot account. He opens the meeting's join link, which
//! carries its guest code, enters a name and either joins at once (meeting
//! `guest_mode = direct`) or waits in the **lobby** until a host or co-host in
//! the call admits him (`lobby`). Guests can talk, show their camera and
//! share their screen, and use the chat; they can never moderate or record.
//!
//! The lobby lives in memory: a waiting guest polls his request, which keeps
//! it alive, and a request nobody polled for a minute is dropped. Requests
//! are identified by a random UUID that only the guest knows.
//!
//! Admitted guests get, beside the LiveKit token, a **guest token**: an
//! HMAC-signed `(meeting, identity, name, expiry)` that authorizes the chat
//! endpoints, signed with the instance's URL-signing key.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use intellipilot_db::calls as cdb;
use intellipilot_db::meetings as mdb;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::auth::{AuthUser, request_id};
use crate::calls::{
    ChatMessageDto, ChatResponse, SendChatRequest, TOPIC_CHAT, call_participant, call_rights,
    calls_disabled,
};
use crate::livekit::{JoinGrant, LiveKit};
use crate::meetings::{
    forbidden, internal, invalid, not_found, parse_body, problem, scope_for_meeting,
};
use crate::state::AppState;

/// Data topic telling moderators in the call that the lobby changed.
pub const TOPIC_LOBBY: &str = "pilot.lobby";

/// A waiting request nobody polled for this long is dropped.
const LOBBY_IDLE: Duration = Duration::from_secs(60);
/// How long a decided request stays readable by the guest.
const DECIDED_KEEP: Duration = Duration::from_secs(600);
/// Most guests waiting in one meeting's lobby.
const LOBBY_MAX: usize = 50;
/// Lifetime of a guest token (chat access).
const GUEST_TOKEN_TTL_SECS: i64 = 12 * 3600;
const MAX_NAME: usize = 60;
const MAX_CHAT: usize = 4_000;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// lobby store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LobbyState {
    Waiting,
    Admitted,
    Rejected,
}

#[derive(Debug, Clone)]
struct LobbyEntry {
    meeting_id: Uuid,
    name: String,
    identity: String,
    requested_at: OffsetDateTime,
    last_seen: Instant,
    state: LobbyState,
    decided: Option<Instant>,
}

fn lobby() -> &'static Mutex<HashMap<Uuid, LobbyEntry>> {
    static LOBBY: OnceLock<Mutex<HashMap<Uuid, LobbyEntry>>> = OnceLock::new();
    LOBBY.get_or_init(Mutex::default)
}

/// Drop abandoned waiting requests and old decisions.
fn prune(map: &mut HashMap<Uuid, LobbyEntry>) {
    map.retain(|_, e| match e.state {
        LobbyState::Waiting => e.last_seen.elapsed() < LOBBY_IDLE,
        _ => e.decided.is_some_and(|d| d.elapsed() < DECIDED_KEEP),
    });
}

fn with_lobby<T>(f: impl FnOnce(&mut HashMap<Uuid, LobbyEntry>) -> T) -> T {
    let mut map = lobby().lock().unwrap_or_else(PoisonError::into_inner);
    prune(&mut map);
    f(&mut map)
}

// ---------------------------------------------------------------------------
// guest token
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct GuestClaims {
    /// Meeting.
    m: Uuid,
    /// LiveKit identity.
    i: String,
    /// Display name.
    n: String,
    /// Expiry (unix seconds).
    e: i64,
}

fn mac(key: &[u8; 32], payload: &str) -> Vec<u8> {
    // HMAC accepts keys of any length; this cannot fail.
    let mut m = HmacSha256::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    m.update(b"pilot-guest-v1|");
    m.update(payload.as_bytes());
    m.finalize().into_bytes().to_vec()
}

fn guest_token(key: &[u8; 32], claims: &GuestClaims) -> String {
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap_or_default());
    let sig = URL_SAFE_NO_PAD.encode(mac(key, &payload));
    format!("{payload}.{sig}")
}

fn read_guest_token(key: &[u8; 32], token: &str) -> Option<GuestClaims> {
    let (payload, sig) = token.split_once('.')?;
    let sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
    let mut m = HmacSha256::new_from_slice(key).ok()?;
    m.update(b"pilot-guest-v1|");
    m.update(payload.as_bytes());
    m.verify_slice(&sig).ok()?;
    let claims: GuestClaims =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    (claims.e > OffsetDateTime::now_utc().unix_timestamp()).then_some(claims)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn bad_code(rid: &str) -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "invalid_code",
        "No meeting has this code",
        None,
        rid,
    )
}

/// Normalize a typed code: lower case, dashes optional.
fn normalize_code(code: &str) -> Option<String> {
    let letters: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    (letters.len() == 10 && letters.chars().all(|c| c.is_ascii_lowercase())).then(|| {
        format!(
            "{}-{}-{}",
            letters.get(..3).unwrap_or_default(),
            letters.get(3..7).unwrap_or_default(),
            letters.get(7..).unwrap_or_default()
        )
    })
}

/// A guest's display name: trimmed, 1–60 characters, no control characters.
fn clean_name(name: &str) -> Option<String> {
    let n: String = name.chars().filter(|c| !c.is_control()).collect();
    let n = n.trim();
    let len = n.chars().count();
    (1..=MAX_NAME).contains(&len).then(|| n.to_owned())
}

struct GuestMeeting {
    id: Uuid,
    title: String,
    starts_at: Option<OffsetDateTime>,
    guest_mode: String,
}

/// The meeting behind a code, plus the configured server (None = calls off).
async fn meeting_for_code(
    state: &AppState,
    code: &str,
    rid: &str,
) -> Result<(GuestMeeting, Option<LiveKit>), Response> {
    let Some(code) = normalize_code(code) else {
        return Err(bad_code(rid));
    };
    let Ok(client) = state.auth().db.pool.get().await else {
        return Err(internal(rid));
    };
    let id = match cdb::meeting_by_guest_code(&client, &code).await {
        Ok(Some(id)) => id,
        Ok(None) => return Err(bad_code(rid)),
        Err(_) => return Err(internal(rid)),
    };
    let meeting = match mdb::get_by_id(&client, id).await {
        Ok(Some(m)) => m,
        Ok(None) => return Err(bad_code(rid)),
        Err(_) => return Err(internal(rid)),
    };
    let settings = cdb::settings(&client).await.map_err(|_| internal(rid))?;
    Ok((
        GuestMeeting {
            id,
            title: meeting.title,
            starts_at: meeting.starts_at,
            guest_mode: meeting.guest_mode,
        },
        LiveKit::from_settings(&settings),
    ))
}

/// What an admitted guest needs to connect.
#[derive(Debug, Serialize, ToSchema)]
pub struct GuestJoin {
    pub meeting_id: Uuid,
    pub meeting_title: String,
    pub server_url: String,
    pub token: String,
    pub identity: String,
    pub name: String,
    /// Authorizes the guest chat endpoints.
    pub guest_token: String,
}

fn admit(
    state: &AppState,
    lk: &LiveKit,
    meeting: &GuestMeeting,
    name: &str,
    identity: &str,
) -> GuestJoin {
    let room = meeting.id.to_string();
    let metadata = json!({ "role": "guest" }).to_string();
    let token = lk.join_token(&JoinGrant {
        room: &room,
        identity,
        name,
        metadata: &metadata,
        attributes: BTreeMap::new(),
        can_publish: true,
        hidden: false,
    });
    let guest_token = guest_token(
        &state.auth().attachments.signing_key,
        &GuestClaims {
            m: meeting.id,
            i: identity.to_owned(),
            n: name.to_owned(),
            e: OffsetDateTime::now_utc()
                .unix_timestamp()
                .saturating_add(GUEST_TOKEN_TTL_SECS),
        },
    );
    GuestJoin {
        meeting_id: meeting.id,
        meeting_title: meeting.title.clone(),
        server_url: lk.server_url.clone(),
        token,
        identity: identity.to_owned(),
        name: name.to_owned(),
        guest_token,
    }
}

/// Tell the moderators in the call that the lobby changed. Best-effort.
async fn ping_moderators(lk: &LiveKit, meeting_id: Uuid) {
    let room = meeting_id.to_string();
    let Ok(participants) = lk.list_participants(&room).await else {
        return;
    };
    let mods: Vec<String> = participants
        .iter()
        .filter(|p| {
            matches!(
                call_participant(p).role.as_str(),
                "host" | "cohost" | "admin"
            )
        })
        .map(|p| p.identity.clone())
        .collect();
    if mods.is_empty() {
        return;
    }
    let to: Vec<&str> = mods.iter().map(String::as_str).collect();
    if let Err(e) = lk.send_data(&room, TOPIC_LOBBY, &json!({}), &to).await {
        tracing::debug!(error = %e, "could not notify moderators of the lobby");
    }
}

// ---------------------------------------------------------------------------
// public endpoints
// ---------------------------------------------------------------------------

/// What the join page shows before the guest enters his name.
#[derive(Debug, Serialize, ToSchema)]
pub struct GuestMeetingInfo {
    pub title: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub starts_at: Option<OffsetDateTime>,
    /// `lobby` or `direct`.
    pub guest_mode: String,
    /// Whether calls are available on this instance.
    pub calls_enabled: bool,
}

/// `GET /api/v1/guest/meetings/{code}` — public: the meeting a code opens.
#[utoipa::path(
    get, path = "/api/v1/guest/meetings/{code}", tag = "guests",
    responses((status = 200, body = GuestMeetingInfo), (status = 404))
)]
pub async fn meeting_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> Response {
    let rid = request_id(&headers);
    match meeting_for_code(&state, &code, &rid).await {
        Ok((m, lk)) => Json(GuestMeetingInfo {
            title: m.title,
            starts_at: m.starts_at,
            guest_mode: m.guest_mode,
            calls_enabled: lk.is_some(),
        })
        .into_response(),
        Err(r) => r,
    }
}

/// `POST /api/v1/guest/join` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct GuestJoinRequest {
    pub code: String,
    pub name: String,
}

/// Outcome of a guest's join request or of polling it.
#[derive(Debug, Serialize, ToSchema)]
pub struct GuestJoinStatus {
    /// `waiting`, `admitted` or `rejected`.
    pub status: String,
    /// Poll `GET /api/v1/guest/requests/{request_id}` while waiting.
    pub request_id: Option<Uuid>,
    pub meeting_title: String,
    /// Set once admitted.
    pub join: Option<GuestJoin>,
}

/// `POST /api/v1/guest/join` — public, rate-limited. Joins directly or
/// queues in the lobby, depending on the meeting.
#[utoipa::path(
    post, path = "/api/v1/guest/join", tag = "guests",
    request_body = GuestJoinRequest,
    responses((status = 200, body = GuestJoinStatus), (status = 404), (status = 409), (status = 422), (status = 429))
)]
pub async fn join(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<GuestJoinRequest>, JsonRejection>,
) -> Response {
    let rid = request_id(&headers);
    let req = match parse_body(body, &rid) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let Some(name) = clean_name(&req.name) else {
        return invalid(&rid, "invalid_name", "name must be 1-60 characters");
    };
    let (meeting, lk) = match meeting_for_code(&state, &req.code, &rid).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(lk) = lk else {
        return calls_disabled(&rid);
    };
    let identity = format!("guest-{}", Uuid::new_v4());
    if meeting.guest_mode == "direct" {
        let join = admit(&state, &lk, &meeting, &name, &identity);
        return Json(GuestJoinStatus {
            status: "admitted".into(),
            request_id: None,
            meeting_title: meeting.title.clone(),
            join: Some(join),
        })
        .into_response();
    }
    let request_id = Uuid::new_v4();
    let queued = with_lobby(|map| {
        let waiting = map
            .values()
            .filter(|e| e.meeting_id == meeting.id && e.state == LobbyState::Waiting)
            .count();
        if waiting >= LOBBY_MAX {
            return false;
        }
        map.insert(
            request_id,
            LobbyEntry {
                meeting_id: meeting.id,
                name: name.clone(),
                identity,
                requested_at: OffsetDateTime::now_utc(),
                last_seen: Instant::now(),
                state: LobbyState::Waiting,
                decided: None,
            },
        );
        true
    });
    if !queued {
        return problem(
            StatusCode::TOO_MANY_REQUESTS,
            "lobby_full",
            "Too many guests are waiting",
            None,
            &rid,
        );
    }
    ping_moderators(&lk, meeting.id).await;
    // Hosts and co-hosts who are not in the call hear it on their personal
    // streams.
    if let Ok(client) = state.auth().db.pool.get().await
        && let Ok(mods) = cdb::invitees(&client, meeting.id, true).await
    {
        state.user_events.publish_users(
            &mods,
            &json!({
                "event": "lobby.request",
                "meeting_id": meeting.id,
                "title": meeting.title,
                "name": name,
            }),
        );
    }
    (
        StatusCode::ACCEPTED,
        Json(GuestJoinStatus {
            status: "waiting".into(),
            request_id: Some(request_id),
            meeting_title: meeting.title,
            join: None,
        }),
    )
        .into_response()
}

/// `GET /api/v1/guest/requests/{request_id}` — public: poll a lobby request.
/// Polling keeps it alive; once admitted the answer carries the join data.
#[utoipa::path(
    get, path = "/api/v1/guest/requests/{request_id}", tag = "guests",
    responses((status = 200, body = GuestJoinStatus), (status = 404))
)]
pub async fn poll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request): Path<Uuid>,
) -> Response {
    let rid = request_id(&headers);
    let entry = with_lobby(|map| {
        map.get_mut(&request).map(|e| {
            e.last_seen = Instant::now();
            e.clone()
        })
    });
    let Some(entry) = entry else {
        return not_found(&rid);
    };
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&rid);
    };
    let meeting = match mdb::get_by_id(&client, entry.meeting_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return not_found(&rid),
        Err(_) => return internal(&rid),
    };
    let status = match entry.state {
        LobbyState::Waiting => "waiting",
        LobbyState::Admitted => "admitted",
        LobbyState::Rejected => "rejected",
    };
    let join = if entry.state == LobbyState::Admitted {
        let Ok(settings) = cdb::settings(&client).await else {
            return internal(&rid);
        };
        let Some(lk) = LiveKit::from_settings(&settings) else {
            return calls_disabled(&rid);
        };
        let gm = GuestMeeting {
            id: meeting.id,
            title: meeting.title.clone(),
            starts_at: meeting.starts_at,
            guest_mode: meeting.guest_mode.clone(),
        };
        Some(admit(&state, &lk, &gm, &entry.name, &entry.identity))
    } else {
        None
    };
    Json(GuestJoinStatus {
        status: status.into(),
        request_id: Some(request),
        meeting_title: meeting.title,
        join,
    })
    .into_response()
}

/// `DELETE /api/v1/guest/requests/{request_id}` — public: a waiting guest
/// gives up. The request disappears from the moderators' lobby at once.
#[utoipa::path(
    delete, path = "/api/v1/guest/requests/{request_id}", tag = "guests",
    responses((status = 204), (status = 404))
)]
pub async fn cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request): Path<Uuid>,
) -> Response {
    let rid = request_id(&headers);
    let removed = with_lobby(|map| {
        match map.get(&request) {
            Some(e) if e.state == LobbyState::Waiting => {}
            // Decided requests stay readable; only waiting ones are withdrawn.
            Some(_) => return Some(None),
            None => return None,
        }
        map.remove(&request).map(|e| Some(e.meeting_id))
    });
    let meeting_id = match removed {
        None => return not_found(&rid),
        Some(None) => return StatusCode::NO_CONTENT.into_response(),
        Some(Some(m)) => m,
    };
    if let Ok(client) = state.auth().db.pool.get().await
        && let Ok(settings) = cdb::settings(&client).await
        && let Some(lk) = LiveKit::from_settings(&settings)
    {
        ping_moderators(&lk, meeting_id).await;
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Guest token, as a query parameter.
#[derive(Debug, Deserialize, IntoParams)]
pub struct GuestTokenQuery {
    pub guest_token: String,
}

fn guest_claims(state: &AppState, token: &str, rid: &str) -> Result<GuestClaims, Response> {
    read_guest_token(&state.auth().attachments.signing_key, token).ok_or_else(|| {
        problem(
            StatusCode::UNAUTHORIZED,
            "invalid_guest_token",
            "Guest session expired",
            None,
            rid,
        )
    })
}

/// `GET /api/v1/guest/chat?guest_token=` — the current call's chat.
#[utoipa::path(
    get, path = "/api/v1/guest/chat", tag = "guests", params(GuestTokenQuery),
    responses((status = 200, body = ChatResponse), (status = 401))
)]
pub async fn list_chat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GuestTokenQuery>,
) -> Response {
    let rid = request_id(&headers);
    let claims = match guest_claims(&state, &q.guest_token, &rid) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&rid);
    };
    cdb::chat_current(&client, claims.m).await.map_or_else(
        |_| internal(&rid),
        |list| {
            Json(ChatResponse {
                messages: list.into_iter().map(ChatMessageDto::from).collect(),
            })
            .into_response()
        },
    )
}

/// `POST /api/v1/guest/chat?guest_token=` — a guest's chat message.
#[utoipa::path(
    post, path = "/api/v1/guest/chat", tag = "guests", params(GuestTokenQuery),
    request_body = SendChatRequest,
    responses((status = 201, body = ChatMessageDto), (status = 401), (status = 409), (status = 422))
)]
pub async fn send_chat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GuestTokenQuery>,
    body: Result<Json<SendChatRequest>, JsonRejection>,
) -> Response {
    let rid = request_id(&headers);
    let claims = match guest_claims(&state, &q.guest_token, &rid) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let req = match parse_body(body, &rid) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let text = req.text.trim();
    if text.is_empty() || text.chars().count() > MAX_CHAT {
        return invalid(&rid, "invalid_text", "text must be 1-4000 characters");
    }
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&rid);
    };
    let Ok(settings) = cdb::settings(&client).await else {
        return internal(&rid);
    };
    let Some(lk) = LiveKit::from_settings(&settings) else {
        return calls_disabled(&rid);
    };
    let msg = match cdb::chat_insert(&client, claims.m, None, &claims.n, &claims.i, text).await {
        Ok(m) => ChatMessageDto::from(m),
        Err(_) => return internal(&rid),
    };
    let payload = serde_json::to_value(&msg).unwrap_or_default();
    if let Err(e) = lk
        .send_data(&claims.m.to_string(), TOPIC_CHAT, &payload, &[])
        .await
    {
        tracing::warn!(error = %e, "could not relay guest chat message");
    }
    (StatusCode::CREATED, Json(msg)).into_response()
}

// ---------------------------------------------------------------------------
// moderator endpoints
// ---------------------------------------------------------------------------

/// A guest waiting to be admitted.
#[derive(Debug, Serialize, ToSchema)]
pub struct LobbyRequestDto {
    pub id: Uuid,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub requested_at: OffsetDateTime,
}

/// The meeting's lobby.
#[derive(Debug, Serialize, ToSchema)]
pub struct LobbyResponse {
    pub requests: Vec<LobbyRequestDto>,
}

/// `POST …/call/lobby/{request_id}` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct LobbyDecision {
    pub admit: bool,
}

/// Require the caller to moderate meeting `id`; returns the server.
async fn moderator(
    state: &AppState,
    user: &AuthUser,
    headers: &HeaderMap,
    id: Uuid,
) -> Result<(String, LiveKit), Response> {
    let (scope, _) = scope_for_meeting(state, user, headers, id).await?;
    let rid = scope.rid.clone();
    let Ok(client) = state.auth().db.pool.get().await else {
        return Err(internal(&rid));
    };
    let view = crate::meetings::rights(&client, &scope, id)
        .await
        .map_err(|_| internal(&rid))?
        .view;
    if !view {
        return Err(scope.deny());
    }
    let rights = call_rights(&client, &scope, id)
        .await
        .map_err(|_| internal(&rid))?;
    if !rights.moderate {
        return Err(forbidden(&rid));
    }
    let settings = cdb::settings(&client).await.map_err(|_| internal(&rid))?;
    let Some(lk) = LiveKit::from_settings(&settings) else {
        return Err(calls_disabled(&rid));
    };
    Ok((rid, lk))
}

/// `GET /api/v1/meetings/{meeting_id}/call/lobby` — guests waiting to be
/// admitted, oldest first. Moderators only.
#[utoipa::path(
    get, path = "/api/v1/meetings/{meeting_id}/call/lobby", tag = "meetings",
    responses((status = 200, body = LobbyResponse), (status = 403), (status = 404), (status = 409))
)]
pub async fn list_lobby(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = moderator(&state, &user, &headers, id).await {
        return r;
    }
    let mut requests: Vec<LobbyRequestDto> = with_lobby(|map| {
        map.iter()
            .filter(|(_, e)| e.meeting_id == id && e.state == LobbyState::Waiting)
            .map(|(rid, e)| LobbyRequestDto {
                id: *rid,
                name: e.name.clone(),
                requested_at: e.requested_at,
            })
            .collect()
    });
    requests.sort_by_key(|r| r.requested_at);
    Json(LobbyResponse { requests }).into_response()
}

/// `POST /api/v1/meetings/{meeting_id}/call/lobby/{request_id}` — admit or
/// reject a waiting guest. Moderators only.
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/call/lobby/{request_id}", tag = "meetings",
    request_body = LobbyDecision,
    responses((status = 204), (status = 403), (status = 404), (status = 409))
)]
pub async fn decide(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path((id, request)): Path<(Uuid, Uuid)>,
    body: Result<Json<LobbyDecision>, JsonRejection>,
) -> Response {
    let (rid, lk) = match moderator(&state, &user, &headers, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let decision = match parse_body(body, &rid) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let found = with_lobby(|map| match map.get_mut(&request) {
        Some(e) if e.meeting_id == id && e.state == LobbyState::Waiting => {
            e.state = if decision.admit {
                LobbyState::Admitted
            } else {
                LobbyState::Rejected
            };
            e.decided = Some(Instant::now());
            true
        }
        _ => false,
    });
    if !found {
        return not_found(&rid);
    }
    ping_moderators(&lk, id).await;
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_normalized() {
        assert_eq!(
            normalize_code("bcd-fghj-kmn").as_deref(),
            Some("bcd-fghj-kmn")
        );
        assert_eq!(
            normalize_code(" BCDFGHJKMN ").as_deref(),
            Some("bcd-fghj-kmn")
        );
        assert!(normalize_code("bcd-fghj").is_none());
        assert!(normalize_code("bcd-fghj-km1").is_none());
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("  Ann \u{7} ").as_deref(), Some("Ann"));
        assert!(clean_name("   ").is_none());
        assert!(clean_name(&"x".repeat(61)).is_none());
    }

    #[test]
    fn guest_tokens_are_signed_and_expire() {
        let key = [7u8; 32];
        let claims = GuestClaims {
            m: Uuid::nil(),
            i: "guest-1".into(),
            n: "Ann".into(),
            e: OffsetDateTime::now_utc().unix_timestamp() + 60,
        };
        let t = guest_token(&key, &claims);
        assert_eq!(read_guest_token(&key, &t).unwrap().i, "guest-1");
        assert!(read_guest_token(&[8u8; 32], &t).is_none());
        let mut tampered = t;
        tampered.insert(3, 'x');
        assert!(read_guest_token(&key, &tampered).is_none());
        let old = guest_token(&key, &GuestClaims { e: 1, ..claims });
        assert!(read_guest_token(&key, &old).is_none());
    }
}
