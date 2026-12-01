//! Meeting calls: joining, call state, moderation, chat, the LiveKit webhook
//! and the admin settings.
//!
//! Pilot is the gatekeeper. LiveKit only admits holders of a short-lived token
//! that [`join`] signs after checking the invitation, and every moderation
//! action goes through Pilot (which re-checks the caller's meeting role) to
//! LiveKit's room service. Clients never get room-admin rights.
//!
//! Each meeting's room is named after the meeting id. A participant's
//! identity is his user id; guests (phase 4) get `guest-<uuid>`.
#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use intellipilot_core::meeting::MeetingRole;
use intellipilot_db::calls::{self as cdb, CallSettingsUpdate};
use intellipilot_db::meetings as mdb;
use intellipilot_db::users as udb;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::{AuthUser, SuperadminUser, request_id};
use crate::livekit::{JoinGrant, LiveKit, ParticipantInfo, WebhookEvent};
use crate::meetings::{
    Scope, forbidden, internal, invalid, parse_body, problem, scope_for_meeting,
};
use crate::state::AppState;

/// Data topics clients listen on.
pub const TOPIC_CHAT: &str = "pilot.chat";
pub const TOPIC_ASK_UNMUTE: &str = "pilot.ask_unmute";
pub const TOPIC_ROLES: &str = "pilot.roles";

const MAX_CHAT: usize = 4_000;

// ---------------------------------------------------------------------------
// access
// ---------------------------------------------------------------------------

/// What the caller may do in a meeting's call.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CallRights {
    /// Invited (any role) or superadmin.
    pub(crate) join: bool,
    /// Host, co-host or superadmin.
    pub(crate) moderate: bool,
    /// The caller's meeting role, if invited.
    pub(crate) role: Option<MeetingRole>,
}

/// Resolve the caller's call rights on meeting `id`.
pub(crate) async fn call_rights(
    client: &deadpool_postgres::Client,
    scope: &Scope,
    id: Uuid,
) -> Result<CallRights, intellipilot_db::DbError> {
    let role = mdb::role_of(client, id, scope.actor_id).await?;
    let sa = scope.is_superadmin;
    Ok(CallRights {
        join: role.is_some() || sa,
        moderate: role.is_some_and(MeetingRole::can_modify) || sa,
        role,
    })
}

const fn role_name(role: Option<MeetingRole>) -> &'static str {
    match role {
        Some(MeetingRole::Host) => "host",
        Some(MeetingRole::Cohost) => "cohost",
        Some(MeetingRole::Participant) => "participant",
        // Superadmin who is not invited.
        None => "admin",
    }
}

pub(crate) fn calls_disabled(rid: &str) -> Response {
    problem(
        StatusCode::CONFLICT,
        "calls_disabled",
        "Calls are not available",
        Some("A superadmin has to enable and configure calls first.".into()),
        rid,
    )
}

pub(crate) fn livekit_unavailable(rid: &str, e: &crate::livekit::LiveKitError) -> Response {
    tracing::warn!(error = %e, "livekit request failed");
    problem(
        StatusCode::BAD_GATEWAY,
        "call_server_unavailable",
        "The call server did not answer",
        None,
        rid,
    )
}

/// Everything a call handler needs: the meeting scope, the caller's call
/// rights and the configured server.
pub(crate) struct CallCtx {
    pub(crate) scope: Scope,
    pub(crate) rights: CallRights,
    pub(crate) lk: LiveKit,
    pub(crate) room: String,
}

/// Load the call context of meeting `id`; 404 when the caller cannot see the
/// meeting, 403 when he cannot join, 409 when calls are off.
pub(crate) async fn call_ctx(
    state: &AppState,
    user: &AuthUser,
    headers: &HeaderMap,
    id: Uuid,
) -> Result<CallCtx, Response> {
    let (scope, _meeting) = scope_for_meeting(state, user, headers, id).await?;
    let rid = scope.rid.clone();
    let Ok(client) = state.auth().db.pool.get().await else {
        return Err(internal(&rid));
    };
    let rights = call_rights(&client, &scope, id)
        .await
        .map_err(|_| internal(&rid))?;
    let view = crate::meetings::rights(&client, &scope, id)
        .await
        .map_err(|_| internal(&rid))?
        .view;
    if !view {
        return Err(scope.deny());
    }
    if !rights.join {
        return Err(forbidden(&rid));
    }
    let settings = cdb::settings(&client).await.map_err(|_| internal(&rid))?;
    let Some(lk) = LiveKit::from_settings(&settings) else {
        return Err(calls_disabled(&rid));
    };
    Ok(CallCtx {
        scope,
        rights,
        lk,
        room: id.to_string(),
    })
}

// ---------------------------------------------------------------------------
// call state + join
// ---------------------------------------------------------------------------

/// Someone in the call right now.
#[derive(Debug, Serialize, ToSchema)]
pub struct CallParticipant {
    pub identity: String,
    pub name: String,
    /// The Pilot user, or null for a guest.
    pub user_id: Option<Uuid>,
    /// `host`, `cohost`, `participant`, `admin` or `guest`.
    pub role: String,
    /// When he raised his hand (RFC 3339), or null.
    pub hand_raised_at: Option<String>,
}

/// The call of one meeting.
#[derive(Debug, Serialize, ToSchema)]
pub struct CallState {
    /// Since when the call is running, or null.
    #[serde(with = "time::serde::rfc3339::option")]
    pub live_since: Option<OffsetDateTime>,
    pub can_moderate: bool,
    pub participants: Vec<CallParticipant>,
    /// Recording is set up, so moderators may start one (V033).
    pub recording_available: bool,
    /// The running recording, or null.
    pub recording: Option<crate::recordings::RecordingDto>,
}

/// Metadata Pilot puts on each participant (JSON in LiveKit's `metadata`).
#[derive(Debug, Deserialize, Serialize)]
struct PilotMeta {
    #[serde(default)]
    user_id: Option<Uuid>,
    #[serde(default)]
    role: String,
}

pub(crate) fn call_participant(p: &ParticipantInfo) -> CallParticipant {
    let meta: PilotMeta = serde_json::from_str(&p.metadata).unwrap_or_else(|_| PilotMeta {
        user_id: None,
        role: "guest".into(),
    });
    CallParticipant {
        identity: p.identity.clone(),
        name: p.name.clone(),
        user_id: meta.user_id,
        role: meta.role,
        hand_raised_at: p.attributes.get("hand").filter(|v| !v.is_empty()).cloned(),
    }
}

/// `GET /api/v1/meetings/{meeting_id}/call` — who is in the call.
#[utoipa::path(
    get, path = "/api/v1/meetings/{meeting_id}/call", tag = "meetings",
    responses((status = 200, body = CallState), (status = 403), (status = 404), (status = 409))
)]
pub async fn get_call(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match call_ctx(&state, &user, &headers, id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let rid = &ctx.scope.rid;
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    let live_since = match mdb::get_by_id(&client, id).await {
        Ok(Some(m)) => m.live_since,
        Ok(None) => return ctx.scope.deny(),
        Err(_) => return internal(rid),
    };
    let recording_available = cdb::settings(&client)
        .await
        .is_ok_and(|s| crate::recordings::available(&state, &s));
    let recording = crate::recordings::running(&client, id).await;
    let participants = match ctx.lk.list_participants(&ctx.room).await {
        Ok(list) => list
            .iter()
            .filter(|p| p.is_person())
            .map(call_participant)
            .collect(),
        Err(e) => return livekit_unavailable(rid, &e),
    };
    Json(CallState {
        live_since,
        can_moderate: ctx.rights.moderate,
        participants,
        recording_available,
        recording,
    })
    .into_response()
}

/// What a client needs to connect.
#[derive(Debug, Serialize, ToSchema)]
pub struct JoinResponse {
    /// LiveKit URL to connect to (`wss://…`).
    pub server_url: String,
    /// Join token, valid for a few minutes.
    pub token: String,
    pub identity: String,
    pub name: String,
    /// `host`, `cohost`, `participant` or `admin`.
    pub role: String,
    pub can_moderate: bool,
}

/// `POST /api/v1/meetings/{meeting_id}/call/join` — a token for the call.
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/call/join", tag = "meetings",
    responses((status = 200, body = JoinResponse), (status = 403), (status = 404), (status = 409))
)]
pub async fn join(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match call_ctx(&state, &user, &headers, id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let rid = &ctx.scope.rid;
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    let me = match udb::find_by_id(&client, user.user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => return forbidden(rid),
        Err(_) => return internal(rid),
    };
    let name = if me.full_name.trim().is_empty() {
        me.username
    } else {
        me.full_name
    };
    let identity = user.user_id.to_string();
    let role = role_name(ctx.rights.role);
    let metadata = json!({ "user_id": user.user_id, "role": role }).to_string();
    let token = ctx.lk.join_token(&JoinGrant {
        room: &ctx.room,
        identity: &identity,
        name: &name,
        metadata: &metadata,
        attributes: BTreeMap::new(),
        can_publish: true,
        hidden: false,
    });
    Json(JoinResponse {
        server_url: ctx.lk.server_url.clone(),
        token,
        identity,
        name,
        role: role.to_owned(),
        can_moderate: ctx.rights.moderate,
    })
    .into_response()
}

// ---------------------------------------------------------------------------
// moderation
// ---------------------------------------------------------------------------

/// A moderation action.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModerationAction {
    /// Mute one participant's track (`source`, default microphone).
    Mute,
    /// Mute every other participant's microphone.
    MuteAll,
    /// Ask one participant to unmute (browsers forbid unmuting remotely).
    AskUnmute,
    /// Lower one participant's raised hand.
    LowerHand,
    /// Remove one participant from the call.
    Remove,
    /// End the call for everyone.
    End,
}

/// `POST …/call/moderate` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ModerateRequest {
    pub action: ModerationAction,
    /// The participant acted on (all but `mute_all` and `end`).
    #[serde(default)]
    pub identity: Option<String>,
    /// For `mute`: `microphone` (default), `camera` or `screen_share`.
    #[serde(default)]
    pub source: Option<String>,
}

/// `POST /api/v1/meetings/{meeting_id}/call/moderate` — host / co-host /
/// superadmin actions on the call.
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/call/moderate", tag = "meetings",
    request_body = ModerateRequest,
    responses((status = 204), (status = 403), (status = 404), (status = 409), (status = 422))
)]
pub async fn moderate(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Result<Json<ModerateRequest>, JsonRejection>,
) -> Response {
    let ctx = match call_ctx(&state, &user, &headers, id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let rid = ctx.scope.rid.clone();
    let req = match parse_body(body, &rid) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if !ctx.rights.moderate {
        return forbidden(&rid);
    }
    let me = user.user_id.to_string();
    let result = match req.action {
        ModerationAction::MuteAll => mute_all(&ctx, &me).await,
        ModerationAction::End => ctx.lk.delete_room(&ctx.room).await,
        action => {
            let Some(target) = req.identity.as_deref().filter(|t| !t.is_empty()) else {
                return invalid(&rid, "identity_required", "this action needs an identity");
            };
            let participants = match ctx.lk.list_participants(&ctx.room).await {
                Ok(p) => p,
                Err(e) => return livekit_unavailable(&rid, &e),
            };
            let Some(p) = participants.iter().find(|p| p.identity == target) else {
                return problem(
                    StatusCode::NOT_FOUND,
                    "not_in_call",
                    "That participant is not in the call",
                    None,
                    &rid,
                );
            };
            if action == ModerationAction::Remove && !may_remove(&ctx, &me, p) {
                return forbidden(&rid);
            }
            act_on(&ctx, action, p, req.source.as_deref()).await
        }
    };
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => livekit_unavailable(&rid, &e),
    }
}

/// Nobody removes himself this way, and only the host or a superadmin may
/// remove the host.
fn may_remove(ctx: &CallCtx, me: &str, target: &ParticipantInfo) -> bool {
    if target.identity == me {
        return false;
    }
    let target_role = call_participant(target).role;
    target_role != "host" || ctx.scope.is_superadmin || ctx.rights.role == Some(MeetingRole::Host)
}

async fn mute_all(ctx: &CallCtx, me: &str) -> Result<(), crate::livekit::LiveKitError> {
    let participants = ctx.lk.list_participants(&ctx.room).await?;
    for p in participants
        .iter()
        .filter(|p| p.is_person() && p.identity != me)
    {
        for t in p
            .tracks
            .iter()
            .filter(|t| !t.muted && t.source_name() == "microphone")
        {
            ctx.lk.mute_track(&ctx.room, &p.identity, &t.sid).await?;
        }
    }
    Ok(())
}

async fn act_on(
    ctx: &CallCtx,
    action: ModerationAction,
    p: &ParticipantInfo,
    source: Option<&str>,
) -> Result<(), crate::livekit::LiveKitError> {
    match action {
        ModerationAction::Mute => {
            let want = source.unwrap_or("microphone");
            for t in p
                .tracks
                .iter()
                .filter(|t| !t.muted && t.source_name() == want)
            {
                ctx.lk.mute_track(&ctx.room, &p.identity, &t.sid).await?;
            }
            Ok(())
        }
        ModerationAction::AskUnmute => {
            ctx.lk
                .send_data(
                    &ctx.room,
                    TOPIC_ASK_UNMUTE,
                    &json!({}),
                    &[p.identity.as_str()],
                )
                .await
        }
        ModerationAction::LowerHand => {
            let mut attrs = BTreeMap::new();
            attrs.insert("hand", "");
            ctx.lk.set_attributes(&ctx.room, &p.identity, &attrs).await
        }
        ModerationAction::Remove => ctx.lk.remove_participant(&ctx.room, &p.identity).await,
        ModerationAction::MuteAll | ModerationAction::End => Ok(()),
    }
}

/// Tell everyone in the call to reload the meeting's roles (after co-hosts
/// changed). Best-effort: a call that is not running has nobody to tell.
pub(crate) async fn notify_roles_changed(state: &AppState, meeting_id: Uuid) {
    let Ok(client) = state.auth().db.pool.get().await else {
        return;
    };
    let Ok(settings) = cdb::settings(&client).await else {
        return;
    };
    let Some(lk) = LiveKit::from_settings(&settings) else {
        return;
    };
    let live = mdb::get_by_id(&client, meeting_id)
        .await
        .ok()
        .flatten()
        .is_some_and(|m| m.live_since.is_some());
    if live
        && let Err(e) = lk
            .send_data(&meeting_id.to_string(), TOPIC_ROLES, &json!({}), &[])
            .await
    {
        tracing::debug!(error = %e, "could not announce role change");
    }
}

// ---------------------------------------------------------------------------
// chat
// ---------------------------------------------------------------------------

/// One chat message.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChatMessageDto {
    pub id: Uuid,
    pub identity: String,
    pub name: String,
    pub user_id: Option<Uuid>,
    pub text: String,
    #[serde(with = "time::serde::rfc3339")]
    pub sent_at: OffsetDateTime,
}

impl From<cdb::ChatMessage> for ChatMessageDto {
    fn from(m: cdb::ChatMessage) -> Self {
        Self {
            id: m.id,
            identity: m.identity,
            name: m.sender_name,
            user_id: m.user_id,
            text: m.body,
            sent_at: m.sent_at,
        }
    }
}

/// The current call's chat.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChatResponse {
    pub messages: Vec<ChatMessageDto>,
}

/// `POST …/call/chat` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SendChatRequest {
    pub text: String,
}

/// `GET /api/v1/meetings/{meeting_id}/call/chat` — this call's chat so far.
#[utoipa::path(
    get, path = "/api/v1/meetings/{meeting_id}/call/chat", tag = "meetings",
    responses((status = 200, body = ChatResponse), (status = 403), (status = 404), (status = 409))
)]
pub async fn list_chat(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match call_ctx(&state, &user, &headers, id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let rid = &ctx.scope.rid;
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    cdb::chat_current(&client, id).await.map_or_else(
        |_| internal(rid),
        |list| {
            Json(ChatResponse {
                messages: list.into_iter().map(ChatMessageDto::from).collect(),
            })
            .into_response()
        },
    )
}

/// `POST /api/v1/meetings/{meeting_id}/call/chat` — send a chat message to
/// everyone in the call. Stored, then relayed on the `pilot.chat` topic.
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/call/chat", tag = "meetings",
    request_body = SendChatRequest,
    responses((status = 201, body = ChatMessageDto), (status = 403), (status = 404), (status = 409), (status = 422))
)]
pub async fn send_chat(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Result<Json<SendChatRequest>, JsonRejection>,
) -> Response {
    let ctx = match call_ctx(&state, &user, &headers, id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let rid = ctx.scope.rid.clone();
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
    let name = match udb::find_by_id(&client, user.user_id).await {
        Ok(Some(u)) if !u.full_name.trim().is_empty() => u.full_name,
        Ok(Some(u)) => u.username,
        Ok(None) => return forbidden(&rid),
        Err(_) => return internal(&rid),
    };
    let identity = user.user_id.to_string();
    let msg = match cdb::chat_insert(&client, id, Some(user.user_id), &name, &identity, text).await
    {
        Ok(m) => ChatMessageDto::from(m),
        Err(_) => return internal(&rid),
    };
    let payload = serde_json::to_value(&msg).unwrap_or_default();
    if let Err(e) = ctx.lk.send_data(&ctx.room, TOPIC_CHAT, &payload, &[]).await {
        // Stored anyway; clients that missed it see it on the next reload.
        tracing::warn!(error = %e, "could not relay chat message");
    }
    (StatusCode::CREATED, Json(msg)).into_response()
}

/// Write the current call's chat into a `chat` file on the meeting and mark
/// the messages archived. Nothing happens when there was no chat.
async fn archive_chat(state: &AppState, meeting_id: Uuid) {
    use std::fmt::Write as _;
    let auth = state.auth();
    let Ok(client) = auth.db.pool.get().await else {
        return;
    };
    let Ok(messages) = cdb::chat_current(&client, meeting_id).await else {
        return;
    };
    let Some(first) = messages.first() else {
        return;
    };
    let Ok(Some(meeting)) = mdb::get_by_id(&client, meeting_id).await else {
        return;
    };
    // The file needs an uploader: the host, else the creator, else whoever
    // wrote first.
    let Some(owner) = meeting
        .host_id
        .or(meeting.created_by)
        .or_else(|| messages.iter().find_map(|m| m.user_id))
    else {
        return;
    };
    let started = first.sent_at;
    let mut text = format!("# Chat — {}\n\n", meeting.title.replace('\n', " "));
    for m in &messages {
        let at = m
            .sent_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        let _ = write!(text, "**{}** · {at}\n\n{}\n\n", m.sender_name, m.body);
    }
    let bytes = text.into_bytes();
    let sha = hex_sha256(&bytes);
    let date = started.date();
    let filename = format!(
        "chat-{date}-{:02}{:02}.md",
        started.hour(),
        started.minute()
    );
    let key = intellipilot_storage::shard_key(&sha);
    let size = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
    if let Err(e) = auth
        .attachments
        .storage
        .put(&key, Bytes::from(bytes), "text/markdown")
        .await
    {
        tracing::warn!(error = %e, "could not store chat log");
        return;
    }
    let created = intellipilot_db::attachments::create(
        &client,
        meeting.project_id,
        "meeting",
        meeting_id,
        owner,
        &filename,
        "text/markdown",
        size,
        &sha,
        &key,
        Some("chat"),
    )
    .await;
    if created.is_ok() {
        let ids: Vec<Uuid> = messages.iter().map(|m| m.id).collect();
        if let Err(e) = cdb::chat_mark_archived(&client, &ids).await {
            tracing::warn!(error = %e, "could not mark chat archived");
        }
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

// ---------------------------------------------------------------------------
// guest code
// ---------------------------------------------------------------------------

/// A meeting's guest code.
#[derive(Debug, Serialize, ToSchema)]
pub struct GuestCodeResponse {
    pub guest_code: String,
}

/// `POST /api/v1/meetings/{meeting_id}/guest-code` — replace the guest code
/// (the old one stops working). Host, co-hosts and superadmin.
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/guest-code", tag = "meetings",
    responses((status = 200, body = GuestCodeResponse), (status = 403), (status = 404))
)]
pub async fn regenerate_guest_code(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let (scope, _) = match scope_for_meeting(&state, &user, &headers, id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let rid = &scope.rid;
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    let Ok(view) = crate::meetings::rights(&client, &scope, id).await else {
        return internal(rid);
    };
    if !view.view {
        return scope.deny();
    }
    match call_rights(&client, &scope, id).await {
        Ok(r) if r.moderate => {}
        Ok(_) => return forbidden(rid),
        Err(_) => return internal(rid),
    }
    match cdb::regenerate_guest_code(&client, id).await {
        Ok(Some(code)) => Json(GuestCodeResponse { guest_code: code }).into_response(),
        Ok(None) => scope.deny(),
        Err(_) => internal(rid),
    }
}

// ---------------------------------------------------------------------------
// webhook
// ---------------------------------------------------------------------------

/// `POST /api/v1/livekit/webhook` — events from the LiveKit server, signed
/// with the API secret. Tracks the live state and attendance, and saves the
/// chat when a call ends.
pub async fn webhook(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(client) = state.auth().db.pool.get().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(settings) = cdb::settings(&client).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    // Accept events even while calls are switched off, so a call that was
    // running when an admin disabled them still closes cleanly.
    if settings.api_key.is_empty() || settings.api_secret.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let lk = LiveKit::new(
        &settings.server_url,
        &settings.api_url,
        &settings.api_key,
        &settings.api_secret,
    );
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !lk.verify_webhook(auth, &body) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(event) = serde_json::from_slice::<WebhookEvent>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Some(info) = event.egress_info.as_ref()
        && event.event.starts_with("egress_")
    {
        return egress_event(&state, &event.event, info).await;
    }
    let Some(meeting_id) = event
        .room
        .as_ref()
        .and_then(|r| Uuid::parse_str(&r.name).ok())
    else {
        // Not one of our rooms.
        return StatusCode::OK.into_response();
    };
    let now = OffsetDateTime::now_utc();
    let result = match event.event.as_str() {
        "room_started" => match cdb::set_live(&client, meeting_id, true).await {
            Ok(changed) => {
                if changed {
                    announce(&state, &client, meeting_id, "meeting.live").await;
                }
                // Even when the meeting still looked live (a lost
                // room_finished), a new room is a new call: record it when
                // the meeting asks for that.
                start_auto_record(&state, &lk, meeting_id);
                Ok(())
            }
            Err(e) => Err(e),
        },
        "room_finished" => {
            let r = cdb::set_live(&client, meeting_id, false).await;
            if matches!(r, Ok(true)) {
                announce(&state, &client, meeting_id, "meeting.ended").await;
            }
            let r2 = cdb::attendance_close_all(&client, meeting_id, now).await;
            archive_chat(&state, meeting_id).await;
            r.and(r2).map(drop)
        }
        "participant_joined" => match event.participant.as_ref().filter(|p| p.is_person()) {
            Some(p) => {
                // A participant joining also proves the room is live (the
                // room_started event may have been lost).
                match cdb::set_live(&client, meeting_id, true).await {
                    Ok(true) => went_live(&state, &client, &lk, meeting_id).await,
                    Ok(false) => {}
                    Err(e) => tracing::warn!(error = %e, "could not mark call live"),
                }
                let meta = call_participant(p);
                let guest_name = if meta.user_id.is_some() {
                    ""
                } else {
                    p.name.as_str()
                };
                cdb::attendance_join(
                    &client,
                    meeting_id,
                    meta.user_id,
                    guest_name,
                    &p.identity,
                    now,
                )
                .await
            }
            None => Ok(()),
        },
        "participant_left" => match event.participant.as_ref().filter(|p| p.is_person()) {
            Some(p) => {
                let r = cdb::attendance_leave(&client, meeting_id, &p.identity, now).await;
                crate::recordings::on_left(&state, &lk, meeting_id).await;
                r
            }
            None => Ok(()),
        },
        _ => Ok(()),
    };
    if let Err(e) = result {
        tracing::warn!(error = %e, event = %event.event, "livekit webhook not applied");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    StatusCode::OK.into_response()
}

/// An `egress_*` event: a recording moved on.
async fn egress_event(
    state: &AppState,
    event: &str,
    info: &crate::livekit::EgressInfo,
) -> Response {
    match crate::recordings::on_egress(state, info).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, %event, "egress webhook not applied");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// A call went live: tell the invitees and start an automatic recording.
async fn went_live(
    state: &AppState,
    client: &deadpool_postgres::Client,
    lk: &LiveKit,
    meeting_id: Uuid,
) {
    announce(state, client, meeting_id, "meeting.live").await;
    start_auto_record(state, lk, meeting_id);
}

/// Start the meeting's automatic recording, if it has one, in the
/// background: Egress joins the room, which takes a moment, and the webhook
/// answers at once. A recording already running is left alone.
fn start_auto_record(state: &AppState, lk: &LiveKit, meeting_id: Uuid) {
    let (state, lk) = (state.clone(), lk.clone());
    tokio::spawn(async move { crate::recordings::on_live(&state, &lk, meeting_id).await });
}

/// Tell a meeting's invitees on their personal streams that its call went
/// live or ended (`event`). Identifiers only.
async fn announce(
    state: &AppState,
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    event: &str,
) {
    match cdb::invitees(client, meeting_id, false).await {
        Ok(users) => state
            .user_events
            .publish_users(&users, &json!({ "event": event, "meeting_id": meeting_id })),
        Err(e) => tracing::warn!(error = %e, "could not load invitees"),
    }
}

// ---------------------------------------------------------------------------
// ringing
// ---------------------------------------------------------------------------

/// How often the ringer looks for meetings that just started.
pub const RING_TICK: std::time::Duration = std::time::Duration::from_secs(15);
/// A start older than this when first seen does not ring any more.
pub const RING_WINDOW_SECS: i64 = 600;

/// Ring the invitees of the meetings that just started.
///
/// Sends `meeting.ring` on their personal streams and returns how many
/// meetings rang. Each meeting rings once; a changed start re-arms it.
pub async fn ring_due(state: &AppState) -> usize {
    let Ok(client) = state.auth().db.pool.get().await else {
        return 0;
    };
    let due = match cdb::claim_due_rings(&client, RING_WINDOW_SECS).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "could not claim due meetings");
            return 0;
        }
    };
    for m in &due {
        let starts_at = m
            .starts_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        state.user_events.publish_users(
            &m.invitees,
            &json!({
                "event": "meeting.ring",
                "meeting_id": m.meeting_id,
                "project_id": m.project_id,
                "title": m.title,
                "starts_at": starts_at,
            }),
        );
    }
    due.len()
}

/// Create the missing occurrences of every recurring series up to the
/// horizon. Returns how many were created.
pub async fn extend_series(state: &AppState) -> usize {
    let Ok(mut client) = state.auth().db.pool.get().await else {
        return 0;
    };
    let horizon = crate::meetings::series_horizon(OffsetDateTime::now_utc().date());
    match intellipilot_db::series::extend_all(&mut client, horizon).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "could not extend meeting series");
            0
        }
    }
}

/// Run [`ring_due`] every [`RING_TICK`], and [`extend_series`] at start and
/// then hourly, for the life of the process.
pub fn spawn_ringer(state: AppState) {
    const EXTEND_EVERY: u32 = 240; // ticks: one hour
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(RING_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut tick: u32 = 0;
        loop {
            ticker.tick().await;
            if tick.is_multiple_of(EXTEND_EVERY) {
                let n = extend_series(&state).await;
                if n > 0 {
                    tracing::info!(meetings = n, "created recurring meeting occurrences");
                }
            }
            tick = tick.wrapping_add(1);
            let n = ring_due(&state).await;
            if n > 0 {
                tracing::info!(meetings = n, "rang meeting invitees");
            }
        }
    });
}

// ---------------------------------------------------------------------------
// admin settings
// ---------------------------------------------------------------------------

/// Call settings as the admin UI sees them (the secret is never returned).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize, ToSchema)]
pub struct CallSettingsResponse {
    pub enabled: bool,
    pub server_url: String,
    pub api_url: String,
    pub api_key: String,
    pub api_secret_set: bool,
    /// Calls are on and fully configured.
    pub usable: bool,
    /// Recording is switched on (it also needs Egress).
    pub recording_enabled: bool,
    /// The deployment has a recordings folder
    /// (`INTELLIPILOT_RECORDINGS_DIR`); without it recording cannot work.
    pub recording_folder_configured: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

fn settings_response(state: &AppState, s: &cdb::CallSettings) -> CallSettingsResponse {
    CallSettingsResponse {
        enabled: s.enabled,
        server_url: s.server_url.clone(),
        api_url: s.api_url.clone(),
        api_key: s.api_key.clone(),
        api_secret_set: !s.api_secret.is_empty(),
        usable: s.usable(),
        recording_enabled: s.recording_enabled,
        recording_folder_configured: crate::recordings::folder_configured(state),
        updated_at: s.updated_at,
    }
}

/// `PUT /api/v1/admin/calls` body. A blank `api_secret` keeps the stored one.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateCallSettingsRequest {
    pub enabled: bool,
    pub server_url: String,
    #[serde(default)]
    pub api_url: String,
    pub api_key: String,
    #[serde(default)]
    pub api_secret: Option<String>,
    /// Allow recording calls (needs LiveKit Egress); default off.
    #[serde(default)]
    pub recording_enabled: bool,
}

fn url_ok(u: &str, schemes: &[&str]) -> bool {
    let u = u.trim();
    u.is_empty()
        || (u.len() <= 500
            && url::Url::parse(u)
                .is_ok_and(|p| schemes.contains(&p.scheme()) && p.host().is_some()))
}

/// Validate a settings request; `Err` names the problem.
fn check_settings(req: &UpdateCallSettingsRequest) -> Result<(), &'static str> {
    if !url_ok(&req.server_url, &["wss", "ws", "https", "http"]) {
        return Err("server_url must be a ws(s):// or http(s):// URL");
    }
    if !url_ok(&req.api_url, &["https", "http"]) {
        return Err("api_url must be an http(s):// URL");
    }
    if req.api_key.trim().len() > 200 {
        return Err("api_key is too long");
    }
    if req.api_secret.as_deref().is_some_and(|s| s.len() > 500) {
        return Err("api_secret is too long");
    }
    if req.enabled && (req.server_url.trim().is_empty() || req.api_key.trim().is_empty()) {
        return Err("enabling calls needs server_url and api_key");
    }
    Ok(())
}

/// `GET /api/v1/admin/calls`
#[utoipa::path(
    get, path = "/api/v1/admin/calls", tag = "admin",
    responses((status = 200, body = CallSettingsResponse), (status = 403))
)]
pub async fn get_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    _admin: SuperadminUser,
) -> Response {
    let rid = request_id(&headers);
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&rid);
    };
    cdb::settings(&client).await.map_or_else(
        |_| internal(&rid),
        |s| Json(settings_response(&state, &s)).into_response(),
    )
}

/// `PUT /api/v1/admin/calls`
#[utoipa::path(
    put, path = "/api/v1/admin/calls", tag = "admin",
    request_body = UpdateCallSettingsRequest,
    responses((status = 200, body = CallSettingsResponse), (status = 403), (status = 422))
)]
pub async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    admin: SuperadminUser,
    body: Result<Json<UpdateCallSettingsRequest>, JsonRejection>,
) -> Response {
    let rid = request_id(&headers);
    let req = match parse_body(body, &rid) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(d) = check_settings(&req) {
        return invalid(&rid, "validation_failed", d);
    }
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&rid);
    };
    let secret = req
        .api_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if req.enabled && secret.is_none() {
        match cdb::settings(&client).await {
            Ok(s) if !s.api_secret.is_empty() => {}
            Ok(_) => {
                return invalid(&rid, "validation_failed", "enabling calls needs api_secret");
            }
            Err(_) => return internal(&rid),
        }
    }
    let upd = CallSettingsUpdate {
        enabled: req.enabled,
        server_url: req.server_url.trim(),
        api_url: req.api_url.trim(),
        api_key: req.api_key.trim(),
        api_secret: secret,
        recording_enabled: req.recording_enabled,
    };
    match cdb::update_settings(&client, &upd, admin.user_id).await {
        Ok(s) => {
            intellipilot_db::audit::record(
                &client,
                Some(admin.user_id),
                "admin.call_settings.update",
                None,
                None,
                &json!({
                    "enabled": s.enabled,
                    "server_url": s.server_url,
                    "recording_enabled": s.recording_enabled,
                }),
            )
            .await;
            Json(settings_response(&state, &s)).into_response()
        }
        Err(_) => internal(&rid),
    }
}

/// `POST /api/v1/admin/calls/test` body: the (possibly unsaved) settings; a
/// blank secret falls back to the stored one.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TestCallSettingsRequest {
    pub server_url: String,
    #[serde(default)]
    pub api_url: String,
    pub api_key: String,
    #[serde(default)]
    pub api_secret: Option<String>,
}

/// Outcome of a connection test.
#[derive(Debug, Serialize, ToSchema)]
pub struct TestCallSettingsResponse {
    pub ok: bool,
    /// What went wrong, when not ok.
    pub error: Option<String>,
}

/// `POST /api/v1/admin/calls/test` — call the server's room service with the
/// given credentials.
#[utoipa::path(
    post, path = "/api/v1/admin/calls/test", tag = "admin",
    request_body = TestCallSettingsRequest,
    responses((status = 200, body = TestCallSettingsResponse), (status = 403), (status = 422))
)]
pub async fn test_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    _admin: SuperadminUser,
    body: Result<Json<TestCallSettingsRequest>, JsonRejection>,
) -> Response {
    let rid = request_id(&headers);
    let req = match parse_body(body, &rid) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if !url_ok(&req.server_url, &["wss", "ws", "https", "http"])
        || req.server_url.trim().is_empty()
        || !url_ok(&req.api_url, &["https", "http"])
    {
        return invalid(
            &rid,
            "validation_failed",
            "server_url / api_url are not valid URLs",
        );
    }
    let given = req
        .api_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let secret = if let Some(s) = given {
        s.to_owned()
    } else {
        let Ok(client) = state.auth().db.pool.get().await else {
            return internal(&rid);
        };
        match cdb::settings(&client).await {
            Ok(s) => s.api_secret,
            Err(_) => return internal(&rid),
        }
    };
    let lk = LiveKit::new(&req.server_url, &req.api_url, req.api_key.trim(), &secret);
    let outcome = match lk.ping().await {
        Ok(()) => TestCallSettingsResponse {
            ok: true,
            error: None,
        },
        Err(e) => TestCallSettingsResponse {
            ok: false,
            error: Some(e.to_string()),
        },
    };
    Json(outcome).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_validation() {
        let mut req = UpdateCallSettingsRequest {
            enabled: true,
            server_url: "wss://rtc.example.com".into(),
            api_url: String::new(),
            api_key: "k".into(),
            api_secret: Some("s".into()),
            recording_enabled: false,
        };
        assert!(check_settings(&req).is_ok());
        req.server_url = "ftp://x".into();
        assert!(check_settings(&req).is_err());
        req.server_url = String::new();
        assert!(check_settings(&req).is_err());
        req.enabled = false;
        assert!(check_settings(&req).is_ok());
    }

    #[test]
    fn participant_metadata_is_read() {
        let p: ParticipantInfo = serde_json::from_value(json!({
            "identity": "abc",
            "name": "Ann",
            "metadata": "{\"user_id\":\"0190c7e0-0000-7000-8000-000000000001\",\"role\":\"cohost\"}",
            "attributes": {"hand": "2026-11-30T10:00:00Z"}
        }))
        .unwrap_or_else(|_| unreachable!());
        let c = call_participant(&p);
        assert_eq!(c.role, "cohost");
        assert!(c.user_id.is_some());
        assert_eq!(c.hand_raised_at.as_deref(), Some("2026-11-30T10:00:00Z"));
        let guest: ParticipantInfo =
            serde_json::from_value(json!({"identity": "guest-1", "name": "Bob"}))
                .unwrap_or_else(|_| unreachable!());
        assert_eq!(call_participant(&guest).role, "guest");
    }
}
