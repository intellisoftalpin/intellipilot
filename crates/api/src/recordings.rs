//! Call recordings (phase 7, V033) with LiveKit Egress.
//!
//! A host or co-host starts and stops a recording from the call; a meeting
//! with `auto_record` starts one when its call goes live. Recording stops by
//! itself when the last person leaves. Egress renders the Pilot page at
//! `/recording/` (all audio mixed; the shared screen, else the logo and
//! name) and writes an MP4 into a folder Pilot can read
//! (`INTELLIPILOT_RECORDINGS_DIR`, mounted at the same path in both
//! containers). When Egress reports the file complete, Pilot moves it into
//! the meeting's files as kind `recording`.
//!
//! At most one recording runs per meeting: the row is claimed in the
//! database before Egress is asked, so two moderators pressing record at
//! once start one recording.
#![allow(clippy::result_large_err)]

use std::path::{Path as FsPath, PathBuf};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use intellipilot_db::calls::{self as cdb, CallSettings, Recording};
use intellipilot_db::meetings as mdb;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::AsyncReadExt as _;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::calls::{call_ctx, livekit_unavailable};
use crate::livekit::{EgressInfo, EgressStatus, LiveKit, LiveKitError};
use crate::meetings::{forbidden, internal, parse_body, problem};
use crate::state::AppState;

/// Whether recordings can be made: calls usable, recording switched on and
/// the shared folder configured.
#[must_use]
pub fn available(state: &AppState, settings: &CallSettings) -> bool {
    settings.usable()
        && settings.recording_enabled
        && state.auth().attachments.recordings_dir.is_some()
}

/// Whether the deployment has a recordings folder (for the admin UI).
#[must_use]
pub fn folder_configured(state: &AppState) -> bool {
    state.auth().attachments.recordings_dir.is_some()
}

/// The page Egress renders.
fn template_url(state: &AppState) -> String {
    let auth = state.auth();
    auth.attachments
        .recording_template_url
        .clone()
        .unwrap_or_else(|| {
            format!(
                "{}/recording/",
                auth.config.public_origin.trim_end_matches('/')
            )
        })
}

/// Where Egress writes recording `rec` of `meeting`. Flat in the shared
/// folder: Egress and Pilot run as different users, and only the folder
/// itself is set up writable for both.
fn file_path(dir: &FsPath, meeting: Uuid, rec: Uuid) -> PathBuf {
    dir.join(format!("{meeting}-{rec}.mp4"))
}

/// A running recording, as call clients see it.
#[derive(Debug, Serialize, ToSchema)]
pub struct RecordingDto {
    pub id: Uuid,
    /// `starting`, `active` or `ending`.
    pub status: String,
    /// Who started it; null when it started automatically.
    pub started_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
}

impl From<Recording> for RecordingDto {
    fn from(r: Recording) -> Self {
        Self {
            id: r.id,
            status: r.status,
            started_by: r.started_by,
            started_at: r.started_at,
        }
    }
}

/// Why a recording could not start.
#[derive(Debug)]
pub enum StartError {
    /// Recording is not set up.
    Unavailable,
    /// One is running already.
    Running,
    Db(intellipilot_db::DbError),
    Io(std::io::Error),
    LiveKit(LiveKitError),
}

/// Start recording meeting `meeting_id`'s call.
///
/// # Errors
/// [`StartError`] says why nothing was started.
pub async fn start(
    state: &AppState,
    lk: &LiveKit,
    settings: &CallSettings,
    meeting_id: Uuid,
    started_by: Option<Uuid>,
) -> Result<Recording, StartError> {
    if !available(state, settings) {
        return Err(StartError::Unavailable);
    }
    let Some(dir) = state.auth().attachments.recordings_dir.clone() else {
        return Err(StartError::Unavailable);
    };
    let client = state
        .auth()
        .db
        .pool
        .get()
        .await
        .map_err(|e| StartError::Db(e.into()))?;
    let Some(rec) = cdb::recording_claim(&client, meeting_id, started_by)
        .await
        .map_err(StartError::Db)?
    else {
        return Err(StartError::Running);
    };
    let path = file_path(&dir, meeting_id, rec.id);
    if let Err(e) = tokio::fs::metadata(dir.as_path()).await {
        mark_failed(&client, rec.id, &e.to_string()).await;
        return Err(StartError::Io(e));
    }
    let room = meeting_id.to_string();
    match lk
        .start_recording(&room, &template_url(state), &path.to_string_lossy())
        .await
    {
        Ok(egress_id) => {
            cdb::recording_set_egress(&client, rec.id, &egress_id)
                .await
                .map_err(StartError::Db)?;
            Ok(Recording {
                egress_id: Some(egress_id),
                ..rec
            })
        }
        Err(e) => {
            mark_failed(&client, rec.id, &e.to_string()).await;
            Err(StartError::LiveKit(e))
        }
    }
}

async fn mark_failed(client: &deadpool_postgres::Client, id: Uuid, error: &str) {
    if let Err(e) = cdb::recording_set_status(client, id, "failed", error).await {
        tracing::warn!(error = %e, "could not mark recording failed");
    }
}

/// Stop meeting `meeting_id`'s running recording, if any. Returns whether
/// one was running.
///
/// # Errors
/// The database or Egress failed.
pub async fn stop(state: &AppState, lk: &LiveKit, meeting_id: Uuid) -> Result<bool, StartError> {
    let client = state
        .auth()
        .db
        .pool
        .get()
        .await
        .map_err(|e| StartError::Db(e.into()))?;
    let Some(rec) = cdb::recording_running(&client, meeting_id)
        .await
        .map_err(StartError::Db)?
    else {
        return Ok(false);
    };
    match rec.egress_id.as_deref() {
        Some(egress) => {
            lk.stop_egress(egress).await.map_err(StartError::LiveKit)?;
            cdb::recording_set_status(&client, rec.id, "ending", "")
                .await
                .map_err(StartError::Db)?;
        }
        // Egress never accepted it.
        None => {
            cdb::recording_set_status(&client, rec.id, "failed", "not started")
                .await
                .map_err(StartError::Db)?;
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// endpoint
// ---------------------------------------------------------------------------

/// `start` or `stop`.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecordingAction {
    Start,
    Stop,
}

/// `POST …/call/recording` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct RecordingRequest {
    pub action: RecordingAction,
}

/// `POST /api/v1/meetings/{meeting_id}/call/recording` — host / co-host /
/// superadmin start or stop the call's recording. `start` answers the
/// recording (201), `stop` 204.
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/call/recording", tag = "meetings",
    request_body = RecordingRequest,
    responses((status = 201, body = RecordingDto), (status = 204), (status = 403),
        (status = 404), (status = 409), (status = 502))
)]
pub async fn record(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Result<Json<RecordingRequest>, JsonRejection>,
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
    let result = match req.action {
        RecordingAction::Start => {
            let Ok(client) = state.auth().db.pool.get().await else {
                return internal(&rid);
            };
            let Ok(settings) = cdb::settings(&client).await else {
                return internal(&rid);
            };
            drop(client);
            start(&state, &ctx.lk, &settings, id, Some(user.user_id))
                .await
                .map(|r| (StatusCode::CREATED, Json(RecordingDto::from(r))).into_response())
        }
        RecordingAction::Stop => stop(&state, &ctx.lk, id)
            .await
            .map(|_| StatusCode::NO_CONTENT.into_response()),
    };
    result.unwrap_or_else(|e| match e {
        StartError::Unavailable => problem(
            StatusCode::CONFLICT,
            "recording_unavailable",
            "Recording is not available",
            Some("A superadmin has to set up recording first.".into()),
            &rid,
        ),
        StartError::Running => problem(
            StatusCode::CONFLICT,
            "recording_running",
            "The call is being recorded already",
            None,
            &rid,
        ),
        StartError::LiveKit(e) => livekit_unavailable(&rid, &e),
        StartError::Db(e) => {
            tracing::warn!(error = %e, "recording database error");
            internal(&rid)
        }
        StartError::Io(e) => {
            tracing::warn!(error = %e, "recordings folder not writable");
            internal(&rid)
        }
    })
}

/// The meeting's running recording, for the call state.
pub(crate) async fn running(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
) -> Option<RecordingDto> {
    cdb::recording_running(client, meeting_id)
        .await
        .ok()
        .flatten()
        .map(RecordingDto::from)
}

// ---------------------------------------------------------------------------
// webhook side
// ---------------------------------------------------------------------------

/// The call went live: start recording when the meeting asks for it.
pub(crate) async fn on_live(state: &AppState, lk: &LiveKit, meeting_id: Uuid) {
    let Ok(client) = state.auth().db.pool.get().await else {
        return;
    };
    let auto = matches!(
        mdb::get_by_id(&client, meeting_id).await,
        Ok(Some(m)) if m.auto_record
    );
    if !auto {
        return;
    }
    let Ok(settings) = cdb::settings(&client).await else {
        return;
    };
    drop(client);
    match start(state, lk, &settings, meeting_id, None).await {
        Ok(_) | Err(StartError::Running | StartError::Unavailable) => {}
        Err(e) => tracing::warn!(error = ?e, %meeting_id, "automatic recording did not start"),
    }
}

/// Someone left: stop recording once nobody is left in the call.
pub(crate) async fn on_left(state: &AppState, lk: &LiveKit, meeting_id: Uuid) {
    let Ok(people) = lk.list_participants(&meeting_id.to_string()).await else {
        return;
    };
    if people
        .iter()
        .any(crate::livekit::ParticipantInfo::is_person)
    {
        return;
    }
    if let Err(e) = stop(state, lk, meeting_id).await {
        tracing::warn!(error = ?e, %meeting_id, "could not stop recording of an empty call");
    }
}

/// An `egress_*` webhook: follow the recording's status; a complete one
/// becomes a meeting file.
pub(crate) async fn on_egress(
    state: &AppState,
    info: &EgressInfo,
) -> Result<(), intellipilot_db::DbError> {
    let client = state.auth().db.pool.get().await?;
    let mut rec = cdb::recording_by_egress(&client, &info.egress_id).await?;
    if rec.is_none() {
        // The event can beat the answer to the start request: adopt the
        // meeting's running recording that has no egress id yet.
        if let Ok(meeting) = Uuid::parse_str(&info.room_name)
            && let Some(r) = cdb::recording_running(&client, meeting)
                .await?
                .filter(|r| r.egress_id.is_none())
        {
            cdb::recording_set_egress(&client, r.id, &info.egress_id).await?;
            rec = Some(r);
        }
    }
    let Some(rec) = rec else {
        // Not ours.
        return Ok(());
    };
    match info.status() {
        EgressStatus::Starting => {}
        EgressStatus::Active => {
            cdb::recording_set_status(&client, rec.id, "active", "").await?;
        }
        EgressStatus::Ending => {
            cdb::recording_set_status(&client, rec.id, "ending", "").await?;
        }
        EgressStatus::Failed => {
            let error = if info.error.is_empty() {
                "recording failed"
            } else {
                info.error.as_str()
            };
            cdb::recording_set_status(&client, rec.id, "failed", error).await?;
        }
        EgressStatus::Complete => {
            if cdb::recording_set_status(&client, rec.id, "complete", "").await? {
                // Hashing and moving a long recording takes a while; the
                // webhook answers at once.
                let state = state.clone();
                tokio::spawn(async move { ingest(&state, rec).await });
            }
        }
    }
    Ok(())
}

/// Move a finished recording into the meeting's files.
async fn ingest(state: &AppState, rec: Recording) {
    let auth = state.auth();
    let Some(dir) = auth.attachments.recordings_dir.clone() else {
        return;
    };
    let path = file_path(&dir, rec.meeting_id, rec.id);
    let Ok(client) = auth.db.pool.get().await else {
        return;
    };
    if let Err(error) = save(state, &client, &rec, &path).await {
        tracing::warn!(%error, recording = %rec.id, "recording not saved to the meeting");
        // The status stays `complete` (Egress wrote the file); the error says
        // why it is not among the meeting's files.
        if let Err(e) = cdb::recording_set_error(&client, rec.id, &error).await {
            tracing::warn!(error = %e, "could not note recording error");
        }
    }
}

async fn save(
    state: &AppState,
    client: &deadpool_postgres::Client,
    rec: &Recording,
    path: &FsPath,
) -> Result<(), String> {
    let auth = state.auth();
    let (sha, size) = hash_file(path)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let meeting = mdb::get_by_id(client, rec.meeting_id)
        .await
        .ok()
        .flatten()
        .ok_or("meeting gone")?;
    let owner = rec
        .started_by
        .or(meeting.host_id)
        .or(meeting.created_by)
        .ok_or("no owner for the file")?;
    let key = intellipilot_storage::shard_key(&sha);
    let storage = auth.attachments.storage.as_ref();
    if let Err(e) = storage.put_file(&key, path, "video/mp4").await {
        // Copied across filesystems but the source could not be removed:
        // the object is stored all the same.
        if storage.size(&key).await.is_err() {
            return Err(format!("store: {e}"));
        }
        tracing::warn!(error = %e, path = %path.display(), "recording stored, source left behind");
    }
    let s = rec.started_at;
    let filename = format!(
        "recording-{}-{:02}{:02}.mp4",
        s.date(),
        s.hour(),
        s.minute()
    );
    let att = intellipilot_db::attachments::create(
        client,
        meeting.project_id,
        "meeting",
        rec.meeting_id,
        owner,
        &filename,
        "video/mp4",
        i64::try_from(size).unwrap_or(i64::MAX),
        &sha,
        &key,
        Some("recording"),
    )
    .await
    .map_err(|e| format!("attachment: {e}"))?;
    cdb::recording_set_attachment(client, rec.id, att.id)
        .await
        .map_err(|e| format!("link: {e}"))
}

/// SHA-256 (hex) and size of a file, read in chunks.
async fn hash_file(path: &FsPath) -> std::io::Result<(String, u64)> {
    use std::fmt::Write as _;
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut size: u64 = 0;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
        size = size.saturating_add(n as u64);
    }
    let hex = hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    Ok((hex, size))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn recordings_are_named_after_meeting_and_recording() {
        let m = Uuid::nil();
        let r = Uuid::max();
        assert_eq!(
            file_path(FsPath::new("/recordings"), m, r),
            PathBuf::from(format!("/recordings/{m}-{r}.mp4"))
        );
    }

    #[tokio::test]
    async fn files_are_hashed_in_chunks() {
        let p = std::env::temp_dir().join(format!("ip-hash-{}", Uuid::now_v7()));
        tokio::fs::write(&p, b"abc").await.unwrap();
        let (sha, size) = hash_file(&p).await.unwrap();
        tokio::fs::remove_file(&p).await.unwrap();
        assert_eq!(size, 3);
        assert_eq!(
            sha,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
