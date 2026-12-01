//! Meeting calls (V032, V033): the LiveKit server settings, each meeting's
//! guest code and live state, call attendance, the in-call chat and call
//! recordings.

use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// The LiveKit server Pilot signs join tokens for (single row).
#[derive(Debug, Clone)]
pub struct CallSettings {
    pub enabled: bool,
    /// What browsers connect to, e.g. `wss://rtc.example.com`.
    pub server_url: String,
    /// What Pilot calls for room management; empty = derived from
    /// `server_url`.
    pub api_url: String,
    pub api_key: String,
    /// Write-only secret: the API layer never serializes it.
    pub api_secret: String,
    /// Recording is switched on (V033); it also needs Egress and the shared
    /// recordings folder.
    pub recording_enabled: bool,
    pub updated_at: OffsetDateTime,
    pub updated_by: Option<Uuid>,
}

impl CallSettings {
    /// Whether calls can be used: switched on and fully configured.
    #[must_use]
    pub const fn usable(&self) -> bool {
        self.enabled
            && !self.server_url.is_empty()
            && !self.api_key.is_empty()
            && !self.api_secret.is_empty()
    }
}

/// New values for [`CallSettings`]. `api_secret: None` keeps the stored one.
#[derive(Debug, Clone)]
pub struct CallSettingsUpdate<'a> {
    pub enabled: bool,
    pub server_url: &'a str,
    pub api_url: &'a str,
    pub api_key: &'a str,
    pub api_secret: Option<&'a str>,
    pub recording_enabled: bool,
}

fn row_to_settings(r: &tokio_postgres::Row) -> CallSettings {
    CallSettings {
        enabled: r.get("enabled"),
        server_url: r.get("server_url"),
        api_url: r.get("api_url"),
        api_key: r.get("api_key"),
        api_secret: r.get("api_secret"),
        recording_enabled: r.get("recording_enabled"),
        updated_at: r.get("updated_at"),
        updated_by: r.get("updated_by"),
    }
}

/// The current settings.
pub async fn settings(client: &deadpool_postgres::Client) -> Result<CallSettings, DbError> {
    let row = client
        .query_one(
            "SELECT enabled, server_url, api_url, api_key, api_secret, recording_enabled, \
               updated_at, updated_by FROM call_settings WHERE id = 1",
            &[],
        )
        .await?;
    Ok(row_to_settings(&row))
}

/// Replace the settings; a missing secret keeps the stored one.
pub async fn update_settings(
    client: &deadpool_postgres::Client,
    upd: &CallSettingsUpdate<'_>,
    by: Uuid,
) -> Result<CallSettings, DbError> {
    let row = client
        .query_one(
            "UPDATE call_settings SET enabled = $1, server_url = $2, api_url = $3, \
               api_key = $4, api_secret = COALESCE($5, api_secret), \
               recording_enabled = $7, updated_at = now(), updated_by = $6 \
             WHERE id = 1 \
             RETURNING enabled, server_url, api_url, api_key, api_secret, recording_enabled, \
               updated_at, updated_by",
            &[
                &upd.enabled,
                &upd.server_url,
                &upd.api_url,
                &upd.api_key,
                &upd.api_secret,
                &by,
                &upd.recording_enabled,
            ],
        )
        .await?;
    Ok(row_to_settings(&row))
}

/// A live meeting's guest code.
pub async fn guest_code(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
) -> Result<Option<String>, DbError> {
    let row = client
        .query_opt(
            "SELECT guest_code FROM meetings WHERE id = $1 AND deleted_at IS NULL",
            &[&meeting_id],
        )
        .await?;
    Ok(row.map(|r| r.get("guest_code")))
}

/// Give a meeting a fresh guest code (the old one stops working). In a
/// series the meeting's later occurrences get it too.
pub async fn regenerate_guest_code(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
) -> Result<Option<String>, DbError> {
    // The CTE draws one code for every row it updates.
    client
        .execute(
            "WITH me AS (SELECT id, series_id, meeting_date FROM meetings \
                         WHERE id = $1 AND deleted_at IS NULL), \
                  code AS (SELECT new_guest_code() AS c) \
             UPDATE meetings m SET guest_code = (SELECT c FROM code) FROM me \
             WHERE m.deleted_at IS NULL AND (m.id = me.id OR (me.series_id IS NOT NULL \
               AND m.series_id = me.series_id AND m.meeting_date > me.meeting_date))",
            &[&meeting_id],
        )
        .await?;
    let row = client
        .query_opt(
            "SELECT guest_code FROM meetings WHERE id = $1 AND deleted_at IS NULL",
            &[&meeting_id],
        )
        .await?;
    Ok(row.map(|r| r.get("guest_code")))
}

/// The meeting a guest code opens. The occurrences of a recurring series
/// share one code; it opens the one whose call is live, else today's or the
/// next one, else the latest.
pub async fn meeting_by_guest_code(
    client: &deadpool_postgres::Client,
    code: &str,
) -> Result<Option<Uuid>, DbError> {
    let row = client
        .query_opt(
            "SELECT id FROM meetings WHERE guest_code = $1 AND deleted_at IS NULL              ORDER BY (live_since IS NOT NULL) DESC,                (meeting_date >= (now() AT TIME ZONE timezone)::date) DESC,                CASE WHEN meeting_date >= (now() AT TIME ZONE timezone)::date                  THEN meeting_date END ASC,                meeting_date DESC              LIMIT 1",
            &[&code],
        )
        .await?;
    Ok(row.map(|r| r.get("id")))
}

/// Mark the call live (keeps an earlier start) or ended (`live = false`).
/// Returns whether the state changed.
pub async fn set_live(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    live: bool,
) -> Result<bool, DbError> {
    let n = if live {
        client
            .execute(
                "UPDATE meetings SET live_since = now() \
                 WHERE id = $1 AND live_since IS NULL",
                &[&meeting_id],
            )
            .await?
    } else {
        client
            .execute(
                "UPDATE meetings SET live_since = NULL \
                 WHERE id = $1 AND live_since IS NOT NULL",
                &[&meeting_id],
            )
            .await?
    };
    Ok(n > 0)
}

/// Someone entered the call.
pub async fn attendance_join(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    user_id: Option<Uuid>,
    guest_name: &str,
    identity: &str,
    at: OffsetDateTime,
) -> Result<(), DbError> {
    client
        .execute(
            "INSERT INTO meeting_attendance (meeting_id, user_id, guest_name, identity, joined_at) \
             SELECT $1, $2, $3, $4, $5 WHERE EXISTS (SELECT 1 FROM meetings WHERE id = $1)",
            &[&meeting_id, &user_id, &guest_name, &identity, &at],
        )
        .await?;
    Ok(())
}

/// Someone left the call: closes his latest open attendance row.
pub async fn attendance_leave(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    identity: &str,
    at: OffsetDateTime,
) -> Result<(), DbError> {
    client
        .execute(
            "UPDATE meeting_attendance SET left_at = $3 WHERE id = ( \
               SELECT id FROM meeting_attendance \
               WHERE meeting_id = $1 AND identity = $2 AND left_at IS NULL \
               ORDER BY joined_at DESC LIMIT 1)",
            &[&meeting_id, &identity, &at],
        )
        .await?;
    Ok(())
}

/// The call ended: close every open attendance row.
pub async fn attendance_close_all(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    at: OffsetDateTime,
) -> Result<(), DbError> {
    client
        .execute(
            "UPDATE meeting_attendance SET left_at = $2 \
             WHERE meeting_id = $1 AND left_at IS NULL",
            &[&meeting_id, &at],
        )
        .await?;
    Ok(())
}

/// One attendance row.
#[derive(Debug, Clone)]
pub struct Attendance {
    pub user_id: Option<Uuid>,
    pub guest_name: String,
    pub identity: String,
    pub joined_at: OffsetDateTime,
    pub left_at: Option<OffsetDateTime>,
}

/// A meeting's attendance, oldest join first.
pub async fn attendance(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
) -> Result<Vec<Attendance>, DbError> {
    let rows = client
        .query(
            "SELECT user_id, guest_name, identity, joined_at, left_at FROM meeting_attendance \
             WHERE meeting_id = $1 ORDER BY joined_at, id",
            &[&meeting_id],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| Attendance {
            user_id: r.get("user_id"),
            guest_name: r.get("guest_name"),
            identity: r.get("identity"),
            joined_at: r.get("joined_at"),
            left_at: r.get("left_at"),
        })
        .collect())
}

/// One chat message.
#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub sender_name: String,
    pub identity: String,
    pub body: String,
    pub sent_at: OffsetDateTime,
}

fn row_to_chat(r: &tokio_postgres::Row) -> ChatMessage {
    ChatMessage {
        id: r.get("id"),
        user_id: r.get("user_id"),
        sender_name: r.get("sender_name"),
        identity: r.get("identity"),
        body: r.get("body"),
        sent_at: r.get("sent_at"),
    }
}

const CHAT_COLS: &str = "id, user_id, sender_name, identity, body, sent_at";

/// Store a chat message.
pub async fn chat_insert(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    user_id: Option<Uuid>,
    sender_name: &str,
    identity: &str,
    body: &str,
) -> Result<ChatMessage, DbError> {
    let row = client
        .query_one(
            &format!(
                "INSERT INTO meeting_chat_messages \
                   (meeting_id, user_id, sender_name, identity, body) \
                 VALUES ($1, $2, $3, $4, $5) RETURNING {CHAT_COLS}"
            ),
            &[&meeting_id, &user_id, &sender_name, &identity, &body],
        )
        .await?;
    Ok(row_to_chat(&row))
}

/// The current call's chat (messages not yet archived), oldest first.
pub async fn chat_current(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
) -> Result<Vec<ChatMessage>, DbError> {
    let rows = client
        .query(
            &format!(
                "SELECT {CHAT_COLS} FROM meeting_chat_messages \
                 WHERE meeting_id = $1 AND archived_at IS NULL ORDER BY sent_at, id"
            ),
            &[&meeting_id],
        )
        .await?;
    Ok(rows.iter().map(row_to_chat).collect())
}

/// Mark messages as written to the meeting's chat file.
pub async fn chat_mark_archived(
    client: &deadpool_postgres::Client,
    ids: &[Uuid],
) -> Result<(), DbError> {
    client
        .execute(
            "UPDATE meeting_chat_messages SET archived_at = now() WHERE id = ANY($1)",
            &[&ids],
        )
        .await?;
    Ok(())
}

/// A meeting whose start was just reached, claimed for ringing.
#[derive(Debug, Clone)]
pub struct DueRing {
    pub meeting_id: Uuid,
    pub project_id: Option<Uuid>,
    pub title: String,
    pub starts_at: OffsetDateTime,
    /// Everyone invited (host and co-hosts included).
    pub invitees: Vec<Uuid>,
}

/// Claim the meetings that just started and have not rung yet.
///
/// Marks them rung and returns them. Starts older than `window_secs` are
/// marked rung without being returned (a server that was down does not ring
/// stale meetings). Each meeting is claimed exactly once, even with several
/// API instances.
pub async fn claim_due_rings(
    client: &deadpool_postgres::Client,
    window_secs: i64,
) -> Result<Vec<DueRing>, DbError> {
    let window = f64::from(i32::try_from(window_secs).unwrap_or(i32::MAX));
    client
        .execute(
            "UPDATE meetings SET rung_at = now() \
             WHERE rung_at IS NULL AND deleted_at IS NULL AND starts_at IS NOT NULL \
               AND starts_at < now() - make_interval(secs => $1)",
            &[&window],
        )
        .await?;
    let rows = client
        .query(
            "UPDATE meetings m SET rung_at = now() \
             WHERE m.rung_at IS NULL AND m.deleted_at IS NULL AND m.starts_at IS NOT NULL \
               AND m.starts_at <= now() \
             RETURNING m.id, m.project_id, m.title, m.starts_at, \
               ARRAY(SELECT p.user_id FROM meeting_participants p \
                     WHERE p.meeting_id = m.id ORDER BY p.user_id) AS invitees",
            &[],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| DueRing {
            meeting_id: r.get("id"),
            project_id: r.get("project_id"),
            title: r.get("title"),
            starts_at: r.get("starts_at"),
            invitees: r.get("invitees"),
        })
        .collect())
}

/// Everyone invited to a meeting, or only its host and co-hosts.
pub async fn invitees(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    moderators_only: bool,
) -> Result<Vec<Uuid>, DbError> {
    let rows = client
        .query(
            "SELECT user_id FROM meeting_participants \
             WHERE meeting_id = $1 AND (NOT $2 OR role IN ('host', 'cohost')) \
             ORDER BY user_id",
            &[&meeting_id, &moderators_only],
        )
        .await?;
    Ok(rows.iter().map(|r| r.get("user_id")).collect())
}

// ---------------------------------------------------------------------------
// recordings (V033)
// ---------------------------------------------------------------------------

/// A call recording.
#[derive(Debug, Clone)]
pub struct Recording {
    pub id: Uuid,
    pub meeting_id: Uuid,
    pub egress_id: Option<String>,
    /// `starting`, `active`, `ending`, `complete` or `failed`.
    pub status: String,
    pub started_by: Option<Uuid>,
    pub started_at: OffsetDateTime,
    pub ended_at: Option<OffsetDateTime>,
    pub attachment_id: Option<Uuid>,
    pub error: String,
}

const REC_COLS: &str = "id, meeting_id, egress_id, status, started_by, started_at, ended_at, \
                        attachment_id, error";

fn row_to_recording(r: &tokio_postgres::Row) -> Recording {
    Recording {
        id: r.get("id"),
        meeting_id: r.get("meeting_id"),
        egress_id: r.get("egress_id"),
        status: r.get("status"),
        started_by: r.get("started_by"),
        started_at: r.get("started_at"),
        ended_at: r.get("ended_at"),
        attachment_id: r.get("attachment_id"),
        error: r.get("error"),
    }
}

/// Claim the meeting's recording slot. `None` when a recording is already
/// running (at most one per meeting).
pub async fn recording_claim(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    started_by: Option<Uuid>,
) -> Result<Option<Recording>, DbError> {
    let row = client
        .query_opt(
            &format!(
                "INSERT INTO meeting_recordings (meeting_id, started_by) VALUES ($1, $2) \
                 ON CONFLICT (meeting_id) WHERE status IN ('starting', 'active', 'ending') \
                 DO NOTHING RETURNING {REC_COLS}"
            ),
            &[&meeting_id, &started_by],
        )
        .await?;
    Ok(row.as_ref().map(row_to_recording))
}

/// Attach Egress' id to a claimed recording.
pub async fn recording_set_egress(
    client: &deadpool_postgres::Client,
    id: Uuid,
    egress_id: &str,
) -> Result<(), DbError> {
    client
        .execute(
            "UPDATE meeting_recordings SET egress_id = $2 WHERE id = $1",
            &[&id, &egress_id],
        )
        .await?;
    Ok(())
}

/// The meeting's running recording, if any.
pub async fn recording_running(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
) -> Result<Option<Recording>, DbError> {
    let row = client
        .query_opt(
            &format!(
                "SELECT {REC_COLS} FROM meeting_recordings WHERE meeting_id = $1 \
                   AND status IN ('starting', 'active', 'ending')"
            ),
            &[&meeting_id],
        )
        .await?;
    Ok(row.as_ref().map(row_to_recording))
}

/// A recording by Egress id.
pub async fn recording_by_egress(
    client: &deadpool_postgres::Client,
    egress_id: &str,
) -> Result<Option<Recording>, DbError> {
    let row = client
        .query_opt(
            &format!("SELECT {REC_COLS} FROM meeting_recordings WHERE egress_id = $1"),
            &[&egress_id],
        )
        .await?;
    Ok(row.as_ref().map(row_to_recording))
}

/// Move a recording forward to `status`; returns whether the row changed.
///
/// `active`, `ending`, `complete` or `failed`. A recording never goes back,
/// so late or repeated events are ignored. Finished states set `ended_at`.
pub async fn recording_set_status(
    client: &deadpool_postgres::Client,
    id: Uuid,
    status: &str,
    error: &str,
) -> Result<bool, DbError> {
    let n = client
        .execute(
            "UPDATE meeting_recordings SET status = $2, error = $3, \
               ended_at = CASE WHEN $2 IN ('complete', 'failed') THEN now() ELSE ended_at END \
             WHERE id = $1 AND status NOT IN ('complete', 'failed') \
               AND array_position(ARRAY['starting', 'active', 'ending', 'complete', 'failed'], \
                     status::text) \
                 < array_position(ARRAY['starting', 'active', 'ending', 'complete', 'failed'], \
                     $2::text)",
            &[&id, &status, &error],
        )
        .await?;
    Ok(n > 0)
}

/// Record the meeting file a finished recording became.
pub async fn recording_set_attachment(
    client: &deadpool_postgres::Client,
    id: Uuid,
    attachment_id: Uuid,
) -> Result<(), DbError> {
    client
        .execute(
            "UPDATE meeting_recordings SET attachment_id = $2 WHERE id = $1",
            &[&id, &attachment_id],
        )
        .await?;
    Ok(())
}

/// Note why a finished recording is not among the meeting's files.
pub async fn recording_set_error(
    client: &deadpool_postgres::Client,
    id: Uuid,
    error: &str,
) -> Result<(), DbError> {
    client
        .execute(
            "UPDATE meeting_recordings SET error = $2 WHERE id = $1",
            &[&id, &error],
        )
        .await?;
    Ok(())
}
