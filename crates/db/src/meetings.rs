//! Meeting persistence: the meeting row, its link sets, and calendar queries.
//! Meeting files live in `attachments` (target_type `meeting`).
#![allow(clippy::too_many_lines)]

use intellipilot_core::meeting::{Meeting, MeetingListItem, MeetingRole};
use time::{Date, Time};
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use crate::DbError;
use crate::backlog::UpdateOutcome;

/// Columns of a full meeting, including its link sets. Soft-deleted issues
/// and epics drop out of the link lists without the link rows being touched,
/// so an undeleted item reappears.
const COLS: &str = "m.id, m.project_id, m.title, m.meeting_date, m.start_time, m.end_time, \
     m.timezone, m.location, m.description, m.summary, m.transcript, m.created_by, \
     m.version, m.created_at, m.modified_at, \
     m.guest_mode, m.auto_record, m.starts_at, m.live_since, m.series_id, \
     (SELECT json_build_object('freq', s.freq, 'interval', s.repeat_every, \
        'weekdays', s.weekdays, 'until', s.until_date, 'count', s.occurrence_count) \
      FROM meeting_series s WHERE s.id = m.series_id) AS recurrence, \
     ARRAY(SELECT p.user_id FROM meeting_participants p \
           WHERE p.meeting_id = m.id ORDER BY p.user_id) AS participant_ids, \
     (SELECT p.user_id FROM meeting_participants p \
        WHERE p.meeting_id = m.id AND p.role = 'host') AS host_id, \
     ARRAY(SELECT p.user_id FROM meeting_participants p \
           WHERE p.meeting_id = m.id AND p.role = 'cohost' ORDER BY p.user_id) AS cohost_ids, \
     ARRAY(SELECT mi.issue_id FROM meeting_issues mi \
           JOIN issues i ON i.id = mi.issue_id AND i.deleted_at IS NULL \
           WHERE mi.meeting_id = m.id ORDER BY i.ref) AS issue_ids, \
     ARRAY(SELECT me.epic_id FROM meeting_epics me \
           JOIN epics e ON e.id = me.epic_id AND e.deleted_at IS NULL \
           WHERE me.meeting_id = m.id ORDER BY e.ref) AS epic_ids, \
     ARRAY(SELECT mc.customer_id FROM meeting_customers mc \
           JOIN customers c ON c.id = mc.customer_id \
           WHERE mc.meeting_id = m.id ORDER BY c.name) AS customer_ids";

/// Columns of a calendar row: no long text, just flags and counts.
const LIST_COLS: &str = "m.id, m.project_id, m.title, m.meeting_date, m.start_time, \
     m.end_time, m.timezone, m.location, m.starts_at, m.live_since, m.series_id, \
     (m.summary <> '') AS has_summary, (m.transcript <> '') AS has_transcript, \
     (SELECT count(*) FROM attachments a WHERE a.target_type = 'meeting' \
        AND a.target_id = m.id AND a.deleted_at IS NULL AND a.kind = 'recording') \
        AS recording_count, \
     (SELECT count(*) FROM attachments a WHERE a.target_type = 'meeting' \
        AND a.target_id = m.id AND a.deleted_at IS NULL) AS file_count, \
     ARRAY(SELECT p.user_id FROM meeting_participants p \
           WHERE p.meeting_id = m.id ORDER BY p.user_id) AS participant_ids, \
     (SELECT p.user_id FROM meeting_participants p \
        WHERE p.meeting_id = m.id AND p.role = 'host') AS host_id";

/// Calendar order: by day, then untimed meetings first, then by start.
const LIST_ORDER: &str = "m.meeting_date, m.start_time NULLS FIRST, m.title, m.id";

fn row_to_meeting(r: &Row) -> Meeting {
    Meeting {
        id: r.get("id"),
        project_id: r.get("project_id"),
        title: r.get("title"),
        meeting_date: r.get("meeting_date"),
        start_time: r.get("start_time"),
        end_time: r.get("end_time"),
        timezone: r.get("timezone"),
        location: r.get("location"),
        description: r.get("description"),
        summary: r.get("summary"),
        transcript: r.get("transcript"),
        created_by: r.get("created_by"),
        participant_ids: r.get("participant_ids"),
        host_id: r.get("host_id"),
        cohost_ids: r.get("cohost_ids"),
        issue_ids: r.get("issue_ids"),
        epic_ids: r.get("epic_ids"),
        customer_ids: r.get("customer_ids"),
        guest_mode: r.get("guest_mode"),
        auto_record: r.get("auto_record"),
        starts_at: r.get("starts_at"),
        live_since: r.get("live_since"),
        series_id: r.get("series_id"),
        recurrence: r
            .get::<_, Option<serde_json::Value>>("recurrence")
            .and_then(|v| serde_json::from_value(v).ok()),
        version: r.get("version"),
        created_at: r.get("created_at"),
        modified_at: r.get("modified_at"),
    }
}

fn row_to_item(r: &Row) -> MeetingListItem {
    MeetingListItem {
        id: r.get("id"),
        project_id: r.get("project_id"),
        title: r.get("title"),
        meeting_date: r.get("meeting_date"),
        start_time: r.get("start_time"),
        end_time: r.get("end_time"),
        timezone: r.get("timezone"),
        location: r.get("location"),
        has_summary: r.get("has_summary"),
        has_transcript: r.get("has_transcript"),
        recording_count: r.get("recording_count"),
        file_count: r.get("file_count"),
        participant_ids: r.get("participant_ids"),
        host_id: r.get("host_id"),
        starts_at: r.get("starts_at"),
        live_since: r.get("live_since"),
        series_id: r.get("series_id"),
    }
}

/// Which link set of a meeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Participants,
    Issues,
    Epics,
    Customers,
}

impl LinkKind {
    /// Parse the URL segment (`participants`, `issues`, `epics`, `customers`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "participants" => Self::Participants,
            "issues" => Self::Issues,
            "epics" => Self::Epics,
            "customers" => Self::Customers,
            _ => return None,
        })
    }

    /// (link table, target column) — static strings, never user input.
    const fn table(self) -> (&'static str, &'static str) {
        match self {
            Self::Participants => ("meeting_participants", "user_id"),
            Self::Issues => ("meeting_issues", "issue_id"),
            Self::Epics => ("meeting_epics", "epic_id"),
            Self::Customers => ("meeting_customers", "customer_id"),
        }
    }

    /// Query counting how many of `$1` (uuid[]) are valid link targets in
    /// project `$2`: live issues/epics, the project's customers, and project
    /// members.
    const fn valid_targets_sql(self) -> &'static str {
        match self {
            Self::Participants => {
                "SELECT count(DISTINCT user_id) AS n FROM memberships \
                 WHERE user_id = ANY($1) AND project_id = $2"
            }
            Self::Issues => {
                "SELECT count(*) AS n FROM issues \
                 WHERE id = ANY($1) AND project_id = $2 AND deleted_at IS NULL"
            }
            Self::Epics => {
                "SELECT count(*) AS n FROM epics \
                 WHERE id = ANY($1) AND project_id = $2 AND deleted_at IS NULL"
            }
            Self::Customers => {
                "SELECT count(*) AS n FROM customers WHERE id = ANY($1) AND project_id = $2"
            }
        }
    }
}

/// The four link sets, each `None` to leave alone or `Some` to replace.
#[derive(Debug, Default, Clone)]
pub struct MeetingLinks<'a> {
    pub participant_ids: Option<&'a [Uuid]>,
    pub issue_ids: Option<&'a [Uuid]>,
    pub epic_ids: Option<&'a [Uuid]>,
    pub customer_ids: Option<&'a [Uuid]>,
}

impl<'a> MeetingLinks<'a> {
    const fn sets(&self) -> [(LinkKind, Option<&'a [Uuid]>); 4] {
        [
            (LinkKind::Participants, self.participant_ids),
            (LinkKind::Issues, self.issue_ids),
            (LinkKind::Epics, self.epic_ids),
            (LinkKind::Customers, self.customer_ids),
        ]
    }
}

/// Participants of a meeting outside any project: any active, unbanned
/// person (never the INTELLIBOT system actor).
const ACTIVE_USERS_SQL: &str = "SELECT count(*) AS n FROM users \
     WHERE id = ANY($1) AND is_active AND deleted_at IS NULL AND banned_at IS NULL \
       AND id <> 'b0700000-0000-7000-8000-000000000000'::uuid";

/// The first link kind holding an id that is invalid for `project_id`.
///
/// `None` project: participants may be any active users, and no issue, epic
/// or customer can be linked.
pub async fn invalid_link(
    client: &deadpool_postgres::Client,
    project_id: Option<Uuid>,
    links: &MeetingLinks<'_>,
) -> Result<Option<LinkKind>, DbError> {
    for (kind, ids) in links.sets() {
        let Some(ids) = ids else { continue };
        let mut distinct: Vec<Uuid> = ids.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.is_empty() {
            continue;
        }
        let n: i64 = match (project_id, kind) {
            (Some(pid), _) => client
                .query_one(kind.valid_targets_sql(), &[&distinct, &pid])
                .await?
                .get("n"),
            (None, LinkKind::Participants) => client
                .query_one(ACTIVE_USERS_SQL, &[&distinct])
                .await?
                .get("n"),
            (None, _) => return Ok(Some(kind)),
        };
        if usize::try_from(n).ok() != Some(distinct.len()) {
            return Ok(Some(kind));
        }
    }
    Ok(None)
}

/// Field set for a new meeting.
#[derive(Debug, Clone)]
pub struct MeetingNew<'a> {
    pub title: &'a str,
    pub meeting_date: Date,
    pub start_time: Option<Time>,
    pub end_time: Option<Time>,
    pub timezone: &'a str,
    pub location: &'a str,
    pub description: &'a str,
    pub summary: &'a str,
    pub transcript: &'a str,
    /// `lobby` or `direct`.
    pub guest_mode: &'a str,
    pub auto_record: bool,
}

/// A partial meeting edit. `None` leaves a field alone; `Some(None)` clears a
/// nullable one.
#[derive(Debug, Default, Clone)]
pub struct MeetingPatch<'a> {
    /// `Some(new)` moves the meeting (`Some(None)` = out of any project).
    pub project_id: Option<Option<Uuid>>,
    pub title: Option<&'a str>,
    pub meeting_date: Option<Date>,
    pub start_time: Option<Option<Time>>,
    pub end_time: Option<Option<Time>>,
    pub timezone: Option<&'a str>,
    pub location: Option<&'a str>,
    pub description: Option<&'a str>,
    pub summary: Option<&'a str>,
    pub transcript: Option<&'a str>,
    pub guest_mode: Option<&'a str>,
    pub auto_record: Option<bool>,
}

/// Whether `tz` is a time zone name PostgreSQL knows.
pub async fn timezone_exists(
    client: &deadpool_postgres::Client,
    tz: &str,
) -> Result<bool, DbError> {
    let row = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1) AS ok",
            &[&tz],
        )
        .await?;
    Ok(row.get("ok"))
}

async fn replace_links(
    tx: &deadpool_postgres::Transaction<'_>,
    meeting_id: Uuid,
    links: &MeetingLinks<'_>,
) -> Result<(), DbError> {
    for (kind, ids) in links.sets() {
        let Some(ids) = ids else { continue };
        let (table, col) = kind.table();
        if kind == LinkKind::Participants {
            // Existing participants keep their role; the host always stays.
            tx.execute(
                "DELETE FROM meeting_participants \
                 WHERE meeting_id = $1 AND role <> 'host' AND NOT (user_id = ANY($2))",
                &[&meeting_id, &ids],
            )
            .await?;
        } else {
            tx.execute(
                &format!("DELETE FROM {table} WHERE meeting_id = $1"),
                &[&meeting_id],
            )
            .await?;
        }
        tx.execute(
            &format!(
                "INSERT INTO {table} (meeting_id, {col}) \
                 SELECT $1, t FROM unnest($2::uuid[]) AS t ON CONFLICT DO NOTHING"
            ),
            &[&meeting_id, &ids],
        )
        .await?;
    }
    Ok(())
}

/// Replace the co-host set (`None` leaves it alone). Only current
/// participants other than the host can be co-hosts; others are ignored.
async fn replace_cohosts(
    tx: &deadpool_postgres::Transaction<'_>,
    meeting_id: Uuid,
    cohost_ids: Option<&[Uuid]>,
) -> Result<(), DbError> {
    let Some(ids) = cohost_ids else {
        return Ok(());
    };
    tx.execute(
        "UPDATE meeting_participants SET role = CASE WHEN user_id = ANY($2) \
             THEN 'cohost' ELSE 'participant' END \
         WHERE meeting_id = $1 AND role <> 'host'",
        &[&meeting_id, &ids],
    )
    .await?;
    Ok(())
}

/// Create a meeting (`project_id` `None` = outside any project). The creator
/// becomes its host and a participant.
pub async fn create(
    client: &mut deadpool_postgres::Client,
    project_id: Option<Uuid>,
    created_by: Uuid,
    new: &MeetingNew<'_>,
    links: &MeetingLinks<'_>,
    cohost_ids: Option<&[Uuid]>,
) -> Result<Meeting, DbError> {
    let tx = client.transaction().await?;
    let row = tx
        .query_one(
            "INSERT INTO meetings (project_id, title, meeting_date, start_time, end_time, \
               timezone, location, description, summary, transcript, created_by, \
               guest_mode, auto_record) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id",
            &[
                &project_id,
                &new.title,
                &new.meeting_date,
                &new.start_time,
                &new.end_time,
                &new.timezone,
                &new.location,
                &new.description,
                &new.summary,
                &new.transcript,
                &created_by,
                &new.guest_mode,
                &new.auto_record,
            ],
        )
        .await?;
    let id: Uuid = row.get("id");
    tx.execute(
        "INSERT INTO meeting_participants (meeting_id, user_id, role) VALUES ($1, $2, 'host')",
        &[&id, &created_by],
    )
    .await?;
    replace_links(&tx, id, links).await?;
    replace_cohosts(&tx, id, cohost_ids).await?;
    let row = tx
        .query_one(
            &format!("SELECT {COLS} FROM meetings m WHERE m.id = $1"),
            &[&id],
        )
        .await?;
    tx.commit().await?;
    Ok(row_to_meeting(&row))
}

/// A live meeting of `project_id` (`None` = of no project).
pub async fn get(
    client: &deadpool_postgres::Client,
    project_id: Option<Uuid>,
    id: Uuid,
) -> Result<Option<Meeting>, DbError> {
    let row = client
        .query_opt(
            &format!(
                "SELECT {COLS} FROM meetings m \
                 WHERE m.id = $1 AND m.project_id IS NOT DISTINCT FROM $2 \
                   AND m.deleted_at IS NULL"
            ),
            &[&id, &project_id],
        )
        .await?;
    Ok(row.as_ref().map(row_to_meeting))
}

/// A live meeting by id alone, whatever its project.
pub async fn get_by_id(
    client: &deadpool_postgres::Client,
    id: Uuid,
) -> Result<Option<Meeting>, DbError> {
    let row = client
        .query_opt(
            &format!("SELECT {COLS} FROM meetings m WHERE m.id = $1 AND m.deleted_at IS NULL"),
            &[&id],
        )
        .await?;
    Ok(row.as_ref().map(row_to_meeting))
}

/// The user's role in a live meeting, if he is invited.
pub async fn role_of(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    user_id: Uuid,
) -> Result<Option<MeetingRole>, DbError> {
    let row = client
        .query_opt(
            "SELECT p.role FROM meeting_participants p \
             JOIN meetings m ON m.id = p.meeting_id AND m.deleted_at IS NULL \
             WHERE p.meeting_id = $1 AND p.user_id = $2",
            &[&meeting_id, &user_id],
        )
        .await?;
    Ok(row.and_then(|r| MeetingRole::parse(r.get::<_, &str>("role"))))
}

/// Apply a patch and/or replace link sets, guarded by `expected_version`.
///
/// A project move (`patch.project_id`) drops the issue, epic and customer
/// links (they belong to the old project) and re-homes the meeting's files
/// and search entry. Link sets in `links` are applied after the move.
pub async fn update(
    client: &mut deadpool_postgres::Client,
    project_id: Option<Uuid>,
    id: Uuid,
    expected_version: i32,
    patch: &MeetingPatch<'_>,
    links: &MeetingLinks<'_>,
    cohost_ids: Option<&[Uuid]>,
) -> Result<UpdateOutcome<Meeting>, DbError> {
    let tx = client.transaction().await?;
    let (start_set, start) = (patch.start_time.is_some(), patch.start_time.flatten());
    let (end_set, end) = (patch.end_time.is_some(), patch.end_time.flatten());
    let moved = patch.project_id.filter(|new| *new != project_id);
    let (move_set, new_project) = (moved.is_some(), moved.flatten());
    let params: [&(dyn ToSql + Sync); 27] = [
        &id,
        &project_id,
        &expected_version,
        &patch.title.is_some(),
        &patch.title,
        &patch.meeting_date.is_some(),
        &patch.meeting_date,
        &start_set,
        &start,
        &end_set,
        &end,
        &patch.timezone.is_some(),
        &patch.timezone,
        &patch.location.is_some(),
        &patch.location,
        &patch.description.is_some(),
        &patch.description,
        &patch.summary.is_some(),
        &patch.summary,
        &patch.transcript.is_some(),
        &patch.transcript,
        &move_set,
        &new_project,
        &patch.guest_mode.is_some(),
        &patch.guest_mode,
        &patch.auto_record.is_some(),
        &patch.auto_record,
    ];
    let updated = tx
        .query_opt(
            "UPDATE meetings SET \
               title = CASE WHEN $4::bool THEN $5::text ELSE title END, \
               meeting_date = CASE WHEN $6::bool THEN $7::date ELSE meeting_date END, \
               start_time = CASE WHEN $8::bool THEN $9::time ELSE start_time END, \
               end_time = CASE WHEN $10::bool THEN $11::time ELSE end_time END, \
               timezone = CASE WHEN $12::bool THEN $13::text ELSE timezone END, \
               location = CASE WHEN $14::bool THEN $15::text ELSE location END, \
               description = CASE WHEN $16::bool THEN $17::text ELSE description END, \
               summary = CASE WHEN $18::bool THEN $19::text ELSE summary END, \
               transcript = CASE WHEN $20::bool THEN $21::text ELSE transcript END, \
               project_id = CASE WHEN $22::bool THEN $23::uuid ELSE project_id END, \
               guest_mode = CASE WHEN $24::bool THEN $25::text ELSE guest_mode END, \
               auto_record = CASE WHEN $26::bool THEN $27::bool ELSE auto_record END, \
               version = version + 1, modified_at = now() \
             WHERE id = $1 AND project_id IS NOT DISTINCT FROM $2 AND version = $3 \
               AND deleted_at IS NULL \
             RETURNING id",
            &params,
        )
        .await?;
    if updated.is_none() {
        let exists = tx
            .query_opt(
                "SELECT 1 FROM meetings WHERE id = $1 AND project_id IS NOT DISTINCT FROM $2 \
                 AND deleted_at IS NULL",
                &[&id, &project_id],
            )
            .await?
            .is_some();
        tx.rollback().await?;
        return Ok(if exists {
            UpdateOutcome::Conflict
        } else {
            UpdateOutcome::NotFound
        });
    }
    if move_set {
        for table in ["meeting_issues", "meeting_epics", "meeting_customers"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE meeting_id = $1"),
                &[&id],
            )
            .await?;
        }
        tx.execute(
            "UPDATE attachments SET project_id = $2 \
             WHERE target_type = 'meeting' AND target_id = $1",
            &[&id, &new_project],
        )
        .await?;
    }
    replace_links(&tx, id, links).await?;
    replace_cohosts(&tx, id, cohost_ids).await?;
    let row = tx
        .query_one(
            &format!("SELECT {COLS} FROM meetings m WHERE m.id = $1"),
            &[&id],
        )
        .await?;
    tx.commit().await?;
    Ok(UpdateOutcome::Updated(row_to_meeting(&row)))
}

/// Set the transcript or summary text outright (an import), bumping the
/// version. Returns `None` when the meeting does not exist.
pub async fn set_text(
    client: &deadpool_postgres::Client,
    project_id: Option<Uuid>,
    id: Uuid,
    transcript: Option<&str>,
    summary: Option<&str>,
) -> Result<Option<Meeting>, DbError> {
    let n = client
        .execute(
            "UPDATE meetings SET \
               transcript = COALESCE($3, transcript), summary = COALESCE($4, summary), \
               version = version + 1, modified_at = now() \
             WHERE id = $1 AND project_id IS NOT DISTINCT FROM $2 AND deleted_at IS NULL",
            &[&id, &project_id, &transcript, &summary],
        )
        .await?;
    if n == 0 {
        return Ok(None);
    }
    get(client, project_id, id).await
}

/// Add (`add = true`) or remove one link. Bumps the meeting's version when
/// the set actually changed. Returns `None` when the meeting does not exist.
pub async fn toggle_link(
    client: &mut deadpool_postgres::Client,
    project_id: Option<Uuid>,
    id: Uuid,
    kind: LinkKind,
    target: Uuid,
    add: bool,
) -> Result<Option<Meeting>, DbError> {
    let tx = client.transaction().await?;
    let live = tx
        .query_opt(
            "SELECT 1 FROM meetings WHERE id = $1 AND project_id IS NOT DISTINCT FROM $2 \
             AND deleted_at IS NULL FOR UPDATE",
            &[&id, &project_id],
        )
        .await?
        .is_some();
    if !live {
        tx.rollback().await?;
        return Ok(None);
    }
    let (table, col) = kind.table();
    let changed = if add {
        tx.execute(
            &format!(
                "INSERT INTO {table} (meeting_id, {col}) VALUES ($1, $2) ON CONFLICT DO NOTHING"
            ),
            &[&id, &target],
        )
        .await?
    } else if kind == LinkKind::Participants {
        // The host cannot be uninvited.
        tx.execute(
            "DELETE FROM meeting_participants \
             WHERE meeting_id = $1 AND user_id = $2 AND role <> 'host'",
            &[&id, &target],
        )
        .await?
    } else {
        tx.execute(
            &format!("DELETE FROM {table} WHERE meeting_id = $1 AND {col} = $2"),
            &[&id, &target],
        )
        .await?
    };
    if changed > 0 {
        tx.execute(
            "UPDATE meetings SET version = version + 1, modified_at = now() WHERE id = $1",
            &[&id],
        )
        .await?;
    }
    let row = tx
        .query_one(
            &format!("SELECT {COLS} FROM meetings m WHERE m.id = $1"),
            &[&id],
        )
        .await?;
    tx.commit().await?;
    Ok(Some(row_to_meeting(&row)))
}

/// Soft-delete a meeting and its files. Returns `false` when nothing matched.
pub async fn soft_delete(
    client: &mut deadpool_postgres::Client,
    project_id: Option<Uuid>,
    id: Uuid,
) -> Result<bool, DbError> {
    let tx = client.transaction().await?;
    let n = tx
        .execute(
            "UPDATE meetings SET deleted_at = now(), modified_at = now() \
             WHERE id = $1 AND project_id IS NOT DISTINCT FROM $2 AND deleted_at IS NULL",
            &[&id, &project_id],
        )
        .await?;
    if n > 0 {
        tx.execute(
            "UPDATE attachments SET deleted_at = now() \
             WHERE target_type = 'meeting' AND target_id = $1 AND deleted_at IS NULL",
            &[&id],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(n > 0)
}

/// Meetings of a project whose date falls in `[from, to]`, calendar order.
pub async fn list_range(
    client: &deadpool_postgres::Client,
    project_id: Uuid,
    from: Date,
    to: Date,
) -> Result<Vec<MeetingListItem>, DbError> {
    let rows = client
        .query(
            &format!(
                "SELECT {LIST_COLS} FROM meetings m \
                 WHERE m.project_id = $1 AND m.deleted_at IS NULL \
                   AND m.meeting_date BETWEEN $2 AND $3 \
                 ORDER BY {LIST_ORDER}"
            ),
            &[&project_id, &from, &to],
        )
        .await?;
    Ok(rows.iter().map(row_to_item).collect())
}

/// Meetings linked to an issue or an epic, newest first.
pub async fn list_for_target(
    client: &deadpool_postgres::Client,
    project_id: Uuid,
    kind: LinkKind,
    target: Uuid,
) -> Result<Vec<MeetingListItem>, DbError> {
    let (table, col) = kind.table();
    let rows = client
        .query(
            &format!(
                "SELECT {LIST_COLS} FROM meetings m \
                 WHERE m.project_id = $1 AND m.deleted_at IS NULL \
                   AND m.id IN (SELECT meeting_id FROM {table} WHERE {col} = $2) \
                 ORDER BY m.meeting_date DESC, m.start_time DESC NULLS LAST, m.id"
            ),
            &[&project_id, &target],
        )
        .await?;
    Ok(rows.iter().map(row_to_item).collect())
}

/// Which meetings a cross-project listing returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListScope {
    /// Meetings the user is invited to (host and co-host included).
    Invited,
    /// Everything the user may see: invited ones, project meetings where his
    /// role holds `meeting.view`, and — for a superadmin — every meeting.
    Visible,
}

/// Project filter of a cross-project listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectFilter {
    Any,
    /// Only meetings outside any project.
    NoProject,
    Project(Uuid),
}

/// Meetings across projects whose date falls in `[from, to]`, calendar order.
pub async fn list_for_user(
    client: &deadpool_postgres::Client,
    user_id: Uuid,
    is_superadmin: bool,
    scope: ListScope,
    project: ProjectFilter,
    from: Date,
    to: Date,
) -> Result<Vec<MeetingListItem>, DbError> {
    let visible = scope == ListScope::Visible;
    let (no_project, project_id) = match project {
        ProjectFilter::Any => (false, None),
        ProjectFilter::NoProject => (true, None),
        ProjectFilter::Project(id) => (false, Some(id)),
    };
    let rows = client
        .query(
            &format!(
                "SELECT {LIST_COLS} FROM meetings m \
                 LEFT JOIN projects pr ON pr.id = m.project_id \
                 WHERE m.deleted_at IS NULL \
                   AND m.meeting_date BETWEEN $3 AND $4 \
                   AND (m.project_id IS NULL OR pr.deleted_at IS NULL) \
                   AND (NOT $6::bool OR m.project_id IS NULL) \
                   AND ($7::uuid IS NULL OR m.project_id = $7) \
                   AND (EXISTS (SELECT 1 FROM meeting_participants p \
                                WHERE p.meeting_id = m.id AND p.user_id = $1) \
                        OR ($5::bool AND ($2::bool OR EXISTS ( \
                            SELECT 1 FROM memberships ms JOIN roles r ON r.id = ms.role_id \
                            WHERE ms.project_id = m.project_id AND ms.user_id = $1 \
                              AND (r.is_admin OR r.permissions ? 'meeting.view'))))) \
                 ORDER BY {LIST_ORDER}"
            ),
            &[
                &user_id,
                &is_superadmin,
                &from,
                &to,
                &visible,
                &no_project,
                &project_id,
            ],
        )
        .await?;
    Ok(rows.iter().map(row_to_item).collect())
}
