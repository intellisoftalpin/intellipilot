//! Meeting endpoints: CRUD, calendar range listing, links (participants,
//! issues, epics, customers), meeting files, and transcript/summary import.
//!
//! Two route families share one implementation:
//!
//! * `/api/v1/projects/{project_id}/meetings/...` — a project's meetings
//!   (kept for the project tab and API clients such as the MCP server);
//! * `/api/v1/meetings/...` — any meeting the caller may see, with or without
//!   a project, plus the cross-project calendar.
//!
//! Access ([`Rights`]) is resolved per meeting:
//!
//! * a project meeting — the project role (`meeting.view` / `.modify` /
//!   `.delete`, which the default stakeholder role does not hold), plus the
//!   caller's own role in the meeting: invitees see it, host and co-hosts
//!   edit it, the host deletes it;
//! * a meeting outside any project — invitees and superadmin only; host and
//!   co-hosts edit, the host deletes, superadmin may do both.
//!
//! Live events carry identifiers only (see `events::MeetingEventKind`),
//! because the change feed is open to every holder of `issue.view`. Meetings
//! outside any project publish none (there is no project stream to carry
//! them).
#![allow(
    clippy::result_large_err,
    clippy::implicit_hasher,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use intellipilot_core::attachment::Attachment;
use intellipilot_core::backlog::etag;
use intellipilot_core::meeting::{
    ArtifactKind, Meeting, MeetingDayCount, MeetingListItem, MeetingRole, TextFormat, times_ok,
    to_plain_text,
};
use intellipilot_core::perms::Permission;
use intellipilot_core::recurrence::Recurrence;
use intellipilot_db::attachments as adb;
use intellipilot_db::backlog::UpdateOutcome;
use intellipilot_db::meetings::{
    self as mdb, LinkKind, ListScope, MeetingLinks, MeetingNew, MeetingPatch, ProjectFilter,
};
use intellipilot_db::{
    calls as cdb, memberships as memdb, projects as projdb, series as sdb, users as udb,
};
use serde::{Deserialize, Deserializer, Serialize};
use time::{Date, Time};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::attachments::{
    DownloadParams, Received, content_type_for, mime_mismatch, receive_file, serve_signed,
    sign_for, store_and_record,
};
use crate::auth::{AuthUser, request_id};
use crate::backlog::{check_if_match, with_etag};
use crate::events::MeetingEventKind;
use crate::problem::Problem;
use crate::projects::ProjectContext;
use crate::state::AppState;

/// Widest calendar window one request may ask for.
const MAX_RANGE_DAYS: i64 = 400;
/// Largest transcript/summary file accepted for import.
const MAX_IMPORT_BYTES: u64 = 20 * 1024 * 1024;

const MAX_TITLE: usize = 300;
const MAX_LOCATION: usize = 2_000;
const MAX_DESCRIPTION: usize = 100_000;
const MAX_SUMMARY: usize = 1_000_000;
const MAX_TRANSCRIPT: usize = 5_000_000;
const MAX_TIMEZONE: usize = 64;

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

/// A meeting plus its files — the shape every single-meeting endpoint returns.
#[derive(Debug, Serialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)] // independent permission flags
pub struct MeetingDetail {
    #[serde(flatten)]
    pub meeting: Meeting,
    /// Every file of the meeting, oldest first; `kind` says what each is.
    pub artifacts: Vec<Attachment>,
    /// Whether the caller may edit the meeting (fields, links, files).
    pub can_modify: bool,
    /// Whether the caller may delete the meeting.
    pub can_delete: bool,
    /// Whether calls are switched on and configured on this instance.
    pub calls_enabled: bool,
    /// Whether the caller may join the call (invitees and superadmin).
    pub can_join: bool,
    /// Whether the caller moderates the call (host, co-hosts, superadmin).
    pub can_moderate: bool,
    /// The code guests join with; only for the call's moderators.
    pub guest_code: Option<String>,
}

/// Calendar listing: the meetings in range plus a count per day that has any.
#[derive(Debug, Serialize, ToSchema)]
pub struct MeetingRangeResponse {
    pub meetings: Vec<MeetingListItem>,
    pub days: Vec<MeetingDayCount>,
}

/// Meetings linked to an issue or epic, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct LinkedMeetingsResponse {
    pub meetings: Vec<MeetingListItem>,
}

/// The files of a meeting.
#[derive(Debug, Serialize, ToSchema)]
pub struct MeetingArtifactsResponse {
    pub artifacts: Vec<Attachment>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RangeQuery {
    /// First day, inclusive (`YYYY-MM-DD`).
    pub from: String,
    /// Last day, inclusive (`YYYY-MM-DD`). At most 400 days after `from`.
    pub to: String,
}

/// Cross-project calendar query.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MyMeetingsQuery {
    /// First day, inclusive (`YYYY-MM-DD`).
    pub from: String,
    /// Last day, inclusive (`YYYY-MM-DD`). At most 400 days after `from`.
    pub to: String,
    /// `invited` (default): meetings the caller is invited to. `visible`:
    /// every meeting the caller may see.
    #[serde(default)]
    pub scope: Option<String>,
    /// A project id, or `none` for meetings outside any project. Absent: all.
    #[serde(default)]
    pub project_id: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ArtifactQuery {
    /// `recording`, `transcript`, `summary` or `other` (default). May also be
    /// sent as a `kind` form field before the file.
    #[serde(default)]
    pub kind: Option<String>,
}

/// Create a meeting. Only `title` and `meeting_date` are required.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateMeetingRequest {
    /// Only on `POST /api/v1/meetings`: the project, or absent / null for a
    /// meeting outside any project. Ignored on the project route.
    #[serde(default)]
    pub project_id: Option<Uuid>,
    pub title: String,
    /// `YYYY-MM-DD`.
    #[schema(value_type = String)]
    #[serde(with = "intellipilot_core::serde_date::required")]
    pub meeting_date: Date,
    /// Local `HH:MM`.
    #[schema(value_type = Option<String>)]
    #[serde(default, with = "intellipilot_core::meeting::serde_hm::option")]
    pub start_time: Option<Time>,
    /// Local `HH:MM`; needs `start_time` and must be later the same day.
    #[schema(value_type = Option<String>)]
    #[serde(default, with = "intellipilot_core::meeting::serde_hm::option")]
    pub end_time: Option<Time>,
    /// IANA zone name (default `UTC`).
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub transcript: Option<String>,
    /// How guests enter the call: `lobby` (default) or `direct`.
    #[serde(default)]
    pub guest_mode: Option<String>,
    /// Record the call automatically (default false).
    #[serde(default)]
    pub auto_record: Option<bool>,
    /// Invitees: project members for a project meeting, any active user
    /// otherwise. The creator is added as host either way.
    #[serde(default)]
    pub participant_ids: Vec<Uuid>,
    /// Co-hosts, a subset of `participant_ids`.
    #[serde(default)]
    pub cohost_ids: Vec<Uuid>,
    /// Make it a recurring series starting with this meeting.
    #[serde(default)]
    pub recurrence: Option<Recurrence>,
    #[serde(default)]
    pub issue_ids: Vec<Uuid>,
    #[serde(default)]
    pub epic_ids: Vec<Uuid>,
    #[serde(default)]
    pub customer_ids: Vec<Uuid>,
}

/// Present-but-null → `Some(None)`; absent → `None` (via `default`).
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// Partial update (requires `If-Match`). Absent fields are left alone; `null`
/// clears `start_time`/`end_time`. Link arrays, when present, replace the set.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct UpdateMeetingRequest {
    /// Move the meeting: a project id, or `null` for no project. Absent:
    /// unchanged. A move drops the issue, epic and customer links.
    #[schema(value_type = Option<Uuid>)]
    #[serde(default, deserialize_with = "present")]
    pub project_id: Option<Option<Uuid>>,
    #[serde(default)]
    pub title: Option<String>,
    #[schema(value_type = Option<String>)]
    #[serde(default, with = "intellipilot_core::serde_date::option")]
    pub meeting_date: Option<Date>,
    #[schema(value_type = Option<String>)]
    #[serde(default, with = "intellipilot_core::meeting::serde_hm::double_option")]
    pub start_time: Option<Option<Time>>,
    #[schema(value_type = Option<String>)]
    #[serde(default, with = "intellipilot_core::meeting::serde_hm::double_option")]
    pub end_time: Option<Option<Time>>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub transcript: Option<String>,
    /// `lobby` or `direct`.
    #[serde(default)]
    pub guest_mode: Option<String>,
    #[serde(default)]
    pub auto_record: Option<bool>,
    #[serde(default)]
    pub participant_ids: Option<Vec<Uuid>>,
    /// Replaces the co-host set (a subset of the participants).
    #[serde(default)]
    pub cohost_ids: Option<Vec<Uuid>>,
    /// Change the repeat rule (`null` = stop repeating after this meeting).
    /// On a series occurrence this needs `?apply=following`.
    #[schema(value_type = Option<Recurrence>)]
    #[serde(default, deserialize_with = "present")]
    pub recurrence: Option<Option<Recurrence>>,
    #[serde(default)]
    pub issue_ids: Option<Vec<Uuid>>,
    #[serde(default)]
    pub epic_ids: Option<Vec<Uuid>>,
    #[serde(default)]
    pub customer_ids: Option<Vec<Uuid>>,
}

/// Which occurrences of a recurring series an edit or delete applies to.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ApplyQuery {
    /// `this` (default) or `following` (this and every later occurrence).
    #[serde(default)]
    pub apply: Option<String>,
}

impl ApplyQuery {
    fn following(&self) -> bool {
        self.apply.as_deref() == Some("following")
    }
}

/// Occurrences of a series exist this far ahead.
const SERIES_HORIZON_DAYS: i64 = 84;

/// The date up to which a series starting on `from` gets occurrences.
pub(crate) fn series_horizon(from: Date) -> Date {
    let today = time::OffsetDateTime::now_utc().date();
    from.max(today)
        .checked_add(time::Duration::days(SERIES_HORIZON_DAYS))
        .unwrap_or(from)
}

fn invalid_recurrence(rid: &str, why: &str) -> Response {
    invalid(rid, "invalid_recurrence", why)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

pub(crate) fn problem(
    status: StatusCode,
    code: &'static str,
    title: &str,
    detail: Option<String>,
    rid: &str,
) -> Response {
    Problem::new(status, code, title, detail, rid).into_response_with_status(status)
}
pub(crate) fn internal(rid: &str) -> Response {
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "Internal Server Error",
        None,
        rid,
    )
}
pub(crate) fn not_found(rid: &str) -> Response {
    problem(StatusCode::NOT_FOUND, "not_found", "Not Found", None, rid)
}
pub(crate) fn forbidden(rid: &str) -> Response {
    problem(StatusCode::FORBIDDEN, "forbidden", "Forbidden", None, rid)
}
pub(crate) fn invalid(rid: &str, code: &'static str, detail: &str) -> Response {
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        code,
        "Validation failed",
        Some(detail.to_owned()),
        rid,
    )
}

pub(crate) fn parse_body<T>(
    body: Result<Json<T>, JsonRejection>,
    rid: &str,
) -> Result<T, Response> {
    body.map(|Json(v)| v).map_err(|e| {
        problem(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "Invalid Request Body",
            Some(e.body_text()),
            rid,
        )
    })
}

/// Length checks on the free-text fields; `Err` names the offending field.
fn check_lengths(
    title: Option<&str>,
    location: Option<&str>,
    description: Option<&str>,
    summary: Option<&str>,
    transcript: Option<&str>,
) -> Result<(), &'static str> {
    if let Some(t) = title
        && (t.trim().is_empty() || t.chars().count() > MAX_TITLE)
    {
        return Err("title must be 1-300 characters");
    }
    let too_long = |v: Option<&str>, max: usize| v.is_some_and(|s| s.chars().count() > max);
    if too_long(location, MAX_LOCATION) {
        return Err("location is too long");
    }
    if too_long(description, MAX_DESCRIPTION) {
        return Err("description is too long");
    }
    if too_long(summary, MAX_SUMMARY) {
        return Err("summary is too long");
    }
    if too_long(transcript, MAX_TRANSCRIPT) {
        return Err("transcript is too long");
    }
    Ok(())
}

/// Whether an edit changed who hosts or co-hosts the meeting, or who is
/// invited (people in a running call then reload their rights).
fn roles_changed(before: &Meeting, after: &Meeting) -> bool {
    before.host_id != after.host_id
        || before.cohost_ids != after.cohost_ids
        || before.participant_ids != after.participant_ids
}

/// A guest mode, when given, is `lobby` or `direct`.
fn guest_mode_ok(mode: Option<&str>) -> bool {
    mode.is_none_or(|m| matches!(m, "lobby" | "direct"))
}

fn invalid_guest_mode(rid: &str) -> Response {
    invalid(
        rid,
        "invalid_guest_mode",
        "guest_mode must be lobby or direct",
    )
}

const fn link_error(kind: LinkKind) -> &'static str {
    match kind {
        LinkKind::Participants => {
            "every participant must be a project member (or, without a project, an active user)"
        }
        LinkKind::Issues => "every issue must be a live issue of the meeting's project",
        LinkKind::Epics => "every epic must be a live epic of the meeting's project",
        LinkKind::Customers => "every customer must belong to the meeting's project",
    }
}

async fn validate_timezone(
    client: &deadpool_postgres::Client,
    tz: &str,
    rid: &str,
) -> Result<(), Response> {
    if tz.is_empty() || tz.len() > MAX_TIMEZONE {
        return Err(invalid(rid, "invalid_timezone", "unknown time zone"));
    }
    match mdb::timezone_exists(client, tz).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(invalid(rid, "invalid_timezone", "unknown time zone")),
        Err(_) => Err(internal(rid)),
    }
}

async fn validate_links(
    client: &deadpool_postgres::Client,
    project_id: Option<Uuid>,
    links: &MeetingLinks<'_>,
    rid: &str,
) -> Result<(), Response> {
    match mdb::invalid_link(client, project_id, links).await {
        Ok(None) => Ok(()),
        Ok(Some(kind)) => Err(invalid(rid, "invalid_link", link_error(kind))),
        Err(_) => Err(internal(rid)),
    }
}

/// Load a meeting's files and wrap it as a [`MeetingDetail`] with its ETag.
async fn detail_response(
    client: &deadpool_postgres::Client,
    status: StatusCode,
    meeting: Meeting,
    scope: &Scope,
) -> Response {
    let rid = &scope.rid;
    let Ok(artifacts) = adb::list(client, "meeting", meeting.id).await else {
        return internal(rid);
    };
    let Ok(rights) = rights(client, scope, meeting.id).await else {
        return internal(rid);
    };
    let Ok(call) = crate::calls::call_rights(client, scope, meeting.id).await else {
        return internal(rid);
    };
    let calls_enabled = cdb::settings(client).await.is_ok_and(|s| s.usable());
    let guest_code = if call.moderate {
        cdb::guest_code(client, meeting.id).await.ok().flatten()
    } else {
        None
    };
    let (id, version) = (meeting.id, meeting.version);
    with_etag(
        status,
        id,
        version,
        &MeetingDetail {
            meeting,
            artifacts,
            can_modify: rights.modify,
            can_delete: rights.delete,
            calls_enabled,
            can_join: call.join,
            can_moderate: call.moderate,
            guest_code,
        },
    )
}

// ---------------------------------------------------------------------------
// access
// ---------------------------------------------------------------------------

/// The caller and the project a meeting lives in, resolved for one request.
pub(crate) struct Scope {
    pub(crate) rid: String,
    pub(crate) actor_id: Uuid,
    pub(crate) is_superadmin: bool,
    /// The meeting's project with the caller's role in it; `None` for a
    /// meeting outside any project.
    project: Option<ProjectContext>,
    /// Answer a meeting the caller may not see with 404 rather than 403
    /// (global routes: the id alone must disclose nothing).
    hide_denied: bool,
}

impl Scope {
    /// Scope of a project route.
    fn of_project(ctx: ProjectContext) -> Self {
        Self {
            rid: ctx.rid.clone(),
            actor_id: ctx.actor_id,
            is_superadmin: ctx.is_superadmin,
            project: Some(ctx),
            hide_denied: false,
        }
    }

    fn project_id(&self) -> Option<Uuid> {
        self.project.as_ref().map(|p| p.project.id)
    }

    /// Project-role permission; never held outside a project.
    fn has(&self, perm: Permission) -> bool {
        self.project.as_ref().is_some_and(|p| p.has(perm))
    }

    pub(crate) fn deny(&self) -> Response {
        if self.hide_denied {
            not_found(&self.rid)
        } else {
            forbidden(&self.rid)
        }
    }

    /// Publish a live event on the meeting's project stream, if it has one.
    fn publish(&self, state: &AppState, kind: MeetingEventKind, meeting_id: Uuid) {
        if let Some(pid) = self.project_id() {
            state
                .events
                .publish_meeting(kind, pid, self.actor_id, meeting_id);
        }
    }
}

/// What the caller may do with one meeting.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Rights {
    pub(crate) view: bool,
    pub(crate) modify: bool,
    pub(crate) delete: bool,
}

/// Resolve the caller's rights on meeting `id` (see the module docs).
pub(crate) async fn rights(
    client: &deadpool_postgres::Client,
    scope: &Scope,
    id: Uuid,
) -> Result<Rights, intellipilot_db::DbError> {
    let role = mdb::role_of(client, id, scope.actor_id).await?;
    let invited = role.is_some();
    let co = role.is_some_and(MeetingRole::can_modify);
    let host = role == Some(MeetingRole::Host);
    Ok(if scope.project.is_some() {
        Rights {
            view: invited || scope.has(Permission::MeetingView),
            modify: co || scope.has(Permission::MeetingModify),
            delete: host || scope.has(Permission::MeetingDelete),
        }
    } else {
        let sa = scope.is_superadmin;
        Rights {
            view: invited || sa,
            modify: co || sa,
            delete: host || sa,
        }
    })
}

/// The caller's context in project `project_id`: its role there, whether he
/// is superadmin. `None` when the project does not exist.
async fn project_context(
    client: &deadpool_postgres::Client,
    project_id: Uuid,
    user_id: Uuid,
    is_superadmin: bool,
    rid: &str,
) -> Result<Option<ProjectContext>, intellipilot_db::DbError> {
    let Some(project) = projdb::find_by_id(client, project_id).await? else {
        return Ok(None);
    };
    let access = memdb::access(client, project_id, user_id).await?;
    Ok(Some(ProjectContext {
        project,
        actor_id: user_id,
        access,
        is_superadmin,
        rid: rid.to_owned(),
    }))
}

/// Scope of a global route on meeting `id`: loads the meeting's project and
/// the caller's role in it. 404 when the meeting does not exist.
pub(crate) async fn scope_for_meeting(
    state: &AppState,
    user: &AuthUser,
    headers: &HeaderMap,
    id: Uuid,
) -> Result<(Scope, Meeting), Response> {
    let rid = request_id(headers);
    let Ok(client) = state.auth().db.pool.get().await else {
        return Err(internal(&rid));
    };
    let is_superadmin = udb::is_active_superadmin(&client, user.user_id)
        .await
        .unwrap_or(false);
    let meeting = match mdb::get_by_id(&client, id).await {
        Ok(Some(m)) => m,
        Ok(None) => return Err(not_found(&rid)),
        Err(_) => return Err(internal(&rid)),
    };
    let project = match meeting.project_id {
        Some(pid) => match project_context(&client, pid, user.user_id, is_superadmin, &rid).await {
            Ok(Some(ctx)) => Some(ctx),
            Ok(None) => return Err(not_found(&rid)),
            Err(_) => return Err(internal(&rid)),
        },
        None => None,
    };
    Ok((
        Scope {
            rid,
            actor_id: user.user_id,
            is_superadmin,
            project,
            hide_denied: true,
        },
        meeting,
    ))
}

/// Require a right on meeting `id`. Missing view → 403/404 per scope;
/// missing modify/delete → 403 (or 404 when the meeting is not even visible).
async fn require(
    client: &deadpool_postgres::Client,
    scope: &Scope,
    id: Uuid,
    need: fn(&Rights) -> bool,
) -> Result<Rights, Response> {
    let r = rights(client, scope, id)
        .await
        .map_err(|_| internal(&scope.rid))?;
    if !r.view {
        return Err(scope.deny());
    }
    if !need(&r) {
        return Err(forbidden(&scope.rid));
    }
    Ok(r)
}

// ---------------------------------------------------------------------------
// shared implementation
// ---------------------------------------------------------------------------

fn parse_range(from: &str, to: &str, rid: &str) -> Result<(Date, Date), Response> {
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    let (Ok(from), Ok(to)) = (Date::parse(from, &fmt), Date::parse(to, &fmt)) else {
        return Err(invalid(
            rid,
            "invalid_range",
            "from and to must be YYYY-MM-DD",
        ));
    };
    let latest = from.checked_add(time::Duration::days(MAX_RANGE_DAYS));
    if to < from || latest.is_none_or(|l| to > l) {
        return Err(invalid(
            rid,
            "invalid_range",
            "to must be on or after from, at most 400 days later",
        ));
    }
    Ok((from, to))
}

fn range_response(meetings: Vec<MeetingListItem>) -> Response {
    let mut per_day: BTreeMap<Date, i64> = BTreeMap::new();
    for m in &meetings {
        let n = per_day.entry(m.meeting_date).or_insert(0);
        *n = n.saturating_add(1);
    }
    let days = per_day
        .into_iter()
        .map(|(date, count)| MeetingDayCount { date, count })
        .collect();
    Json(MeetingRangeResponse { meetings, days }).into_response()
}

/// Co-hosts must be invitees; the host cannot also be a co-host.
fn cohosts_ok(cohosts: &[Uuid], participants: &[Uuid], host: Option<Uuid>) -> bool {
    cohosts
        .iter()
        .all(|c| participants.contains(c) && Some(*c) != host)
}

fn invalid_cohosts(rid: &str) -> Response {
    invalid(
        rid,
        "invalid_cohosts",
        "every co-host must be an invitee other than the host",
    )
}

fn host_required(rid: &str) -> Response {
    invalid(
        rid,
        "host_required",
        "the host cannot be removed from the participants",
    )
}

/// Create a meeting in `scope` (its project, or none). The caller needs
/// `meeting.create` in the project; outside a project anyone signed in may.
async fn create_in(state: &AppState, scope: &Scope, req: CreateMeetingRequest) -> Response {
    let rid = &scope.rid;
    if scope.project.is_some() && !scope.has(Permission::MeetingCreate) {
        return forbidden(rid);
    }
    if let Err(d) = check_lengths(
        Some(&req.title),
        req.location.as_deref(),
        req.description.as_deref(),
        req.summary.as_deref(),
        req.transcript.as_deref(),
    ) {
        return invalid(rid, "validation_failed", d);
    }
    if !guest_mode_ok(req.guest_mode.as_deref()) {
        return invalid_guest_mode(rid);
    }
    if !times_ok(req.start_time, req.end_time) {
        return invalid(
            rid,
            "invalid_times",
            "end_time needs a start_time and must be later the same day",
        );
    }
    if !cohosts_ok(&req.cohost_ids, &req.participant_ids, Some(scope.actor_id)) {
        return invalid_cohosts(rid);
    }
    if let Some(rule) = &req.recurrence
        && let Err(why) = rule.validate(req.meeting_date)
    {
        return invalid_recurrence(rid, why);
    }
    let auth = state.auth();
    let Ok(mut client) = auth.db.pool.get().await else {
        return internal(rid);
    };
    let tz = req.timezone.as_deref().unwrap_or("UTC").trim().to_owned();
    if let Err(r) = validate_timezone(&client, &tz, rid).await {
        return r;
    }
    let links = MeetingLinks {
        participant_ids: Some(&req.participant_ids),
        issue_ids: Some(&req.issue_ids),
        epic_ids: Some(&req.epic_ids),
        customer_ids: Some(&req.customer_ids),
    };
    if let Err(r) = validate_links(&client, scope.project_id(), &links, rid).await {
        return r;
    }
    let new = MeetingNew {
        title: req.title.trim(),
        meeting_date: req.meeting_date,
        start_time: req.start_time,
        end_time: req.end_time,
        timezone: &tz,
        location: req.location.as_deref().unwrap_or_default(),
        description: req.description.as_deref().unwrap_or_default(),
        summary: req.summary.as_deref().unwrap_or_default(),
        transcript: req.transcript.as_deref().unwrap_or_default(),
        guest_mode: req.guest_mode.as_deref().unwrap_or("lobby"),
        auto_record: req.auto_record.unwrap_or(false),
    };
    match mdb::create(
        &mut client,
        scope.project_id(),
        scope.actor_id,
        &new,
        &links,
        Some(&req.cohost_ids),
    )
    .await
    {
        Ok(m) => {
            let m = if let Some(rule) = &req.recurrence {
                let made = async {
                    let sid =
                        sdb::create(&client, m.id, m.meeting_date, rule, scope.actor_id).await?;
                    sdb::extend(&mut client, sid, series_horizon(m.meeting_date)).await?;
                    mdb::get_by_id(&client, m.id).await
                }
                .await;
                match made {
                    Ok(Some(m)) => m,
                    Ok(None) => return internal(rid),
                    Err(e) => {
                        tracing::warn!(error = %e, "creating the series failed");
                        return internal(rid);
                    }
                }
            } else {
                m
            };
            scope.publish(state, MeetingEventKind::Created, m.id);
            detail_response(&client, StatusCode::CREATED, m, scope).await
        }
        Err(e) => {
            tracing::warn!(error = %e, "meeting create failed");
            internal(rid)
        }
    }
}

async fn get_in(state: &AppState, scope: &Scope, id: Uuid) -> Response {
    let rid = &scope.rid;
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    let meeting = match mdb::get(&client, scope.project_id(), id).await {
        Ok(Some(m)) => m,
        Ok(None) => return not_found(rid),
        Err(_) => return internal(rid),
    };
    if let Err(r) = require(&client, scope, id, |r| r.view).await {
        return r;
    }
    detail_response(&client, StatusCode::OK, meeting, scope).await
}

async fn update_in(
    state: &AppState,
    scope: &Scope,
    headers: &HeaderMap,
    id: Uuid,
    req: UpdateMeetingRequest,
    following: bool,
) -> Response {
    let rid = &scope.rid;
    let auth = state.auth();
    let Ok(mut client) = auth.db.pool.get().await else {
        return internal(rid);
    };
    let current = match mdb::get(&client, scope.project_id(), id).await {
        Ok(Some(m)) => m,
        Ok(None) => return not_found(rid),
        Err(_) => return internal(rid),
    };
    if let Err(r) = require(&client, scope, id, |r| r.modify).await {
        return r;
    }
    if let Err(r) = check_if_match(headers, &etag(current.id, current.version), rid) {
        return r;
    }
    if let Err(d) = check_lengths(
        req.title.as_deref(),
        req.location.as_deref(),
        req.description.as_deref(),
        req.summary.as_deref(),
        req.transcript.as_deref(),
    ) {
        return invalid(rid, "validation_failed", d);
    }
    if !guest_mode_ok(req.guest_mode.as_deref()) {
        return invalid_guest_mode(rid);
    }
    // The time rule applies to the merged result, not just to the patch.
    let start = req.start_time.unwrap_or(current.start_time);
    let end = req.end_time.unwrap_or(current.end_time);
    if !times_ok(start, end) {
        return invalid(
            rid,
            "invalid_times",
            "end_time needs a start_time and must be later the same day",
        );
    }
    let tz = req.timezone.as_deref().map(str::trim);
    if let Some(tz) = tz
        && let Err(r) = validate_timezone(&client, tz, rid).await
    {
        return r;
    }
    // Recurring series: "following" spreads the edit over later
    // occurrences; the rule itself changes only that way.
    let series = current.series_id;
    let following = following && series.is_some();
    if following && req.meeting_date.is_some_and(|d| d != current.meeting_date) {
        return invalid_recurrence(
            rid,
            "the date of this and following occurrences cannot be changed at once",
        );
    }
    if series.is_some() && !following && req.recurrence.is_some() {
        return invalid_recurrence(rid, "changing the repeat rule needs apply=following");
    }
    if let Some(Some(rule)) = &req.recurrence
        && let Err(why) = rule.validate(req.meeting_date.unwrap_or(current.meeting_date))
    {
        return invalid_recurrence(rid, why);
    }

    // A move to another project (or out of any) needs `meeting.create` in the
    // target, and every invitee must be allowed there.
    let target = req.project_id.filter(|p| *p != current.project_id);
    let mut target_ctx: Option<ProjectContext> = None;
    if let Some(Some(pid)) = target {
        match project_context(&client, pid, scope.actor_id, scope.is_superadmin, rid).await {
            Ok(Some(ctx)) if ctx.can_view() => {
                if !ctx.has(Permission::MeetingCreate) {
                    return forbidden(rid);
                }
                target_ctx = Some(ctx);
            }
            Ok(_) => return invalid(rid, "invalid_project", "unknown project"),
            Err(_) => return internal(rid),
        }
    }
    let effective_project = target.unwrap_or(current.project_id);
    let participants: &[Uuid] = req
        .participant_ids
        .as_deref()
        .unwrap_or(&current.participant_ids);
    if req.participant_ids.is_some()
        && let Some(host) = current.host_id
        && !participants.contains(&host)
    {
        return host_required(rid);
    }
    let cohosts: &[Uuid] = req.cohost_ids.as_deref().unwrap_or(&current.cohost_ids);
    if !cohosts_ok(cohosts, participants, current.host_id) {
        return invalid_cohosts(rid);
    }
    if target.is_some() {
        // Moving: the whole invitation list must fit the new home.
        let all = MeetingLinks {
            participant_ids: Some(participants),
            ..MeetingLinks::default()
        };
        match mdb::invalid_link(&client, effective_project, &all).await {
            Ok(None) => {}
            Ok(Some(_)) => {
                return invalid(
                    rid,
                    "invitees_not_members",
                    "every invitee must be a member of the target project",
                );
            }
            Err(_) => return internal(rid),
        }
    }
    let links = MeetingLinks {
        participant_ids: req.participant_ids.as_deref(),
        issue_ids: req.issue_ids.as_deref(),
        epic_ids: req.epic_ids.as_deref(),
        customer_ids: req.customer_ids.as_deref(),
    };
    if let Err(r) = validate_links(&client, effective_project, &links, rid).await {
        return r;
    }
    let patch = MeetingPatch {
        project_id: target,
        title: req.title.as_deref().map(str::trim),
        meeting_date: req.meeting_date,
        start_time: req.start_time,
        end_time: req.end_time,
        timezone: tz,
        location: req.location.as_deref(),
        description: req.description.as_deref(),
        summary: req.summary.as_deref(),
        transcript: req.transcript.as_deref(),
        guest_mode: req.guest_mode.as_deref(),
        auto_record: req.auto_record,
    };
    match mdb::update(
        &mut client,
        scope.project_id(),
        id,
        current.version,
        &patch,
        &links,
        req.cohost_ids.as_deref(),
    )
    .await
    {
        Ok(UpdateOutcome::Updated(m)) => {
            let m = match apply_series_edit(
                &mut client,
                scope,
                &current,
                &patch,
                &links,
                req.cohost_ids.as_deref(),
                req.recurrence.as_ref(),
                following,
                m,
            )
            .await
            {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(error = %e, "series update failed");
                    return internal(rid);
                }
            };
            if roles_changed(&current, &m) {
                crate::calls::notify_roles_changed(state, id).await;
            }
            if target.is_none() {
                scope.publish(state, MeetingEventKind::Updated, id);
                return detail_response(&client, StatusCode::OK, m, scope).await;
            }
            // Gone from the old project's stream, new in the target's.
            scope.publish(state, MeetingEventKind::Deleted, id);
            let moved = Scope {
                rid: rid.clone(),
                actor_id: scope.actor_id,
                is_superadmin: scope.is_superadmin,
                project: target_ctx,
                hide_denied: scope.hide_denied,
            };
            moved.publish(state, MeetingEventKind::Created, id);
            detail_response(&client, StatusCode::OK, m, &moved).await
        }
        Ok(UpdateOutcome::NotFound) => not_found(rid),
        Ok(UpdateOutcome::Conflict) => problem(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            "Precondition Failed",
            Some("the meeting changed; reload and retry".to_owned()),
            rid,
        ),
        Err(e) => {
            tracing::warn!(error = %e, "meeting update failed");
            internal(rid)
        }
    }
}

/// After `m` (an occurrence) was updated: spread the edit over the later
/// occurrences (`following`), or apply a repeat-rule change. Returns the
/// meeting as it now is.
#[allow(clippy::too_many_arguments)]
async fn apply_series_edit(
    client: &mut deadpool_postgres::Client,
    scope: &Scope,
    current: &Meeting,
    patch: &MeetingPatch<'_>,
    links: &MeetingLinks<'_>,
    cohosts: Option<&[Uuid]>,
    recurrence: Option<&Option<Recurrence>>,
    following: bool,
    m: Meeting,
) -> Result<Meeting, intellipilot_db::DbError> {
    let date = m.meeting_date;
    match (recurrence, current.series_id) {
        // A new or changed rule: this meeting starts a fresh series; an old
        // series ends the day before it.
        (Some(Some(rule)), old) => {
            if let Some(old) = old {
                sdb::detach(client, m.id).await?;
                sdb::end_after(client, old, sdb::day_before(date)).await?;
            }
            let sid = sdb::create(client, m.id, date, rule, scope.actor_id).await?;
            sdb::extend(client, sid, series_horizon(date)).await?;
        }
        // Stop repeating after this meeting.
        (Some(None), Some(old)) => {
            sdb::end_after(client, old, date).await?;
        }
        (Some(None), None) => {}
        // Same rule: carry the edit to the later occurrences.
        (None, Some(sid)) if following => {
            let rest = MeetingPatch {
                meeting_date: None,
                ..patch.clone()
            };
            for later in sdb::later_occurrences(client, sid, date).await? {
                let Some(o) = mdb::get_by_id(client, later).await? else {
                    continue;
                };
                mdb::update(client, o.project_id, o.id, o.version, &rest, links, cohosts).await?;
            }
        }
        (None, _) => return Ok(m),
    }
    Ok(mdb::get_by_id(client, m.id).await?.unwrap_or(m))
}

async fn delete_in(state: &AppState, scope: &Scope, id: Uuid, following: bool) -> Response {
    let rid = &scope.rid;
    let Ok(mut client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    let current = match mdb::get(&client, scope.project_id(), id).await {
        Ok(Some(m)) => m,
        Ok(None) => return not_found(rid),
        Err(_) => return internal(rid),
    };
    if let Err(r) = require(&client, scope, id, |r| r.delete).await {
        return r;
    }
    // This and every later occurrence: the series ends the day before.
    if following && let Some(sid) = current.series_id {
        match sdb::end_after(&mut client, sid, sdb::day_before(current.meeting_date)).await {
            Ok(ids) => {
                for gone in ids {
                    scope.publish(state, MeetingEventKind::Deleted, gone);
                }
                return StatusCode::NO_CONTENT.into_response();
            }
            Err(_) => return internal(rid),
        }
    }
    match mdb::soft_delete(&mut client, scope.project_id(), id).await {
        Ok(true) => {
            scope.publish(state, MeetingEventKind::Deleted, id);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => not_found(rid),
        Err(_) => internal(rid),
    }
}

async fn toggle_link_in(
    state: &AppState,
    scope: &Scope,
    id: Uuid,
    kind: &str,
    target: Uuid,
    add: bool,
) -> Response {
    let rid = &scope.rid;
    let Some(kind) = LinkKind::parse(kind) else {
        return not_found(rid);
    };
    let Ok(mut client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    let current = match mdb::get(&client, scope.project_id(), id).await {
        Ok(Some(m)) => m,
        Ok(None) => return not_found(rid),
        Err(_) => return internal(rid),
    };
    if let Err(r) = require(&client, scope, id, |r| r.modify).await {
        return r;
    }
    if add {
        let one = [target];
        let links = match kind {
            LinkKind::Participants => MeetingLinks {
                participant_ids: Some(&one),
                ..MeetingLinks::default()
            },
            LinkKind::Issues => MeetingLinks {
                issue_ids: Some(&one),
                ..MeetingLinks::default()
            },
            LinkKind::Epics => MeetingLinks {
                epic_ids: Some(&one),
                ..MeetingLinks::default()
            },
            LinkKind::Customers => MeetingLinks {
                customer_ids: Some(&one),
                ..MeetingLinks::default()
            },
        };
        if let Err(r) = validate_links(&client, scope.project_id(), &links, rid).await {
            return r;
        }
    } else if kind == LinkKind::Participants && current.host_id == Some(target) {
        return host_required(rid);
    }
    match mdb::toggle_link(&mut client, scope.project_id(), id, kind, target, add).await {
        Ok(Some(m)) => {
            scope.publish(state, MeetingEventKind::Updated, id);
            detail_response(&client, StatusCode::OK, m, scope).await
        }
        Ok(None) => not_found(rid),
        Err(_) => internal(rid),
    }
}

async fn list_artifacts_in(state: &AppState, scope: &Scope, id: Uuid) -> Response {
    let rid = &scope.rid;
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    match mdb::get(&client, scope.project_id(), id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(rid),
        Err(_) => return internal(rid),
    }
    if let Err(r) = require(&client, scope, id, |r| r.view).await {
        return r;
    }
    adb::list(&client, "meeting", id).await.map_or_else(
        |_| internal(rid),
        |artifacts| Json(MeetingArtifactsResponse { artifacts }).into_response(),
    )
}

/// The meeting must exist (and be live) and the caller must hold `need` on
/// it before a file is received for it.
async fn require_meeting(
    state: &AppState,
    scope: &Scope,
    id: Uuid,
    need: fn(&Rights) -> bool,
) -> Result<(), Response> {
    let Ok(client) = state.auth().db.pool.get().await else {
        return Err(internal(&scope.rid));
    };
    match mdb::get(&client, scope.project_id(), id).await {
        Ok(Some(_)) => {}
        Ok(None) => return Err(not_found(&scope.rid)),
        Err(_) => return Err(internal(&scope.rid)),
    }
    require(&client, scope, id, need).await.map(|_| ())
}

async fn upload_artifact_in(
    state: &AppState,
    scope: &Scope,
    id: Uuid,
    q: ArtifactQuery,
    mut multipart: Multipart,
) -> Response {
    let rid = &scope.rid;
    if let Err(r) = require_meeting(state, scope, id, |r| r.modify).await {
        return r;
    }
    let auth = state.auth();
    let max = auth.attachments.media_max_bytes;
    let (received, fields) =
        match receive_file(&mut multipart, auth.attachments.storage.as_ref(), max).await {
            Ok(v) => v,
            Err(e) => return e.into_response(max, rid),
        };
    let kind_raw = q
        .kind
        .or_else(|| fields.get("kind").cloned())
        .unwrap_or_else(|| "other".to_owned());
    let Some(kind) = ArtifactKind::parse(&kind_raw) else {
        return invalid(
            rid,
            "invalid_kind",
            "kind must be recording, transcript, summary or other",
        );
    };
    let content_type = match content_type_for(&received.head, &received.filename) {
        Ok(ct) => ct,
        Err(detail) => return mime_mismatch(detail, rid),
    };
    if kind == ArtifactKind::Recording
        && !(content_type.starts_with("audio/") || content_type.starts_with("video/"))
    {
        return invalid(
            rid,
            "not_media",
            "a recording must be an audio or video file",
        );
    }
    let resp = store_and_record(
        state,
        scope.project_id(),
        scope.actor_id,
        rid,
        received,
        &content_type,
        "meeting",
        id,
        Some(kind.as_str()),
    )
    .await;
    if resp.status() == StatusCode::CREATED {
        scope.publish(state, MeetingEventKind::Updated, id);
    }
    resp
}

async fn delete_artifact_in(state: &AppState, scope: &Scope, id: Uuid, att_id: Uuid) -> Response {
    let rid = &scope.rid;
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    match mdb::get(&client, scope.project_id(), id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(rid),
        Err(_) => return internal(rid),
    }
    if let Err(r) = require(&client, scope, id, |r| r.modify).await {
        return r;
    }
    // The file must hang off this very meeting.
    match adb::get(&client, scope.project_id(), att_id).await {
        Ok(Some(att)) if att.target_type == "meeting" && att.target_id == id => {}
        Ok(_) => return not_found(rid),
        Err(_) => return internal(rid),
    }
    match adb::soft_delete(&client, scope.project_id(), att_id).await {
        Ok(true) => {
            scope.publish(state, MeetingEventKind::Updated, id);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => not_found(rid),
        Err(_) => internal(rid),
    }
}

async fn import_text_in(
    state: &AppState,
    scope: &Scope,
    id: Uuid,
    mut multipart: Multipart,
    kind: ArtifactKind,
) -> Response {
    let rid = &scope.rid;
    if let Err(r) = require_meeting(state, scope, id, |r| r.modify).await {
        return r;
    }
    let auth = state.auth();
    let (received, _) = match receive_file(
        &mut multipart,
        auth.attachments.storage.as_ref(),
        MAX_IMPORT_BYTES,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return e.into_response(MAX_IMPORT_BYTES, rid),
    };
    let Some(format) = TextFormat::from_filename(&received.filename) else {
        return invalid(
            rid,
            "unsupported_format",
            "expected a .txt, .md, .vtt or .srt file",
        );
    };
    let text = match read_text(&received).await {
        Ok(t) => to_plain_text(&t, format),
        Err(r) => return r(rid),
    };
    let limit = if kind == ArtifactKind::Transcript {
        MAX_TRANSCRIPT
    } else {
        MAX_SUMMARY
    };
    if text.chars().count() > limit {
        return invalid(rid, "validation_failed", "the imported text is too long");
    }
    let content_type = match format {
        TextFormat::Vtt => "text/vtt",
        TextFormat::Srt | TextFormat::Plain => "text/plain",
    };
    let stored = store_and_record(
        state,
        scope.project_id(),
        scope.actor_id,
        rid,
        received,
        content_type,
        "meeting",
        id,
        Some(kind.as_str()),
    )
    .await;
    if stored.status() != StatusCode::CREATED {
        return stored;
    }
    let Ok(client) = auth.db.pool.get().await else {
        return internal(rid);
    };
    let (transcript, summary) = if kind == ArtifactKind::Transcript {
        (Some(text.as_str()), None)
    } else {
        (None, Some(text.as_str()))
    };
    match mdb::set_text(&client, scope.project_id(), id, transcript, summary).await {
        Ok(Some(m)) => {
            scope.publish(state, MeetingEventKind::Updated, id);
            detail_response(&client, StatusCode::OK, m, scope).await
        }
        Ok(None) => not_found(rid),
        Err(_) => internal(rid),
    }
}

/// Read a spooled text upload as UTF-8.
async fn read_text(received: &Received) -> Result<String, fn(&str) -> Response> {
    let Ok(bytes) = tokio::fs::read(received.path()).await else {
        return Err(internal);
    };
    String::from_utf8(bytes).map_err(|_| -> fn(&str) -> Response {
        |rid| invalid(rid, "invalid_encoding", "the file must be UTF-8 text")
    })
}

// ---------------------------------------------------------------------------
// project routes: /api/v1/projects/{project_id}/meetings/...
// ---------------------------------------------------------------------------

/// `GET /api/v1/projects/{project_id}/meetings?from=&to=`
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/meetings", tag = "meetings",
    params(RangeQuery),
    responses((status = 200, body = MeetingRangeResponse))
)]
pub async fn list(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Query(q): Query<RangeQuery>,
) -> Response {
    if let Err(r) = ctx.require(Permission::MeetingView) {
        return r;
    }
    let (from, to) = match parse_range(&q.from, &q.to, &ctx.rid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&ctx.rid);
    };
    match mdb::list_range(&client, ctx.project.id, from, to).await {
        Ok(meetings) => range_response(meetings),
        Err(_) => internal(&ctx.rid),
    }
}

/// `POST /api/v1/projects/{project_id}/meetings`
#[utoipa::path(
    post, path = "/api/v1/projects/{project_id}/meetings", tag = "meetings",
    request_body = CreateMeetingRequest,
    responses((status = 201, body = MeetingDetail))
)]
pub async fn create(
    State(state): State<AppState>,
    ctx: ProjectContext,
    body: Result<Json<CreateMeetingRequest>, JsonRejection>,
) -> Response {
    let req = match parse_body(body, &ctx.rid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    create_in(&state, &Scope::of_project(ctx), req).await
}

/// `GET /api/v1/projects/{project_id}/meetings/{meeting_id}`
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}", tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 404))
)]
pub async fn get(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id)): Path<(Uuid, Uuid)>,
) -> Response {
    get_in(&state, &Scope::of_project(ctx), id).await
}

/// `PATCH /api/v1/projects/{project_id}/meetings/{meeting_id}` (If-Match)
#[utoipa::path(
    patch, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}", tag = "meetings",
    request_body = UpdateMeetingRequest,
    responses((status = 200, body = MeetingDetail), (status = 412), (status = 428))
)]
pub async fn update(
    State(state): State<AppState>,
    ctx: ProjectContext,
    headers: HeaderMap,
    Path((_project_id, id)): Path<(Uuid, Uuid)>,
    body: Result<Json<UpdateMeetingRequest>, JsonRejection>,
) -> Response {
    let req = match parse_body(body, &ctx.rid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    update_in(&state, &Scope::of_project(ctx), &headers, id, req, false).await
}

/// `DELETE /api/v1/projects/{project_id}/meetings/{meeting_id}` — the
/// meeting and its files (files are purged by GC after the grace period).
#[utoipa::path(
    delete, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}", tag = "meetings",
    responses((status = 204), (status = 404))
)]
pub async fn delete(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id)): Path<(Uuid, Uuid)>,
) -> Response {
    delete_in(&state, &Scope::of_project(ctx), id, false).await
}

/// `POST /api/v1/projects/{project_id}/meetings/{meeting_id}/links/{kind}/{target_id}`
/// — `kind` is `participants`, `issues`, `epics` or `customers`.
#[utoipa::path(
    post, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}/links/{kind}/{target_id}",
    tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 404), (status = 422))
)]
pub async fn add_link(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id, kind, target)): Path<(Uuid, Uuid, String, Uuid)>,
) -> Response {
    toggle_link_in(&state, &Scope::of_project(ctx), id, &kind, target, true).await
}

/// `DELETE /api/v1/projects/{project_id}/meetings/{meeting_id}/links/{kind}/{target_id}`
#[utoipa::path(
    delete, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}/links/{kind}/{target_id}",
    tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 404))
)]
pub async fn remove_link(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id, kind, target)): Path<(Uuid, Uuid, String, Uuid)>,
) -> Response {
    toggle_link_in(&state, &Scope::of_project(ctx), id, &kind, target, false).await
}

/// `GET /api/v1/projects/{project_id}/issues/{id}/meetings`
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/issues/{id}/meetings", tag = "meetings",
    responses((status = 200, body = LinkedMeetingsResponse))
)]
pub async fn issue_meetings(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id)): Path<(Uuid, Uuid)>,
) -> Response {
    linked_meetings(state, ctx, id, LinkKind::Issues, Permission::IssueView).await
}

/// `GET /api/v1/projects/{project_id}/epics/{id}/meetings`
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/epics/{id}/meetings", tag = "meetings",
    responses((status = 200, body = LinkedMeetingsResponse))
)]
pub async fn epic_meetings(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id)): Path<(Uuid, Uuid)>,
) -> Response {
    linked_meetings(state, ctx, id, LinkKind::Epics, Permission::EpicView).await
}

async fn linked_meetings(
    state: AppState,
    ctx: ProjectContext,
    target: Uuid,
    kind: LinkKind,
    item_perm: Permission,
) -> Response {
    for perm in [item_perm, Permission::MeetingView] {
        if let Err(r) = ctx.require(perm) {
            return r;
        }
    }
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&ctx.rid);
    };
    match mdb::list_for_target(&client, ctx.project.id, kind, target).await {
        Ok(meetings) => Json(LinkedMeetingsResponse { meetings }).into_response(),
        Err(_) => internal(&ctx.rid),
    }
}

/// `GET /api/v1/projects/{project_id}/meetings/{meeting_id}/artifacts`
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}/artifacts", tag = "meetings",
    responses((status = 200, body = MeetingArtifactsResponse))
)]
pub async fn list_artifacts(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id)): Path<(Uuid, Uuid)>,
) -> Response {
    list_artifacts_in(&state, &Scope::of_project(ctx), id).await
}

/// `POST /api/v1/projects/{project_id}/meetings/{meeting_id}/artifacts?kind=`
///
/// Multipart, one file, streamed to disk. Up to the meeting media limit
/// (`INTELLIPILOT_MEETING_MEDIA_MAX_BYTES`, default 2 GiB). A `recording`
/// must be audio or video by its content.
#[utoipa::path(
    post, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}/artifacts", tag = "meetings",
    params(ArtifactQuery),
    responses((status = 201, body = Attachment), (status = 413), (status = 422))
)]
pub async fn upload_artifact(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ArtifactQuery>,
    multipart: Multipart,
) -> Response {
    upload_artifact_in(&state, &Scope::of_project(ctx), id, q, multipart).await
}

/// `DELETE /api/v1/projects/{project_id}/meetings/{meeting_id}/artifacts/{attachment_id}`
#[utoipa::path(
    delete, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}/artifacts/{attachment_id}",
    tag = "meetings",
    responses((status = 204), (status = 404))
)]
pub async fn delete_artifact(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id, att_id)): Path<(Uuid, Uuid, Uuid)>,
) -> Response {
    delete_artifact_in(&state, &Scope::of_project(ctx), id, att_id).await
}

/// `POST /api/v1/projects/{project_id}/meetings/{meeting_id}/transcript/import`
///
/// Multipart `.txt`, `.md`, `.vtt` or `.srt`. The text (subtitle timings and
/// tags stripped) replaces the meeting's transcript; the original file is
/// kept as a `transcript` file.
#[utoipa::path(
    post, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}/transcript/import",
    tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 422))
)]
pub async fn import_transcript(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id)): Path<(Uuid, Uuid)>,
    multipart: Multipart,
) -> Response {
    import_text_in(
        &state,
        &Scope::of_project(ctx),
        id,
        multipart,
        ArtifactKind::Transcript,
    )
    .await
}

/// `POST /api/v1/projects/{project_id}/meetings/{meeting_id}/summary/import`
///
/// Multipart `.md` or `.txt` (subtitle files are accepted too). The text
/// replaces the meeting's summary; the original is kept as a `summary` file.
#[utoipa::path(
    post, path = "/api/v1/projects/{project_id}/meetings/{meeting_id}/summary/import",
    tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 422))
)]
pub async fn import_summary(
    State(state): State<AppState>,
    ctx: ProjectContext,
    Path((_project_id, id)): Path<(Uuid, Uuid)>,
    multipart: Multipart,
) -> Response {
    import_text_in(
        &state,
        &Scope::of_project(ctx),
        id,
        multipart,
        ArtifactKind::Summary,
    )
    .await
}

// ---------------------------------------------------------------------------
// global routes: /api/v1/meetings/...
// ---------------------------------------------------------------------------

/// `GET /api/v1/meetings?from=&to=&scope=&project_id=` — the caller's
/// calendar across projects.
#[utoipa::path(
    get, path = "/api/v1/meetings", tag = "meetings",
    params(MyMeetingsQuery),
    responses((status = 200, body = MeetingRangeResponse), (status = 422))
)]
pub async fn global_list(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Query(q): Query<MyMeetingsQuery>,
) -> Response {
    let rid = request_id(&headers);
    let (from, to) = match parse_range(&q.from, &q.to, &rid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let scope = match q.scope.as_deref() {
        None | Some("invited") => ListScope::Invited,
        Some("visible") => ListScope::Visible,
        Some(_) => return invalid(&rid, "invalid_scope", "scope must be invited or visible"),
    };
    let project = match q.project_id.as_deref() {
        None | Some("") => ProjectFilter::Any,
        Some("none") => ProjectFilter::NoProject,
        Some(s) => match Uuid::parse_str(s) {
            Ok(id) => ProjectFilter::Project(id),
            Err(_) => {
                return invalid(&rid, "invalid_project", "project_id must be a uuid or none");
            }
        },
    };
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&rid);
    };
    let is_superadmin = udb::is_active_superadmin(&client, user.user_id)
        .await
        .unwrap_or(false);
    mdb::list_for_user(
        &client,
        user.user_id,
        is_superadmin,
        scope,
        project,
        from,
        to,
    )
    .await
    .map_or_else(|_| internal(&rid), range_response)
}

/// `POST /api/v1/meetings` — create a meeting, in a project (`project_id`)
/// or outside any. The caller becomes its host.
#[utoipa::path(
    post, path = "/api/v1/meetings", tag = "meetings",
    request_body = CreateMeetingRequest,
    responses((status = 201, body = MeetingDetail), (status = 403), (status = 422))
)]
pub async fn global_create(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    body: Result<Json<CreateMeetingRequest>, JsonRejection>,
) -> Response {
    let rid = request_id(&headers);
    let req = match parse_body(body, &rid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&rid);
    };
    let is_superadmin = udb::is_active_superadmin(&client, user.user_id)
        .await
        .unwrap_or(false);
    let project = match req.project_id {
        Some(pid) => match project_context(&client, pid, user.user_id, is_superadmin, &rid).await {
            Ok(Some(ctx)) if ctx.can_view() => Some(ctx),
            Ok(_) => return invalid(&rid, "invalid_project", "unknown project"),
            Err(_) => return internal(&rid),
        },
        None => None,
    };
    drop(client);
    let scope = Scope {
        rid,
        actor_id: user.user_id,
        is_superadmin,
        project,
        hide_denied: true,
    };
    create_in(&state, &scope, req).await
}

/// `GET /api/v1/meetings/{meeting_id}`
#[utoipa::path(
    get, path = "/api/v1/meetings/{meeting_id}", tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 404))
)]
pub async fn global_get(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    match scope_for_meeting(&state, &user, &headers, id).await {
        Ok((scope, _)) => get_in(&state, &scope, id).await,
        Err(r) => r,
    }
}

/// `PATCH /api/v1/meetings/{meeting_id}` (If-Match). May move the meeting
/// (`project_id`); a move drops its issue, epic and customer links.
#[utoipa::path(
    patch, path = "/api/v1/meetings/{meeting_id}", tag = "meetings",
    params(ApplyQuery),
    request_body = UpdateMeetingRequest,
    responses((status = 200, body = MeetingDetail), (status = 412), (status = 422), (status = 428))
)]
pub async fn global_update(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(apply): Query<ApplyQuery>,
    body: Result<Json<UpdateMeetingRequest>, JsonRejection>,
) -> Response {
    let (scope, _) = match scope_for_meeting(&state, &user, &headers, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let req = match parse_body(body, &scope.rid) {
        Ok(v) => v,
        Err(r) => return r,
    };
    update_in(&state, &scope, &headers, id, req, apply.following()).await
}

/// `DELETE /api/v1/meetings/{meeting_id}`
#[utoipa::path(
    delete, path = "/api/v1/meetings/{meeting_id}", tag = "meetings",
    params(ApplyQuery),
    responses((status = 204), (status = 404))
)]
pub async fn global_delete(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(apply): Query<ApplyQuery>,
) -> Response {
    match scope_for_meeting(&state, &user, &headers, id).await {
        Ok((scope, _)) => delete_in(&state, &scope, id, apply.following()).await,
        Err(r) => r,
    }
}

/// `POST /api/v1/meetings/{meeting_id}/links/{kind}/{target_id}`
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/links/{kind}/{target_id}", tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 404), (status = 422))
)]
pub async fn global_add_link(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path((id, kind, target)): Path<(Uuid, String, Uuid)>,
) -> Response {
    match scope_for_meeting(&state, &user, &headers, id).await {
        Ok((scope, _)) => toggle_link_in(&state, &scope, id, &kind, target, true).await,
        Err(r) => r,
    }
}

/// `DELETE /api/v1/meetings/{meeting_id}/links/{kind}/{target_id}`
#[utoipa::path(
    delete, path = "/api/v1/meetings/{meeting_id}/links/{kind}/{target_id}", tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 404), (status = 422))
)]
pub async fn global_remove_link(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path((id, kind, target)): Path<(Uuid, String, Uuid)>,
) -> Response {
    match scope_for_meeting(&state, &user, &headers, id).await {
        Ok((scope, _)) => toggle_link_in(&state, &scope, id, &kind, target, false).await,
        Err(r) => r,
    }
}

/// `GET /api/v1/meetings/{meeting_id}/artifacts`
#[utoipa::path(
    get, path = "/api/v1/meetings/{meeting_id}/artifacts", tag = "meetings",
    responses((status = 200, body = MeetingArtifactsResponse), (status = 404))
)]
pub async fn global_list_artifacts(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    match scope_for_meeting(&state, &user, &headers, id).await {
        Ok((scope, _)) => list_artifacts_in(&state, &scope, id).await,
        Err(r) => r,
    }
}

/// `POST /api/v1/meetings/{meeting_id}/artifacts?kind=` — multipart, as the
/// project route.
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/artifacts", tag = "meetings",
    params(ArtifactQuery),
    responses((status = 201, body = Attachment), (status = 413), (status = 422))
)]
pub async fn global_upload_artifact(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(q): Query<ArtifactQuery>,
    multipart: Multipart,
) -> Response {
    match scope_for_meeting(&state, &user, &headers, id).await {
        Ok((scope, _)) => upload_artifact_in(&state, &scope, id, q, multipart).await,
        Err(r) => r,
    }
}

/// `DELETE /api/v1/meetings/{meeting_id}/artifacts/{attachment_id}`
#[utoipa::path(
    delete, path = "/api/v1/meetings/{meeting_id}/artifacts/{attachment_id}", tag = "meetings",
    responses((status = 204), (status = 404))
)]
pub async fn global_delete_artifact(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path((id, att_id)): Path<(Uuid, Uuid)>,
) -> Response {
    match scope_for_meeting(&state, &user, &headers, id).await {
        Ok((scope, _)) => delete_artifact_in(&state, &scope, id, att_id).await,
        Err(r) => r,
    }
}

/// `GET /api/v1/meetings/{meeting_id}/artifacts/{attachment_id}/url` — a
/// short-lived signed download URL for one of the meeting's files.
#[utoipa::path(
    get, path = "/api/v1/meetings/{meeting_id}/artifacts/{attachment_id}/url", tag = "meetings",
    responses((status = 200), (status = 404))
)]
pub async fn global_artifact_url(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path((id, att_id)): Path<(Uuid, Uuid)>,
) -> Response {
    let (scope, meeting) = match scope_for_meeting(&state, &user, &headers, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rid = &scope.rid;
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(rid);
    };
    if let Err(r) = require(&client, &scope, id, |r| r.view).await {
        return r;
    }
    let att = match adb::get(&client, meeting.project_id, att_id).await {
        Ok(Some(att)) if att.target_type == "meeting" && att.target_id == id => att,
        Ok(_) => return not_found(rid),
        Err(_) => return internal(rid),
    };
    let (exp, sig) = sign_for(&state, att_id, &att.content_type);
    let url = format!("/api/v1/meetings/{id}/artifacts/{att_id}/download?exp={exp}&sig={sig}");
    Json(serde_json::json!({ "url": url, "expires_at": exp, "filename": att.filename }))
        .into_response()
}

/// `GET /api/v1/meetings/{meeting_id}/artifacts/{attachment_id}/download`
///
/// Authorized by the signature from the `/url` endpoint alone (no Bearer),
/// like project attachment downloads. Supports `Range`.
#[utoipa::path(
    get, path = "/api/v1/meetings/{meeting_id}/artifacts/{attachment_id}/download",
    tag = "meetings",
    responses((status = 200), (status = 206), (status = 403), (status = 404))
)]
pub async fn global_artifact_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, att_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<DownloadParams>,
) -> Response {
    let rid = request_id(&headers);
    let Ok(client) = state.auth().db.pool.get().await else {
        return internal(&rid);
    };
    let project_id = match mdb::get_by_id(&client, id).await {
        Ok(Some(m)) => m.project_id,
        Ok(None) => return not_found(&rid),
        Err(_) => return internal(&rid),
    };
    drop(client);
    serve_signed(&state, &headers, project_id, Some(id), att_id, &q, &rid).await
}

/// `POST /api/v1/meetings/{meeting_id}/transcript/import`
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/transcript/import", tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 422))
)]
pub async fn global_import_transcript(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    multipart: Multipart,
) -> Response {
    match scope_for_meeting(&state, &user, &headers, id).await {
        Ok((scope, _)) => {
            import_text_in(&state, &scope, id, multipart, ArtifactKind::Transcript).await
        }
        Err(r) => r,
    }
}

/// `POST /api/v1/meetings/{meeting_id}/summary/import`
#[utoipa::path(
    post, path = "/api/v1/meetings/{meeting_id}/summary/import", tag = "meetings",
    responses((status = 200, body = MeetingDetail), (status = 422))
)]
pub async fn global_import_summary(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    multipart: Multipart,
) -> Response {
    match scope_for_meeting(&state, &user, &headers, id).await {
        Ok((scope, _)) => {
            import_text_in(&state, &scope, id, multipart, ArtifactKind::Summary).await
        }
        Err(r) => r,
    }
}
