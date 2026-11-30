//! Recurring meeting series (V032): the rule and its occurrences.
//!
//! Occurrences are ordinary meetings with `series_id` set, created ahead up
//! to a horizon by [`extend`]. A new occurrence copies the series' latest
//! one (fields, invitees with their roles, links, guest code) except the
//! date and the minutes.

use intellipilot_core::recurrence::{Freq, Recurrence};
use time::{Date, Duration};
use uuid::Uuid;

use crate::DbError;

/// A series as stored.
#[derive(Debug, Clone)]
pub struct Series {
    pub id: Uuid,
    pub rule: Recurrence,
    pub starts_on: Date,
    pub materialized_through: Date,
}

fn rule_of(r: &tokio_postgres::Row) -> Recurrence {
    let weekdays: Vec<i16> = r.get("weekdays");
    let interval: i16 = r.get("repeat_every");
    let count: Option<i32> = r.get("occurrence_count");
    Recurrence {
        freq: Freq::parse(r.get("freq")).unwrap_or(Freq::Weekly),
        interval: u16::try_from(interval).unwrap_or(1),
        weekdays: weekdays
            .into_iter()
            .filter_map(|d| u8::try_from(d).ok())
            .collect(),
        until: r.get("until_date"),
        count: count.and_then(|c| u16::try_from(c).ok()),
    }
}

/// Load a series.
pub async fn get(client: &deadpool_postgres::Client, id: Uuid) -> Result<Option<Series>, DbError> {
    let row = client
        .query_opt(
            "SELECT id, freq, repeat_every, weekdays, until_date, occurrence_count, starts_on, \
               materialized_through FROM meeting_series WHERE id = $1",
            &[&id],
        )
        .await?;
    Ok(row.map(|r| Series {
        id: r.get("id"),
        rule: rule_of(&r),
        starts_on: r.get("starts_on"),
        materialized_through: r.get("materialized_through"),
    }))
}

/// Start a series with `meeting_id` as its first occurrence. Occurrences
/// after it come from [`extend`].
pub async fn create(
    client: &deadpool_postgres::Client,
    meeting_id: Uuid,
    starts_on: Date,
    rule: &Recurrence,
    created_by: Uuid,
) -> Result<Uuid, DbError> {
    let weekdays: Vec<i16> = rule.weekdays.iter().map(|d| i16::from(*d)).collect();
    let row = client
        .query_one(
            "INSERT INTO meeting_series (freq, repeat_every, weekdays, until_date, \
               occurrence_count, starts_on, materialized_through, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $6, $7) RETURNING id",
            &[
                &rule.freq.as_str(),
                &i16::try_from(rule.interval).unwrap_or(1),
                &weekdays,
                &rule.until,
                &rule.count.map(i32::from),
                &starts_on,
                &created_by,
            ],
        )
        .await?;
    let id: Uuid = row.get("id");
    client
        .execute(
            "UPDATE meetings SET series_id = $2, occurrence_index = 0 WHERE id = $1",
            &[&meeting_id, &id],
        )
        .await?;
    Ok(id)
}

/// Create the series' missing occurrences up to `horizon` (inclusive).
/// Returns how many were created.
pub async fn extend(
    client: &mut deadpool_postgres::Client,
    series_id: Uuid,
    horizon: Date,
) -> Result<usize, DbError> {
    let Some(series) = get(client, series_id).await? else {
        return Ok(0);
    };
    if horizon <= series.materialized_through {
        return Ok(0);
    }
    let tx = client.transaction().await?;
    // The latest live occurrence is the template.
    let Some(template) = tx
        .query_opt(
            "SELECT id FROM meetings WHERE series_id = $1 AND deleted_at IS NULL \
             ORDER BY meeting_date DESC, occurrence_index DESC LIMIT 1",
            &[&series_id],
        )
        .await?
        .map(|r| r.get::<_, Uuid>("id"))
    else {
        tx.rollback().await?;
        return Ok(0);
    };
    let dates = series.rule.dates(series.starts_on, horizon);
    let mut created: usize = 0;
    for (index, date) in dates.iter().enumerate() {
        if *date <= series.materialized_through {
            continue;
        }
        let index = i32::try_from(index).unwrap_or(i32::MAX);
        let row = tx
            .query_one(
                "INSERT INTO meetings (project_id, title, meeting_date, start_time, end_time, \
                   timezone, location, description, created_by, guest_code, guest_mode, \
                   auto_record, series_id, occurrence_index) \
                 SELECT project_id, title, $2, start_time, end_time, timezone, location, \
                   description, created_by, guest_code, guest_mode, auto_record, series_id, $3 \
                 FROM meetings WHERE id = $1 RETURNING id",
                &[&template, date, &index],
            )
            .await?;
        let id: Uuid = row.get("id");
        for (table, col) in [
            ("meeting_participants", "user_id, role"),
            ("meeting_issues", "issue_id"),
            ("meeting_epics", "epic_id"),
            ("meeting_customers", "customer_id"),
        ] {
            tx.execute(
                &format!(
                    "INSERT INTO {table} (meeting_id, {col}) \
                     SELECT $2, {col} FROM {table} WHERE meeting_id = $1"
                ),
                &[&template, &id],
            )
            .await?;
        }
        created = created.saturating_add(1);
    }
    let through = series.rule.until.map_or(horizon, |u| u.min(horizon));
    tx.execute(
        "UPDATE meeting_series SET materialized_through = GREATEST(materialized_through, $2) \
         WHERE id = $1",
        &[&series_id, &through],
    )
    .await?;
    tx.commit().await?;
    Ok(created)
}

/// Extend every series that has not reached `horizon` yet.
pub async fn extend_all(
    client: &mut deadpool_postgres::Client,
    horizon: Date,
) -> Result<usize, DbError> {
    let ids: Vec<Uuid> = client
        .query(
            "SELECT id FROM meeting_series WHERE materialized_through < $1 \
               AND (until_date IS NULL OR until_date > materialized_through)",
            &[&horizon],
        )
        .await?
        .iter()
        .map(|r| r.get("id"))
        .collect();
    let mut created: usize = 0;
    for id in ids {
        created = created.saturating_add(extend(client, id, horizon).await?);
    }
    Ok(created)
}

/// Live occurrences of a series after `date`, in date order.
pub async fn later_occurrences(
    client: &deadpool_postgres::Client,
    series_id: Uuid,
    date: Date,
) -> Result<Vec<Uuid>, DbError> {
    Ok(client
        .query(
            "SELECT id FROM meetings WHERE series_id = $1 AND meeting_date > $2 \
               AND deleted_at IS NULL ORDER BY meeting_date, occurrence_index",
            &[&series_id, &date],
        )
        .await?
        .iter()
        .map(|r| r.get("id"))
        .collect())
}

/// End a series: no occurrence after `last` (inclusive bound). Occurrences
/// after it are deleted; their files go with them. Returns the deleted ids.
pub async fn end_after(
    client: &mut deadpool_postgres::Client,
    series_id: Uuid,
    last: Date,
) -> Result<Vec<Uuid>, DbError> {
    let tx = client.transaction().await?;
    let ids: Vec<Uuid> = tx
        .query(
            "UPDATE meetings SET deleted_at = now(), modified_at = now() \
             WHERE series_id = $1 AND meeting_date > $2 AND deleted_at IS NULL RETURNING id",
            &[&series_id, &last],
        )
        .await?
        .iter()
        .map(|r| r.get("id"))
        .collect();
    tx.execute(
        "UPDATE attachments SET deleted_at = now() \
         WHERE target_type = 'meeting' AND target_id = ANY($1) AND deleted_at IS NULL",
        &[&ids],
    )
    .await?;
    tx.execute(
        "UPDATE meeting_series SET until_date = LEAST(COALESCE(until_date, $2), $2), \
           materialized_through = LEAST(materialized_through, $2) WHERE id = $1",
        &[&series_id, &last],
    )
    .await?;
    tx.commit().await?;
    Ok(ids)
}

/// The day before `d` (for "end the series before this occurrence").
#[must_use]
pub fn day_before(d: Date) -> Date {
    d.checked_sub(Duration::days(1)).unwrap_or(d)
}

/// Detach a meeting from its series (it keeps everything else).
pub async fn detach(client: &deadpool_postgres::Client, meeting_id: Uuid) -> Result<(), DbError> {
    client
        .execute(
            "UPDATE meetings SET series_id = NULL, occurrence_index = NULL WHERE id = $1",
            &[&meeting_id],
        )
        .await?;
    Ok(())
}
