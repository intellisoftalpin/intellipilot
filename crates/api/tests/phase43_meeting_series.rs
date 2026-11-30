#![allow(
    let_underscore_drop,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::let_underscore_untyped
)]
//! V032 acceptance: recurring meetings.
//!
//! * A meeting created with a repeat rule becomes a series: occurrences are
//!   created ahead (12 weeks), each a full meeting sharing the invitees and
//!   the guest code.
//! * Edits apply to one occurrence or to it and every later one; a changed
//!   rule starts a new series from that occurrence.
//! * Deleting "this and following" ends the series.
//! * The shared guest link opens the next occurrence.

mod common;

use common::{TestApp, get_with_bearer, post_json_bearer, req};
use serde_json::{Value, json};
use time::{Date, Duration, OffsetDateTime};

const PW: &str = "7xK!pq2$mz9Wbe#aQ";

struct Person {
    token: String,
    id: String,
}

async fn person(app: &TestApp, email: &str, username: &str) -> Person {
    let r = app.register(email, username, PW).await;
    assert_eq!(r.status, 201, "register: {:?}", r.json);
    let token = app.login(email, PW).await.access_token().unwrap();
    let id = app.send(get_with_bearer("/api/v1/me", &token)).await.json["id"]
        .as_str()
        .unwrap()
        .to_owned();
    Person { token, id }
}

fn ymd(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

fn today() -> Date {
    OffsetDateTime::now_utc().date()
}

/// Every meeting of the series `sid` in the next half year, date order.
async fn occurrences(app: &TestApp, who: &Person, sid: &str) -> Vec<Value> {
    let to = today().saturating_add(Duration::days(180));
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings?from={}&to={}", ymd(today()), ymd(to)),
            &who.token,
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    let mut list: Vec<Value> = r.json["meetings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["series_id"] == sid)
        .cloned()
        .collect();
    list.sort_by_key(|m| m["meeting_date"].as_str().unwrap().to_owned());
    list
}

async fn detail(app: &TestApp, who: &Person, id: &str) -> (Value, String) {
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}"),
            &who.token,
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    let etag = r.header("etag").unwrap().to_owned();
    (r.json, etag)
}

async fn patch(
    app: &TestApp,
    who: &Person,
    id: &str,
    apply: &str,
    body: &Value,
) -> common::TestResponse {
    let (_, etag) = detail(app, who, id).await;
    app.send(req(
        "PATCH",
        &format!("/api/v1/meetings/{id}?apply={apply}"),
        Some(&who.token),
        &[("if-match", &etag)],
        Some(body),
    ))
    .await
}

#[tokio::test]
async fn weekly_series_edits_and_ending() {
    require_db!();
    let app = TestApp::spawn().await;
    let host = person(&app, "host@example.com", "host").await;
    let bob = person(&app, "bob@example.com", "bob").await;
    let start = today().saturating_add(Duration::days(1));

    // Bad rules are refused.
    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &host.token,
            &json!({
                "title": "Bad", "meeting_date": ymd(start),
                "recurrence": { "freq": "daily", "weekdays": [1] }
            }),
        ))
        .await;
    assert_eq!(r.json["code"], "invalid_recurrence", "{:?}", r.json);

    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &host.token,
            &json!({
                "title": "Weekly", "meeting_date": ymd(start), "start_time": "09:00",
                "timezone": "UTC", "participant_ids": [bob.id],
                "recurrence": { "freq": "weekly" }
            }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    let sid = r.json["series_id"].as_str().unwrap().to_owned();
    assert_eq!(r.json["recurrence"]["freq"], "weekly");
    assert_eq!(r.json["recurrence"]["interval"], 1);

    // Twelve weeks ahead (13 occurrences), one week apart, same guest code,
    // everyone invited to each.
    let occ = occurrences(&app, &bob, &sid).await;
    assert_eq!(occ.len(), 13, "{occ:?}");
    assert_eq!(
        occ[1]["meeting_date"],
        ymd(start.saturating_add(Duration::weeks(1)))
    );
    let (d1, _) = detail(&app, &host, occ[1]["id"].as_str().unwrap()).await;
    let (d0, _) = detail(&app, &host, occ[0]["id"].as_str().unwrap()).await;
    assert_eq!(d1["guest_code"], d0["guest_code"]);
    assert_eq!(d1["host_id"], host.id.as_str());
    assert!(
        d1["participant_ids"]
            .as_array()
            .unwrap()
            .contains(&json!(bob.id))
    );
    assert_eq!(d1["start_time"], "09:00");
    let ids: Vec<String> = occ
        .iter()
        .map(|m| m["id"].as_str().unwrap().to_owned())
        .collect();

    // Rule changes and date moves need care.
    let r = patch(&app, &host, &ids[2], "this", &json!({ "recurrence": null })).await;
    assert_eq!(r.json["code"], "invalid_recurrence", "{:?}", r.json);
    let r = patch(
        &app,
        &host,
        &ids[2],
        "following",
        &json!({ "meeting_date": ymd(start.saturating_add(Duration::days(100))) }),
    )
    .await;
    assert_eq!(r.json["code"], "invalid_recurrence", "{:?}", r.json);

    // One occurrence only.
    let r = patch(&app, &host, &ids[3], "this", &json!({ "title": "Special" })).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(detail(&app, &host, &ids[4]).await.0["title"], "Weekly");

    // This and following.
    let r = patch(
        &app,
        &host,
        &ids[2],
        "following",
        &json!({ "location": "Room 2" }),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(detail(&app, &host, &ids[1]).await.0["location"], "");
    for id in &ids[2..] {
        assert_eq!(detail(&app, &host, id).await.0["location"], "Room 2");
    }

    // The guest link opens the next occurrence.
    let code = d0["guest_code"].as_str().unwrap().to_owned();
    let r = patch(&app, &host, &ids[0], "this", &json!({ "title": "First" })).await;
    assert_eq!(r.status, 200);
    let r = app
        .send(req(
            "GET",
            &format!("/api/v1/guest/meetings/{code}"),
            None,
            &[],
            None,
        ))
        .await;
    assert_eq!(r.json["title"], "First", "{:?}", r.json);

    // A new rule from occurrence 4: daily, three times. The old series ends
    // before it.
    let r = patch(
        &app,
        &host,
        &ids[4],
        "following",
        &json!({ "recurrence": { "freq": "daily", "count": 3 } }),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    let new_sid = r.json["series_id"].as_str().unwrap().to_owned();
    assert_ne!(new_sid, sid);
    assert_eq!(occurrences(&app, &host, &sid).await.len(), 4);
    let new_occ = occurrences(&app, &host, &new_sid).await;
    assert_eq!(new_occ.len(), 3);
    assert_eq!(
        new_occ[2]["meeting_date"],
        ymd(start
            .saturating_add(Duration::weeks(4))
            .saturating_add(Duration::days(2)))
    );
    // The old later occurrences are gone.
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{}", ids[5]),
            &host.token,
        ))
        .await;
    assert_eq!(r.status, 404);

    // Delete this and following from occurrence 1: only the first remains.
    let r = app
        .send(req(
            "DELETE",
            &format!("/api/v1/meetings/{}?apply=following", ids[1]),
            Some(&host.token),
            &[],
            None,
        ))
        .await;
    assert_eq!(r.status, 204, "{:?}", r.json);
    let left = occurrences(&app, &host, &sid).await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["id"], ids[0].as_str());

    // Stop repeating from the new series' first meeting.
    let r = patch(
        &app,
        &host,
        &ids[4],
        "following",
        &json!({ "recurrence": null }),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(occurrences(&app, &host, &new_sid).await.len(), 1);

    // Nothing left to extend.
    assert_eq!(intellipilot_api::calls::extend_series(&app.state).await, 0);
}

#[tokio::test]
async fn a_one_off_meeting_can_become_a_series() {
    require_db!();
    let app = TestApp::spawn().await;
    let host = person(&app, "host@example.com", "host").await;
    let start = today().saturating_add(Duration::days(2));
    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &host.token,
            &json!({ "title": "Once", "meeting_date": ymd(start) }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    assert!(r.json["series_id"].is_null());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let r = patch(
        &app,
        &host,
        &id,
        "this",
        &json!({ "recurrence": { "freq": "monthly", "until": ymd(start.saturating_add(Duration::days(70))) } }),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    let sid = r.json["series_id"].as_str().unwrap().to_owned();
    // Monthly on the same day for ~70 days: 2 or 3 occurrences depending on
    // month lengths, never more.
    let n = occurrences(&app, &host, &sid).await.len();
    assert!((2..=3).contains(&n), "{n}");
}
