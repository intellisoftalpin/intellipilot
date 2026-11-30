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
//! V031 acceptance: meetings outside projects and the cross-project calendar.
//!
//! * `/api/v1/meetings`: create with or without a project, the creator is
//!   host; invitees see, host/co-hosts edit, the host deletes; outsiders get
//!   404; superadmin sees and edits meetings outside projects.
//! * Moving a meeting between projects / out of any, with the link and
//!   membership rules.
//! * Files of a meeting outside any project: upload, signed URL, download.
//! * Search and the user lookup.

mod common;

use common::{TestApp, delete_bearer, get_with_bearer, multipart_upload, post_json_bearer, req};
use serde_json::{Value, json};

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

async fn promote_to_superadmin(app: &TestApp, email: &str) {
    let client = app.db.pool.get().await.unwrap();
    client
        .execute(
            "UPDATE users SET is_superadmin = true WHERE email = $1",
            &[&email],
        )
        .await
        .unwrap();
}

async fn project(app: &TestApp, owner: &Person, name: &str) -> String {
    let r = app
        .send(post_json_bearer(
            "/api/v1/projects",
            &owner.token,
            &json!({ "name": name }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    r.json["id"].as_str().unwrap().to_owned()
}

async fn add_member(app: &TestApp, owner: &Person, pid: &str, who: &Person, role: &str) {
    let r = app
        .send(post_json_bearer(
            &format!("/api/v1/projects/{pid}/members"),
            &owner.token,
            &json!({ "user_id": who.id, "role": role }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
}

async fn patch(
    app: &TestApp,
    who: &Person,
    id: &str,
    etag: &str,
    body: &Value,
) -> common::TestResponse {
    app.send(req(
        "PATCH",
        &format!("/api/v1/meetings/{id}"),
        Some(&who.token),
        &[("if-match", etag)],
        Some(body),
    ))
    .await
}

async fn get(app: &TestApp, who: &Person, uri: &str) -> common::TestResponse {
    app.send(get_with_bearer(uri, &who.token)).await
}

fn ids(v: &Value) -> Vec<String> {
    v["meetings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap().to_owned())
        .collect()
}

const RANGE: &str = "from=2026-12-01&to=2026-12-31";

#[tokio::test]
async fn meeting_without_project_is_for_its_invitees() {
    require_db!();
    let app = TestApp::spawn().await;
    let alice = person(&app, "alice@example.com", "alice").await;
    let bob = person(&app, "bob@example.com", "bob").await;
    let dave = person(&app, "dave@example.com", "dave").await;
    let sa = person(&app, "sa@example.com", "superadmin").await;
    promote_to_superadmin(&app, "sa@example.com").await;

    // Anyone may create one and invite anyone; no shared project needed.
    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &alice.token,
            &json!({
                "project_id": null,
                "title": "Coffee chat",
                "meeting_date": "2026-12-03",
                "start_time": "10:00",
                "participant_ids": [bob.id],
            }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    let id = r.json["id"].as_str().unwrap().to_owned();
    assert!(r.json["project_id"].is_null());
    assert_eq!(r.json["host_id"], alice.id.as_str());
    assert_eq!(r.json["can_modify"], true);
    assert_eq!(r.json["can_delete"], true);
    let parts = r.json["participant_ids"].as_array().unwrap();
    assert!(parts.contains(&json!(alice.id)) && parts.contains(&json!(bob.id)));

    // Issues cannot be linked without a project.
    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &alice.token,
            &json!({
                "title": "Bad", "meeting_date": "2026-12-03",
                "issue_ids": [uuid::Uuid::now_v7()],
            }),
        ))
        .await;
    assert_eq!(r.status, 422, "{:?}", r.json);
    // Nor can a co-host who is not invited.
    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &alice.token,
            &json!({ "title": "Bad", "meeting_date": "2026-12-03", "cohost_ids": [dave.id] }),
        ))
        .await;
    assert_eq!(r.json["code"], "invalid_cohosts", "{:?}", r.json);

    let uri = format!("/api/v1/meetings/{id}");
    // Invitee reads, read-only.
    let r = get(&app, &bob, &uri).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["can_modify"], false);
    let etag = r.header("etag").unwrap().to_owned();
    // Outsider: nothing, not even its existence.
    assert_eq!(get(&app, &dave, &uri).await.status, 404);
    assert_eq!(
        patch(&app, &dave, &id, &etag, &json!({ "title": "x" }))
            .await
            .status,
        404
    );
    // Invitee may not edit.
    assert_eq!(
        patch(&app, &bob, &id, &etag, &json!({ "title": "x" }))
            .await
            .status,
        403
    );

    // The host cannot be uninvited.
    let r = patch(
        &app,
        &alice,
        &id,
        &etag,
        &json!({ "participant_ids": [bob.id] }),
    )
    .await;
    assert_eq!(r.json["code"], "host_required", "{:?}", r.json);
    let r = app
        .send(delete_bearer(
            &format!("/api/v1/meetings/{id}/links/participants/{}", alice.id),
            &alice.token,
        ))
        .await;
    assert_eq!(r.json["code"], "host_required", "{:?}", r.json);

    // Make bob co-host: he edits, but cannot delete.
    let r = patch(&app, &alice, &id, &etag, &json!({ "cohost_ids": [bob.id] })).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["cohost_ids"], json!([bob.id]));
    let etag = r.header("etag").unwrap().to_owned();
    let r = patch(&app, &bob, &id, &etag, &json!({ "title": "Coffee & cake" })).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["can_delete"], false);
    let etag = r.header("etag").unwrap().to_owned();
    assert_eq!(app.send(delete_bearer(&uri, &bob.token)).await.status, 403);
    // Invite dave via the link endpoint: now he sees it.
    let r = app
        .send(req(
            "POST",
            &format!("/api/v1/meetings/{id}/links/participants/{}", dave.id),
            Some(&bob.token),
            &[],
            None,
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(get(&app, &dave, &uri).await.status, 200);

    // Calendar: invited users see it, the default scope is "invited".
    for p in [&alice, &bob, &dave] {
        let r = get(&app, p, &format!("/api/v1/meetings?{RANGE}")).await;
        assert_eq!(r.status, 200, "{:?}", r.json);
        assert_eq!(ids(&r.json), vec![id.clone()]);
        assert!(r.json["meetings"][0]["project_id"].is_null());
    }
    // Superadmin: not invited, but "visible" shows everything, and he may
    // edit and delete a meeting outside any project.
    let r = get(&app, &sa, &format!("/api/v1/meetings?{RANGE}")).await;
    assert!(ids(&r.json).is_empty());
    let r = get(
        &app,
        &sa,
        &format!("/api/v1/meetings?{RANGE}&scope=visible"),
    )
    .await;
    assert_eq!(ids(&r.json), vec![id.clone()]);
    let r = get(&app, &sa, &uri).await;
    assert_eq!(r.json["can_modify"], true);
    assert_eq!(r.json["can_delete"], true);
    let _ = etag;

    // Bad query values.
    let r = get(&app, &alice, &format!("/api/v1/meetings?{RANGE}&scope=all")).await;
    assert_eq!(r.status, 422);
    let r = get(
        &app,
        &alice,
        &format!("/api/v1/meetings?{RANGE}&project_id=x"),
    )
    .await;
    assert_eq!(r.status, 422);

    // The host deletes it.
    assert_eq!(
        app.send(delete_bearer(&uri, &alice.token)).await.status,
        204
    );
    assert_eq!(get(&app, &alice, &uri).await.status, 404);
}

#[tokio::test]
async fn project_meetings_through_the_global_routes() {
    require_db!();
    let app = TestApp::spawn().await;
    let owner = person(&app, "own@example.com", "owner").await;
    let dev = person(&app, "dev@example.com", "dev").await;
    let stake = person(&app, "stk@example.com", "stake").await;
    let outsider = person(&app, "out@example.com", "outsider").await;
    let pid = project(&app, &owner, "Alpha").await;
    add_member(&app, &owner, &pid, &dev, "dev").await;
    add_member(&app, &owner, &pid, &stake, "stakeholder").await;

    // Project meetings need meeting.create there; outsiders get 422.
    let body = json!({ "project_id": pid, "title": "Review", "meeting_date": "2026-12-10" });
    assert_eq!(
        app.send(post_json_bearer("/api/v1/meetings", &outsider.token, &body))
            .await
            .json["code"],
        "invalid_project"
    );
    assert_eq!(
        app.send(post_json_bearer("/api/v1/meetings", &stake.token, &body))
            .await
            .status,
        403
    );
    // Invitees of a project meeting must be members.
    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &owner.token,
            &json!({ "project_id": pid, "title": "Review", "meeting_date": "2026-12-10",
                     "participant_ids": [outsider.id] }),
        ))
        .await;
    assert_eq!(r.json["code"], "invalid_link", "{:?}", r.json);

    let r = app
        .send(post_json_bearer("/api/v1/meetings", &dev.token, &body))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    let id = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(r.json["project_id"], pid.as_str());

    // Same meeting on the project route; dev holds meeting.* via his role.
    let r = get(
        &app,
        &owner,
        &format!("/api/v1/projects/{pid}/meetings/{id}"),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["host_id"], dev.id.as_str());

    // A stakeholder lacks meeting.view — until invited.
    let uri = format!("/api/v1/meetings/{id}");
    assert_eq!(get(&app, &stake, &uri).await.status, 404);
    let r = app
        .send(req(
            "POST",
            &format!("/api/v1/meetings/{id}/links/participants/{}", stake.id),
            Some(&dev.token),
            &[],
            None,
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    let r = get(&app, &stake, &uri).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["can_modify"], false);
    let r = get(
        &app,
        &stake,
        &format!("/api/v1/projects/{pid}/meetings/{id}"),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json);

    // Calendar filters: per project and "no project".
    let mine = get(
        &app,
        &dev,
        &format!("/api/v1/meetings?{RANGE}&project_id={pid}"),
    )
    .await;
    assert_eq!(ids(&mine.json), vec![id.clone()]);
    let none = get(
        &app,
        &dev,
        &format!("/api/v1/meetings?{RANGE}&project_id=none"),
    )
    .await;
    assert!(ids(&none.json).is_empty());
    // The owner is not invited but sees it with scope=visible.
    let r = get(&app, &owner, &format!("/api/v1/meetings?{RANGE}")).await;
    assert!(ids(&r.json).is_empty());
    let r = get(
        &app,
        &owner,
        &format!("/api/v1/meetings?{RANGE}&scope=visible&project_id={pid}"),
    )
    .await;
    assert_eq!(ids(&r.json), vec![id.clone()]);
    // The outsider sees nothing.
    let r = get(
        &app,
        &outsider,
        &format!("/api/v1/meetings?{RANGE}&scope=visible"),
    )
    .await;
    assert!(ids(&r.json).is_empty());
}

#[tokio::test]
async fn moving_meetings_between_projects() {
    require_db!();
    let app = TestApp::spawn().await;
    let owner = person(&app, "mo@example.com", "mover").await;
    let dev = person(&app, "md@example.com", "mdev").await;
    let pa = project(&app, &owner, "Alpha").await;
    let pb = project(&app, &owner, "Beta").await;
    add_member(&app, &owner, &pa, &dev, "dev").await;

    // A project meeting with an issue link and a file.
    let issue = app
        .send(post_json_bearer(
            &format!("/api/v1/projects/{pa}/issues"),
            &owner.token,
            &json!({ "subject": "Linked" }),
        ))
        .await;
    assert_eq!(issue.status, 201, "{:?}", issue.json);
    let issue_id = issue.json["id"].as_str().unwrap().to_owned();
    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &owner.token,
            &json!({ "project_id": pa, "title": "Plan", "meeting_date": "2026-12-15",
                     "participant_ids": [dev.id], "issue_ids": [issue_id] }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    let id = r.json["id"].as_str().unwrap().to_owned();
    let etag = r.header("etag").unwrap().to_owned();
    let up = app
        .send(multipart_upload(
            &format!("/api/v1/meetings/{id}/artifacts?kind=other"),
            &owner.token,
            "notes.txt",
            b"plain notes",
        ))
        .await;
    assert_eq!(up.status, 201, "{:?}", up.json);

    // Into Beta: dev is no member there.
    let r = patch(&app, &owner, &id, &etag, &json!({ "project_id": pb })).await;
    assert_eq!(r.json["code"], "invitees_not_members", "{:?}", r.json);

    // Out of any project: issue links go, invitees stay, the file follows.
    let r = patch(&app, &owner, &id, &etag, &json!({ "project_id": null })).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert!(r.json["project_id"].is_null());
    assert_eq!(r.json["issue_ids"], json!([]));
    assert!(
        r.json["participant_ids"]
            .as_array()
            .unwrap()
            .contains(&json!(dev.id))
    );
    assert!(r.json["artifacts"][0]["project_id"].is_null());
    let etag = r.header("etag").unwrap().to_owned();
    // Gone from Alpha's project routes.
    let r = get(
        &app,
        &owner,
        &format!("/api/v1/projects/{pa}/meetings/{id}"),
    )
    .await;
    assert_eq!(r.status, 404);

    // Into Beta once dev is a member there.
    add_member(&app, &owner, &pb, &dev, "dev").await;
    let r = patch(&app, &owner, &id, &etag, &json!({ "project_id": pb })).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["project_id"], pb.as_str());
    assert_eq!(r.json["artifacts"][0]["project_id"], pb.as_str());
    let r = get(
        &app,
        &owner,
        &format!("/api/v1/projects/{pb}/meetings/{id}"),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
}

#[tokio::test]
async fn files_search_and_user_lookup_without_project() {
    require_db!();
    let app = TestApp::spawn().await;
    let alice = person(&app, "fa@example.com", "falice").await;
    let bob = person(&app, "fb@example.com", "fbobby").await;
    let eve = person(&app, "fe@example.com", "feve").await;

    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &alice.token,
            &json!({ "title": "Zorbulent planning", "meeting_date": "2026-12-20",
                     "participant_ids": [bob.id] }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    let id = r.json["id"].as_str().unwrap().to_owned();

    // Upload, list, sign, download.
    let up = app
        .send(multipart_upload(
            &format!("/api/v1/meetings/{id}/artifacts?kind=summary"),
            &alice.token,
            "summary.md",
            b"# Summary",
        ))
        .await;
    assert_eq!(up.status, 201, "{:?}", up.json);
    assert!(up.json["project_id"].is_null());
    let att = up.json["id"].as_str().unwrap().to_owned();
    let list = get(&app, &bob, &format!("/api/v1/meetings/{id}/artifacts")).await;
    assert_eq!(list.json["artifacts"].as_array().unwrap().len(), 1);
    assert_eq!(
        get(
            &app,
            &eve,
            &format!("/api/v1/meetings/{id}/artifacts/{att}/url")
        )
        .await
        .status,
        404
    );
    let signed = get(
        &app,
        &bob,
        &format!("/api/v1/meetings/{id}/artifacts/{att}/url"),
    )
    .await;
    assert_eq!(signed.status, 200, "{:?}", signed.json);
    let url = signed.json["url"].as_str().unwrap().to_owned();
    let (status, _, bytes) = app.download_bytes(common::get(&url)).await;
    assert_eq!(status, 200);
    assert_eq!(bytes, b"# Summary");
    // A tampered signature is refused.
    let (status, _, _) = app
        .download_bytes(common::get(&url.replace("sig=", "sig=00")))
        .await;
    assert_eq!(status, 403);
    // Bob (invitee) may not delete it; Alice (host) may.
    let del = format!("/api/v1/meetings/{id}/artifacts/{att}");
    assert_eq!(app.send(delete_bearer(&del, &bob.token)).await.status, 403);
    assert_eq!(
        app.send(delete_bearer(&del, &alice.token)).await.status,
        204
    );

    // Search: invitees find it, others don't.
    let hits = |v: &Value| -> usize {
        v["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|h| h["entity_type"] == "meeting")
            .count()
    };
    let r = get(&app, &bob, "/api/v1/search?q=zorbulent").await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(hits(&r.json), 1, "{:?}", r.json);
    let r = get(&app, &eve, "/api/v1/search?q=zorbulent").await;
    assert_eq!(hits(&r.json), 0, "{:?}", r.json);

    // User lookup: by text (active users only, no email), and by ids.
    let r = get(&app, &eve, "/api/v1/users/lookup?q=fbob").await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    let users = r.json["users"].as_array().unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0]["id"], bob.id.as_str());
    assert!(users[0].get("email").is_none());
    let r = get(&app, &eve, "/api/v1/users/lookup?q=").await;
    assert_eq!(r.json["users"], json!([]));
    let r = get(
        &app,
        &eve,
        &format!("/api/v1/users/lookup?ids={},{}", alice.id, bob.id),
    )
    .await;
    assert_eq!(r.json["users"].as_array().unwrap().len(), 2);
    assert_eq!(
        get(&app, &eve, "/api/v1/users/lookup?ids=nope")
            .await
            .status,
        422
    );
    // Signed-in users only.
    let r = app.send(common::get("/api/v1/users/lookup?q=fbob")).await;
    assert_eq!(r.status, 401);
}
