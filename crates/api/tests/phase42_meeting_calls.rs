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
//! V032 acceptance: meeting calls.
//!
//! * Admin settings: superadmin only, the secret is write-only, enabling
//!   needs a complete configuration.
//! * Join: invitees and superadmin get a token for the meeting's room;
//!   others are refused; calls switched off → 409.
//! * Moderation (host, co-hosts, superadmin) reaches LiveKit's room
//!   service; participants cannot moderate; the host cannot be removed by a
//!   co-host.
//! * Chat is stored and relayed; when the call ends it becomes a `chat`
//!   file on the meeting.
//! * Signed webhooks drive the live state and attendance; unsigned ones are
//!   rejected.
//! * Guest codes: visible to moderators only, regenerable.
//!
//! * Recording (V033): moderators start and stop it, `auto_record` starts
//!   it when the call goes live, it stops when the call empties, and the
//!   finished file becomes a `recording` file on the meeting.
//!
//! LiveKit is replaced by a small mock of its room and Egress services that
//! records every call.

mod common;

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{Path, State};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{TestApp, get_with_bearer, post_bearer, post_json_bearer, req};
use intellipilot_api::livekit::LiveKit;
use serde_json::{Value, json};

const PW: &str = "7xK!pq2$mz9Wbe#aQ";
const KEY: &str = "pilot-test-key";
const SECRET: &str = "pilot-test-secret-0123456789abcdef";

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

/// Calls the mock received: `(method, body)`.
type Calls = Arc<Mutex<Vec<(String, Value)>>>;

/// A stand-in for LiveKit's room service. `ListParticipants` answers with
/// `participants`; every call is recorded.
async fn mock_livekit(participants: Value) -> (String, Calls) {
    let calls: Calls = Arc::default();
    let state = (calls.clone(), Arc::new(participants));
    let app = axum::Router::new()
        .route(
            "/twirp/livekit.RoomService/{method}",
            post(
                |State((calls, parts)): State<(Calls, Arc<Value>)>,
                 Path(method): Path<String>,
                 Json(body): Json<Value>| async move {
                    calls.lock().unwrap().push((method.clone(), body));
                    if method == "ListParticipants" {
                        Json(json!({ "participants": *parts }))
                    } else {
                        Json(json!({}))
                    }
                },
            ),
        )
        .route(
            "/twirp/livekit.Egress/{method}",
            post(
                |State((calls, _)): State<(Calls, Arc<Value>)>,
                 Path(method): Path<String>,
                 Json(body): Json<Value>| async move {
                    let id = {
                        let mut calls = calls.lock().unwrap();
                        let id = format!("EG_{}", calls.len());
                        calls.push((method, body));
                        id
                    };
                    Json(json!({ "egress_id": id, "status": "EGRESS_STARTING" }))
                },
            ),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), calls)
}

fn methods(calls: &Calls) -> Vec<String> {
    calls
        .lock()
        .unwrap()
        .iter()
        .map(|(m, _)| m.clone())
        .collect()
}

fn last_call(calls: &Calls, method: &str) -> Value {
    calls
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(m, _)| m == method)
        .map_or_else(|| panic!("no {method} call"), |(_, b)| b.clone())
}

async fn configure_calls(app: &TestApp, sa: &Person, api_url: &str) {
    let r = app
        .send(req(
            "PUT",
            "/api/v1/admin/calls",
            Some(&sa.token),
            &[],
            Some(&json!({
                "enabled": true,
                "server_url": "wss://rtc.example.com",
                "api_url": api_url,
                "api_key": KEY,
                "api_secret": SECRET,
            })),
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
}

/// A meeting outside any project hosted by `host`, inviting `others`, with
/// `cohosts` among them.
async fn meeting(app: &TestApp, host: &Person, others: &[&Person], cohosts: &[&Person]) -> String {
    let ids: Vec<&str> = others.iter().map(|p| p.id.as_str()).collect();
    let co: Vec<&str> = cohosts.iter().map(|p| p.id.as_str()).collect();
    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &host.token,
            &json!({
                "title": "Weekly sync",
                "meeting_date": "2026-12-03",
                "start_time": "10:00",
                "timezone": "Europe/Zurich",
                "participant_ids": ids,
                "cohost_ids": co,
            }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    r.json["id"].as_str().unwrap().to_owned()
}

fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

async fn webhook(app: &TestApp, body: &Value, secret: &str) -> u16 {
    let bytes = body.to_string();
    let token = LiveKit::new("wss://x", "", KEY, secret).webhook_token(bytes.as_bytes());
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/livekit/webhook")
        .header("content-type", "application/webhook+json")
        .header("authorization", token)
        .body(axum::body::Body::from(bytes))
        .unwrap();
    app.send(request).await.status
}

#[tokio::test]
async fn admin_settings_are_superadmin_only_and_hide_the_secret() {
    require_db!();
    let app = TestApp::spawn().await;
    let alice = person(&app, "alice@example.com", "alice").await;
    let sa = person(&app, "sa@example.com", "superadmin").await;
    promote_to_superadmin(&app, "sa@example.com").await;

    let r = app
        .send(get_with_bearer("/api/v1/admin/calls", &alice.token))
        .await;
    assert_eq!(r.status, 403);

    let r = app
        .send(get_with_bearer("/api/v1/admin/calls", &sa.token))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["enabled"], false);
    assert_eq!(r.json["usable"], false);

    // Enabling needs the secret.
    let put = |body: Value| {
        req(
            "PUT",
            "/api/v1/admin/calls",
            Some(&sa.token),
            &[],
            Some(&body),
        )
    };
    let r = app
        .send(put(json!({
            "enabled": true, "server_url": "wss://rtc.example.com", "api_key": KEY
        })))
        .await;
    assert_eq!(r.status, 422, "{:?}", r.json);
    let r = app
        .send(put(json!({
            "enabled": true, "server_url": "ftp://nope", "api_key": KEY, "api_secret": SECRET
        })))
        .await;
    assert_eq!(r.status, 422, "{:?}", r.json);

    let r = app
        .send(put(json!({
            "enabled": true, "server_url": "wss://rtc.example.com", "api_key": KEY,
            "api_secret": SECRET
        })))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["usable"], true);
    assert_eq!(r.json["api_secret_set"], true);
    assert!(!r.json.to_string().contains(SECRET));

    // A blank secret keeps the stored one.
    let r = app
        .send(put(json!({
            "enabled": true, "server_url": "wss://rtc2.example.com", "api_key": KEY,
            "api_secret": ""
        })))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["usable"], true);
    assert_eq!(r.json["server_url"], "wss://rtc2.example.com");

    // Connection test against an unreachable server reports, not fails.
    let r = app
        .send(post_json_bearer(
            "/api/v1/admin/calls/test",
            &sa.token,
            &json!({ "server_url": "ws://127.0.0.1:9", "api_key": KEY }),
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["ok"], false);
    let (url, calls) = mock_livekit(json!([])).await;
    let r = app
        .send(post_json_bearer(
            "/api/v1/admin/calls/test",
            &sa.token,
            &json!({ "server_url": "wss://rtc.example.com", "api_url": url, "api_key": KEY }),
        ))
        .await;
    assert_eq!(r.json["ok"], true, "{:?}", r.json);
    assert_eq!(methods(&calls), ["ListRooms"]);
}

#[tokio::test]
async fn join_is_for_invitees_and_superadmin() {
    require_db!();
    let app = TestApp::spawn().await;
    let host = person(&app, "host@example.com", "host").await;
    let bob = person(&app, "bob@example.com", "bob").await;
    let dave = person(&app, "dave@example.com", "dave").await;
    let sa = person(&app, "sa@example.com", "superadmin").await;
    promote_to_superadmin(&app, "sa@example.com").await;
    let id = meeting(&app, &host, &[&bob], &[]).await;
    let join = |who: &Person| post_bearer(&format!("/api/v1/meetings/{id}/call/join"), &who.token);

    // Calls off: the meeting says so and joining is refused.
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}"),
            &bob.token,
        ))
        .await;
    assert_eq!(r.json["calls_enabled"], false);
    assert_eq!(r.json["can_join"], true);
    assert_eq!(r.json["can_moderate"], false);
    assert!(r.json["guest_code"].is_null());
    let r = app.send(join(&bob)).await;
    assert_eq!(r.status, 409, "{:?}", r.json);
    assert_eq!(r.json["code"], "calls_disabled");

    let (url, _calls) = mock_livekit(json!([])).await;
    configure_calls(&app, &sa, &url).await;

    let r = app.send(join(&bob)).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["server_url"], "wss://rtc.example.com");
    assert_eq!(r.json["role"], "participant");
    assert_eq!(r.json["can_moderate"], false);
    let c = claims_of(r.json["token"].as_str().unwrap());
    assert_eq!(c["sub"], bob.id.as_str());
    assert_eq!(c["iss"], KEY);
    assert_eq!(c["video"]["room"], id.as_str());
    assert_eq!(c["video"]["roomJoin"], true);
    assert!(c["video"].get("roomAdmin").is_none());
    let meta: Value = serde_json::from_str(c["metadata"].as_str().unwrap()).unwrap();
    assert_eq!(meta["role"], "participant");

    let r = app.send(join(&host)).await;
    assert_eq!(r.json["role"], "host");
    assert_eq!(r.json["can_moderate"], true);

    // Superadmin, not invited, joins as moderator.
    let r = app.send(join(&sa)).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["role"], "admin");
    assert_eq!(r.json["can_moderate"], true);

    // An outsider learns nothing.
    assert_eq!(app.send(join(&dave)).await.status, 404);

    // The host sees the guest code; it can be regenerated by him only.
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}"),
            &host.token,
        ))
        .await;
    let code = r.json["guest_code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 12);
    assert_eq!(r.json["guest_mode"], "lobby");
    assert!(
        r.json["starts_at"]
            .as_str()
            .unwrap()
            .starts_with("2026-12-03T09:00:00")
    );
    let regen =
        |who: &Person| post_bearer(&format!("/api/v1/meetings/{id}/guest-code"), &who.token);
    assert_eq!(app.send(regen(&bob)).await.status, 403);
    let r = app.send(regen(&host)).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_ne!(r.json["guest_code"].as_str().unwrap(), code);

    // Guest mode and auto-record are editable meeting fields.
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}"),
            &host.token,
        ))
        .await;
    let etag = r.header("etag").unwrap().to_owned();
    let r = app
        .send(req(
            "PATCH",
            &format!("/api/v1/meetings/{id}"),
            Some(&host.token),
            &[("if-match", &etag)],
            Some(&json!({ "guest_mode": "direct", "auto_record": true })),
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["guest_mode"], "direct");
    assert_eq!(r.json["auto_record"], true);
    let etag = r.header("etag").unwrap().to_owned();
    let r = app
        .send(req(
            "PATCH",
            &format!("/api/v1/meetings/{id}"),
            Some(&host.token),
            &[("if-match", &etag)],
            Some(&json!({ "guest_mode": "open" })),
        ))
        .await;
    assert_eq!(r.json["code"], "invalid_guest_mode", "{:?}", r.json);
}

#[tokio::test]
async fn moderation_goes_through_pilot() {
    require_db!();
    let app = TestApp::spawn().await;
    let host = person(&app, "host@example.com", "host").await;
    let co = person(&app, "co@example.com", "cohost").await;
    let bob = person(&app, "bob@example.com", "bob").await;
    let sa = person(&app, "sa@example.com", "superadmin").await;
    promote_to_superadmin(&app, "sa@example.com").await;
    let id = meeting(&app, &host, &[&co, &bob], &[&co]).await;

    let meta = |uid: &str, role: &str| json!({ "user_id": uid, "role": role }).to_string();
    let participants = json!([
        { "identity": host.id, "name": "Host", "metadata": meta(&host.id, "host"),
          "tracks": [{ "sid": "TR_HOSTMIC", "source": "MICROPHONE", "muted": false }] },
        { "identity": co.id, "name": "Co", "metadata": meta(&co.id, "cohost"), "tracks": [] },
        { "identity": bob.id, "name": "Bob", "metadata": meta(&bob.id, "participant"),
          "attributes": { "hand": "2026-11-30T10:00:00Z" },
          "tracks": [
            { "sid": "TR_BOBMIC", "source": "MICROPHONE", "muted": false },
            { "sid": "TR_BOBCAM", "source": "CAMERA", "muted": false }
          ] },
        { "identity": "EG_rec", "name": "", "kind": "EGRESS", "tracks": [] }
    ]);
    let (url, calls) = mock_livekit(participants).await;
    configure_calls(&app, &sa, &url).await;
    let moderate = |who: &Person, body: Value| {
        post_json_bearer(
            &format!("/api/v1/meetings/{id}/call/moderate"),
            &who.token,
            &body,
        )
    };

    // Call state lists people (not the recorder), with raised hands.
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}/call"),
            &bob.token,
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    let list = r.json["participants"].as_array().unwrap();
    assert_eq!(list.len(), 3);
    let b = list
        .iter()
        .find(|p| p["identity"] == bob.id.as_str())
        .unwrap();
    assert_eq!(b["hand_raised_at"], "2026-11-30T10:00:00Z");
    assert_eq!(r.json["can_moderate"], false);

    // A participant cannot moderate.
    let r = app
        .send(moderate(
            &bob,
            json!({ "action": "mute", "identity": host.id }),
        ))
        .await;
    assert_eq!(r.status, 403);

    // The co-host mutes Bob's microphone, then his camera.
    let r = app
        .send(moderate(
            &co,
            json!({ "action": "mute", "identity": bob.id }),
        ))
        .await;
    assert_eq!(r.status, 204, "{:?}", r.json);
    let m = last_call(&calls, "MutePublishedTrack");
    assert_eq!(m["track_sid"], "TR_BOBMIC");
    assert_eq!(m["room"], id.as_str());
    let r = app
        .send(moderate(
            &co,
            json!({ "action": "mute", "identity": bob.id, "source": "camera" }),
        ))
        .await;
    assert_eq!(r.status, 204);
    assert_eq!(
        last_call(&calls, "MutePublishedTrack")["track_sid"],
        "TR_BOBCAM"
    );

    // Mute all spares the caller: the host's mic is muted by the co-host's
    // mute-all, Bob's too.
    calls.lock().unwrap().clear();
    let r = app
        .send(moderate(&co, json!({ "action": "mute_all" })))
        .await;
    assert_eq!(r.status, 204);
    let muted: Vec<String> = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| m == "MutePublishedTrack")
        .map(|(_, b)| b["track_sid"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(muted, ["TR_HOSTMIC", "TR_BOBMIC"]);

    // Lower a hand, ask to unmute.
    let r = app
        .send(moderate(
            &host,
            json!({ "action": "lower_hand", "identity": bob.id }),
        ))
        .await;
    assert_eq!(r.status, 204);
    assert_eq!(
        last_call(&calls, "UpdateParticipant")["attributes"]["hand"],
        ""
    );
    let r = app
        .send(moderate(
            &host,
            json!({ "action": "ask_unmute", "identity": bob.id }),
        ))
        .await;
    assert_eq!(r.status, 204);
    let d = last_call(&calls, "SendData");
    assert_eq!(d["topic"], "pilot.ask_unmute");
    assert_eq!(d["destination_identities"], json!([bob.id]));

    // The co-host cannot remove the host; the host can remove Bob.
    let r = app
        .send(moderate(
            &co,
            json!({ "action": "remove", "identity": host.id }),
        ))
        .await;
    assert_eq!(r.status, 403);
    let r = app
        .send(moderate(
            &host,
            json!({ "action": "remove", "identity": bob.id }),
        ))
        .await;
    assert_eq!(r.status, 204);
    assert_eq!(
        last_call(&calls, "RemoveParticipant")["identity"],
        bob.id.as_str()
    );

    // Someone not in the call; a missing identity.
    let r = app
        .send(moderate(
            &host,
            json!({ "action": "remove", "identity": "nobody" }),
        ))
        .await;
    assert_eq!(r.status, 404);
    let r = app.send(moderate(&host, json!({ "action": "mute" }))).await;
    assert_eq!(r.status, 422);

    // Superadmin ends the call.
    let r = app.send(moderate(&sa, json!({ "action": "end" }))).await;
    assert_eq!(r.status, 204);
    assert_eq!(last_call(&calls, "DeleteRoom")["room"], id.as_str());
}

#[tokio::test]
async fn chat_webhooks_and_attendance() {
    require_db!();
    let app = TestApp::spawn().await;
    let host = person(&app, "host@example.com", "host").await;
    let bob = person(&app, "bob@example.com", "bob").await;
    let dave = person(&app, "dave@example.com", "dave").await;
    let sa = person(&app, "sa@example.com", "superadmin").await;
    promote_to_superadmin(&app, "sa@example.com").await;
    let id = meeting(&app, &host, &[&bob], &[]).await;
    let (url, calls) = mock_livekit(json!([])).await;
    configure_calls(&app, &sa, &url).await;

    // Webhooks: a bad signature is refused; good ones drive the state.
    let started = json!({ "event": "room_started", "room": { "name": id } });
    assert_eq!(
        webhook(&app, &started, "wrong-secret-wrong-secret-wrong-s").await,
        401
    );
    assert_eq!(webhook(&app, &started, SECRET).await, 200);
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}"),
            &bob.token,
        ))
        .await;
    assert!(r.json["live_since"].is_string(), "{:?}", r.json);
    let meta = json!({ "user_id": bob.id, "role": "participant" }).to_string();
    let joined = json!({
        "event": "participant_joined", "room": { "name": id },
        "participant": { "identity": bob.id, "name": "Bob", "metadata": meta }
    });
    assert_eq!(webhook(&app, &joined, SECRET).await, 200);
    // Rooms that are not meetings are ignored.
    let other = json!({ "event": "room_started", "room": { "name": "lobby-test" } });
    assert_eq!(webhook(&app, &other, SECRET).await, 200);

    // Chat: stored, relayed to the room, listed.
    let chat = format!("/api/v1/meetings/{id}/call/chat");
    let r = app
        .send(post_json_bearer(
            &chat,
            &bob.token,
            &json!({ "text": "  hello all " }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    assert_eq!(r.json["text"], "hello all");
    let d = last_call(&calls, "SendData");
    assert_eq!(d["topic"], "pilot.chat");
    assert_eq!(d["destination_identities"], json!([]));
    let r = app
        .send(post_json_bearer(
            &chat,
            &bob.token,
            &json!({ "text": "   " }),
        ))
        .await;
    assert_eq!(r.status, 422);
    assert_eq!(
        app.send(post_json_bearer(
            &chat,
            &dave.token,
            &json!({ "text": "hi" })
        ))
        .await
        .status,
        404
    );
    let r = app.send(get_with_bearer(&chat, &host.token)).await;
    assert_eq!(r.json["messages"].as_array().unwrap().len(), 1);

    // The call ends: live state cleared, attendance closed, chat saved.
    let left = json!({
        "event": "participant_left", "room": { "name": id },
        "participant": { "identity": bob.id, "name": "Bob", "metadata": meta }
    });
    assert_eq!(webhook(&app, &left, SECRET).await, 200);
    let finished = json!({ "event": "room_finished", "room": { "name": id } });
    assert_eq!(webhook(&app, &finished, SECRET).await, 200);
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}"),
            &bob.token,
        ))
        .await;
    assert!(r.json["live_since"].is_null());
    let files = r.json["artifacts"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(files[0]["kind"], "chat");
    assert!(files[0]["filename"].as_str().unwrap().starts_with("chat-"));
    let r = app.send(get_with_bearer(&chat, &host.token)).await;
    assert!(r.json["messages"].as_array().unwrap().is_empty());

    let client = app.db.pool.get().await.unwrap();
    let rows = client
        .query(
            "SELECT identity, left_at IS NOT NULL AS closed FROM meeting_attendance \
             WHERE meeting_id = $1::text::uuid",
            &[&id],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, String>("identity"), bob.id);
    assert!(rows[0].get::<_, bool>("closed"));
}

#[tokio::test]
async fn guests_join_by_code_through_the_lobby_or_directly() {
    require_db!();
    let app = TestApp::spawn().await;
    let host = person(&app, "host@example.com", "host").await;
    let bob = person(&app, "bob@example.com", "bob").await;
    let sa = person(&app, "sa@example.com", "superadmin").await;
    promote_to_superadmin(&app, "sa@example.com").await;
    let id = meeting(&app, &host, &[&bob], &[]).await;
    let host_meta = json!({ "user_id": host.id, "role": "host" }).to_string();
    let bob_meta = json!({ "user_id": bob.id, "role": "participant" }).to_string();
    let (url, calls) = mock_livekit(json!([
        { "identity": host.id, "name": "Host", "metadata": host_meta, "tracks": [] },
        { "identity": bob.id, "name": "Bob", "metadata": bob_meta, "tracks": [] }
    ]))
    .await;
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}"),
            &host.token,
        ))
        .await;
    let code = r.json["guest_code"].as_str().unwrap().to_owned();
    let anon = |method: &str, uri: &str, body: Option<&Value>| req(method, uri, None, &[], body);

    // Calls off: the page shows the meeting, joining is refused.
    let r = app
        .send(anon("GET", &format!("/api/v1/guest/meetings/{code}"), None))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["title"], "Weekly sync");
    assert_eq!(r.json["calls_enabled"], false);
    let join_body =
        |name: &str| json!({ "code": code.to_uppercase().replace('-', ""), "name": name });
    let r = app
        .send(anon("POST", "/api/v1/guest/join", Some(&join_body("Gina"))))
        .await;
    assert_eq!(r.status, 409, "{:?}", r.json);
    configure_calls(&app, &sa, &url).await;

    // Unknown codes and bad names.
    let r = app
        .send(anon("GET", "/api/v1/guest/meetings/bbb-bbbb-bbb", None))
        .await;
    assert_eq!(r.json["code"], "invalid_code");
    let r = app
        .send(anon("POST", "/api/v1/guest/join", Some(&join_body("   "))))
        .await;
    assert_eq!(r.json["code"], "invalid_name", "{:?}", r.json);

    // Lobby: the guest waits, the host (not Bob) is told.
    let r = app
        .send(anon(
            "POST",
            "/api/v1/guest/join",
            Some(&join_body(" Gina ")),
        ))
        .await;
    assert_eq!(r.status, 202, "{:?}", r.json);
    assert_eq!(r.json["status"], "waiting");
    assert!(r.json["join"].is_null());
    let request = r.json["request_id"].as_str().unwrap().to_owned();
    let ping = last_call(&calls, "SendData");
    assert_eq!(ping["topic"], "pilot.lobby");
    assert_eq!(ping["destination_identities"], json!([host.id]));
    let poll = format!("/api/v1/guest/requests/{request}");
    assert_eq!(
        app.send(anon("GET", &poll, None)).await.json["status"],
        "waiting"
    );

    let lobby = format!("/api/v1/meetings/{id}/call/lobby");
    assert_eq!(
        app.send(get_with_bearer(&lobby, &bob.token)).await.status,
        403
    );
    let r = app.send(get_with_bearer(&lobby, &host.token)).await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["requests"][0]["name"], "Gina");
    let decide = |who: &Person, req_id: &str, admit: bool| {
        post_json_bearer(
            &format!("/api/v1/meetings/{id}/call/lobby/{req_id}"),
            &who.token,
            &json!({ "admit": admit }),
        )
    };
    assert_eq!(app.send(decide(&bob, &request, true)).await.status, 403);
    assert_eq!(app.send(decide(&host, &request, true)).await.status, 204);
    // Decided once only.
    assert_eq!(app.send(decide(&host, &request, false)).await.status, 404);

    let r = app.send(anon("GET", &poll, None)).await;
    assert_eq!(r.json["status"], "admitted", "{:?}", r.json);
    let join = &r.json["join"];
    assert_eq!(join["meeting_id"], id.as_str());
    assert_eq!(join["name"], "Gina");
    let identity = join["identity"].as_str().unwrap().to_owned();
    assert!(identity.starts_with("guest-"));
    let c = claims_of(join["token"].as_str().unwrap());
    assert_eq!(c["video"]["room"], id.as_str());
    let meta: Value = serde_json::from_str(c["metadata"].as_str().unwrap()).unwrap();
    assert_eq!(meta["role"], "guest");
    assert!(meta.get("user_id").is_none());

    // Guest chat with the guest token; a forged token is refused.
    let gt = join["guest_token"].as_str().unwrap().to_owned();
    let chat = format!("/api/v1/guest/chat?guest_token={gt}");
    let r = app
        .send(anon(
            "POST",
            &chat,
            Some(&json!({ "text": "hi, Gina here" })),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    assert_eq!(r.json["name"], "Gina");
    assert_eq!(r.json["identity"], identity.as_str());
    assert!(r.json["user_id"].is_null());
    let r = app.send(anon("GET", &chat, None)).await;
    assert_eq!(r.json["messages"].as_array().unwrap().len(), 1);
    let forged = format!("/api/v1/guest/chat?guest_token={gt}x");
    assert_eq!(app.send(anon("GET", &forged, None)).await.status, 401);

    // A rejected guest learns it.
    let r = app
        .send(anon("POST", "/api/v1/guest/join", Some(&join_body("Rex"))))
        .await;
    let rex = r.json["request_id"].as_str().unwrap().to_owned();
    assert_eq!(app.send(decide(&host, &rex, false)).await.status, 204);
    let r = app
        .send(anon("GET", &format!("/api/v1/guest/requests/{rex}"), None))
        .await;
    assert_eq!(r.json["status"], "rejected");
    assert!(r.json["join"].is_null());
    // Withdrawing a decided request changes nothing.
    let rex_url = format!("/api/v1/guest/requests/{rex}");
    assert_eq!(app.send(anon("DELETE", &rex_url, None)).await.status, 204);
    assert_eq!(
        app.send(anon("GET", &rex_url, None)).await.json["status"],
        "rejected"
    );

    // A waiting guest who gives up leaves the lobby at once.
    let r = app
        .send(anon(
            "POST",
            "/api/v1/guest/join",
            Some(&join_body("Quinn")),
        ))
        .await;
    let quinn = format!(
        "/api/v1/guest/requests/{}",
        r.json["request_id"].as_str().unwrap()
    );
    assert_eq!(app.send(anon("DELETE", &quinn, None)).await.status, 204);
    assert_eq!(app.send(anon("GET", &quinn, None)).await.status, 404);
    assert_eq!(app.send(anon("DELETE", &quinn, None)).await.status, 404);
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}/call/lobby"),
            &host.token,
        ))
        .await;
    assert!(
        r.json["requests"]
            .as_array()
            .unwrap()
            .iter()
            .all(|q| q["name"] != "Quinn"),
        "{:?}",
        r.json
    );

    // Direct mode: in at once.
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}"),
            &host.token,
        ))
        .await;
    let etag = r.header("etag").unwrap().to_owned();
    let r = app
        .send(req(
            "PATCH",
            &format!("/api/v1/meetings/{id}"),
            Some(&host.token),
            &[("if-match", &etag)],
            Some(&json!({ "guest_mode": "direct" })),
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    let r = app
        .send(anon("POST", "/api/v1/guest/join", Some(&join_body("Dora"))))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["status"], "admitted");
    assert!(r.json["join"]["token"].is_string());

    // A regenerated code locks the old link out.
    let r = app
        .send(post_bearer(
            &format!("/api/v1/meetings/{id}/guest-code"),
            &host.token,
        ))
        .await;
    assert_eq!(r.status, 200);
    let r = app
        .send(anon("GET", &format!("/api/v1/guest/meetings/{code}"), None))
        .await;
    assert_eq!(r.status, 404);
}

/// A meeting of `host` inviting `others` that starts `offset_secs` from now
/// (negative = already started), in UTC.
async fn meeting_at(app: &TestApp, host: &Person, others: &[&Person], offset_secs: i64) -> String {
    let at = time::OffsetDateTime::now_utc().saturating_add(time::Duration::seconds(offset_secs));
    let ids: Vec<&str> = others.iter().map(|p| p.id.as_str()).collect();
    let r = app
        .send(post_json_bearer(
            "/api/v1/meetings",
            &host.token,
            &json!({
                "title": "Standup",
                "meeting_date": format!("{:04}-{:02}-{:02}", at.year(), u8::from(at.month()), at.day()),
                "start_time": format!("{:02}:{:02}", at.hour(), at.minute()),
                "timezone": "UTC",
                "participant_ids": ids,
            }),
        ))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    r.json["id"].as_str().unwrap().to_owned()
}

fn next_event(
    rx: &mut tokio::sync::broadcast::Receiver<intellipilot_api::events::ProjectEvent>,
) -> Option<Value> {
    rx.try_recv()
        .ok()
        .map(|e| serde_json::from_str(e.as_str()).unwrap())
}

#[tokio::test]
async fn invitees_are_rung_once_at_the_start() {
    require_db!();
    let app = TestApp::spawn().await;
    let host = person(&app, "host@example.com", "host").await;
    let bob = person(&app, "bob@example.com", "bob").await;
    let dave = person(&app, "dave@example.com", "dave").await;
    let bob_id: uuid::Uuid = bob.id.parse().unwrap();
    let dave_id: uuid::Uuid = dave.id.parse().unwrap();
    let mut bob_rx = app.state.user_events.subscribe(bob_id);
    let mut dave_rx = app.state.user_events.subscribe(dave_id);

    // Due now (started a minute ago), later today, and long past.
    let due = meeting_at(&app, &host, &[&bob], -60).await;
    let later = meeting_at(&app, &host, &[&bob], 3 * 3600).await;
    let _stale = meeting_at(&app, &host, &[&bob], -3 * 3600).await;

    assert_eq!(intellipilot_api::calls::ring_due(&app.state).await, 1);
    let ev = next_event(&mut bob_rx).expect("bob is rung");
    assert_eq!(ev["event"], "meeting.ring");
    assert_eq!(ev["meeting_id"], due.as_str());
    assert_eq!(ev["title"], "Standup");
    assert!(next_event(&mut bob_rx).is_none(), "one ring only");
    assert!(next_event(&mut dave_rx).is_none(), "not invited, not rung");

    // Once only.
    assert_eq!(intellipilot_api::calls::ring_due(&app.state).await, 0);

    // Moving the later meeting to "now" re-arms and rings it.
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{later}"),
            &host.token,
        ))
        .await;
    let etag = r.header("etag").unwrap().to_owned();
    let now = time::OffsetDateTime::now_utc().saturating_sub(time::Duration::seconds(30));
    let r = app
        .send(req(
            "PATCH",
            &format!("/api/v1/meetings/{later}"),
            Some(&host.token),
            &[("if-match", &etag)],
            Some(&json!({
                "meeting_date": format!("{:04}-{:02}-{:02}", now.year(), u8::from(now.month()), now.day()),
                "start_time": format!("{:02}:{:02}", now.hour(), now.minute()),
            })),
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(intellipilot_api::calls::ring_due(&app.state).await, 1);
    assert_eq!(
        next_event(&mut bob_rx).unwrap()["meeting_id"],
        later.as_str()
    );

    // Live / ended reach invitees through the webhook.
    let sa = person(&app, "sa@example.com", "superadmin").await;
    promote_to_superadmin(&app, "sa@example.com").await;
    let (url, _calls) = mock_livekit(json!([])).await;
    configure_calls(&app, &sa, &url).await;
    let started = json!({ "event": "room_started", "room": { "name": due } });
    assert_eq!(webhook(&app, &started, SECRET).await, 200);
    assert_eq!(next_event(&mut bob_rx).unwrap()["event"], "meeting.live");
    // A repeated start announces nothing new.
    assert_eq!(webhook(&app, &started, SECRET).await, 200);
    assert!(next_event(&mut bob_rx).is_none());
    let finished = json!({ "event": "room_finished", "room": { "name": due } });
    assert_eq!(webhook(&app, &finished, SECRET).await, 200);
    assert_eq!(next_event(&mut bob_rx).unwrap()["event"], "meeting.ended");
}

/// Wait (up to ~5 s) for `cond` to hold.
async fn eventually<F, Fut>(mut cond: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..100 {
        if cond().await {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn recordings_start_stop_and_become_meeting_files() {
    require_db!();
    let app = TestApp::spawn().await;
    let host = person(&app, "host@example.com", "host").await;
    let bob = person(&app, "bob@example.com", "bob").await;
    let sa = person(&app, "sa@example.com", "superadmin").await;
    promote_to_superadmin(&app, "sa@example.com").await;
    let id = meeting(&app, &host, &[&bob], &[]).await;
    let (url, calls) = mock_livekit(json!([])).await;
    configure_calls(&app, &sa, &url).await;
    let rec_url = format!("/api/v1/meetings/{id}/call/recording");
    let start = json!({ "action": "start" });

    // Off until a superadmin switches it on.
    let r = app
        .send(post_json_bearer(&rec_url, &host.token, &start))
        .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.json["code"], "recording_unavailable");
    let settings = |on: bool| {
        json!({
            "enabled": true, "server_url": "wss://rtc.example.com", "api_url": url,
            "api_key": KEY, "recording_enabled": on,
        })
    };
    let r = app
        .send(req(
            "PUT",
            "/api/v1/admin/calls",
            Some(&sa.token),
            &[],
            Some(&settings(true)),
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    assert_eq!(r.json["recording_enabled"], true);
    assert_eq!(r.json["recording_folder_configured"], true);

    // Participants cannot record; the host can, once at a time.
    let r = app
        .send(post_json_bearer(&rec_url, &bob.token, &start))
        .await;
    assert_eq!(r.status, 403);
    let r = app
        .send(post_json_bearer(&rec_url, &host.token, &start))
        .await;
    assert_eq!(r.status, 201, "{:?}", r.json);
    assert_eq!(r.json["status"], "starting");
    assert_eq!(r.json["started_by"], host.id.as_str());
    let r2 = app
        .send(post_json_bearer(&rec_url, &host.token, &start))
        .await;
    assert_eq!(r2.json["code"], "recording_running");
    let egress = last_call(&calls, "StartRoomCompositeEgress");
    assert_eq!(egress["room_name"], id.as_str());
    assert_eq!(egress["custom_base_url"], "http://localhost/recording/");
    let path = egress["file_outputs"][0]["filepath"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(egress["file_outputs"][0]["disable_manifest"], true);
    assert_eq!(egress["advanced"]["framerate"], 15);
    assert!(
        std::path::Path::new(&path)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("mp4"))
            && path.contains(&id),
        "{path}"
    );

    // Everyone in the call sees it.
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}/call"),
            &bob.token,
        ))
        .await;
    assert_eq!(r.json["recording_available"], true);
    assert_eq!(r.json["recording"]["status"], "starting");

    // Egress reports progress, then the finished file (written to the
    // shared folder), which becomes a meeting file.
    let info = |status: &str| {
        json!({
            "event": "egress_updated",
            "egressInfo": { "egressId": "EG_0", "roomName": id, "status": status },
        })
    };
    assert_eq!(webhook(&app, &info("EGRESS_ACTIVE"), SECRET).await, 200);
    std::fs::write(&path, b"\x00\x00\x00\x18ftypmp42 fake recording").unwrap();
    let mut ended = info("EGRESS_COMPLETE");
    ended["event"] = json!("egress_ended");
    assert_eq!(webhook(&app, &ended, SECRET).await, 200);
    let detail = format!("/api/v1/meetings/{id}");
    let saved = eventually(|| async {
        let r = app.send(get_with_bearer(&detail, &bob.token)).await;
        r.json["artifacts"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["kind"] == "recording"))
    })
    .await;
    assert!(saved, "the recording never became a meeting file");
    let r = app.send(get_with_bearer(&detail, &bob.token)).await;
    let file = r.json["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "recording")
        .unwrap()
        .clone();
    assert!(file["filename"].as_str().unwrap().starts_with("recording-"));
    assert_eq!(file["content_type"], "video/mp4");
    assert!(!std::path::Path::new(&path).exists(), "the source is moved");
    // A repeated event changes nothing.
    assert_eq!(webhook(&app, &ended, SECRET).await, 200);
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{id}/call"),
            &bob.token,
        ))
        .await;
    assert!(r.json["recording"].is_null(), "{:?}", r.json);
    // Nothing to stop now.
    let stop = json!({ "action": "stop" });
    assert_eq!(
        app.send(post_json_bearer(&rec_url, &host.token, &stop))
            .await
            .status,
        204
    );

    // A meeting that records itself: starts when the call goes live, stops
    // when the last person leaves.
    let auto = meeting(&app, &host, &[&bob], &[]).await;
    let (_, etag) = {
        let r = app
            .send(get_with_bearer(
                &format!("/api/v1/meetings/{auto}"),
                &host.token,
            ))
            .await;
        (r.json.clone(), r.header("etag").unwrap().to_owned())
    };
    let r = app
        .send(req(
            "PATCH",
            &format!("/api/v1/meetings/{auto}"),
            Some(&host.token),
            &[("if-match", &etag)],
            Some(&json!({ "auto_record": true })),
        ))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.json);
    let started = json!({ "event": "room_started", "room": { "name": auto } });
    assert_eq!(webhook(&app, &started, SECRET).await, 200);
    let calls2 = calls.clone();
    let auto2 = auto.clone();
    assert!(
        eventually(|| {
            let calls = calls2.clone();
            let auto = auto2.clone();
            async move {
                calls.lock().unwrap().iter().any(|(m, b)| {
                    m == "StartRoomCompositeEgress" && b["room_name"] == auto.as_str()
                })
            }
        })
        .await,
        "automatic recording did not start"
    );
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{auto}/call"),
            &host.token,
        ))
        .await;
    assert!(r.json["recording"]["started_by"].is_null(), "{:?}", r.json);
    let meta = json!({ "user_id": bob.id, "role": "participant" }).to_string();
    let left = json!({
        "event": "participant_left", "room": { "name": auto },
        "participant": { "identity": bob.id, "name": "Bob", "metadata": meta }
    });
    assert_eq!(webhook(&app, &left, SECRET).await, 200);
    assert!(methods(&calls).contains(&"StopEgress".to_owned()));
    let r = app
        .send(get_with_bearer(
            &format!("/api/v1/meetings/{auto}/call"),
            &host.token,
        ))
        .await;
    assert_eq!(r.json["recording"]["status"], "ending", "{:?}", r.json);

    // Switched off again: no new recordings.
    let r = app
        .send(req(
            "PUT",
            "/api/v1/admin/calls",
            Some(&sa.token),
            &[],
            Some(&settings(false)),
        ))
        .await;
    assert_eq!(r.status, 200);
    let r = app
        .send(post_json_bearer(&rec_url, &host.token, &start))
        .await;
    assert_eq!(r.json["code"], "recording_unavailable");
}
