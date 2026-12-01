//! Minimal LiveKit server client: access tokens, room-service calls and
//! webhook verification.
//!
//! LiveKit authenticates everything with HS256 JWTs signed by an API key's
//! secret: the join token a browser presents, the bearer token on room
//! service (Twirp) calls, and the `Authorization` header on webhooks it sends
//! us. Only that small surface is needed, so it is built on the HMAC / SHA-2
//! primitives the workspace already uses rather than a full SDK.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use intellipilot_db::calls::CallSettings;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

type HmacSha256 = Hmac<Sha256>;

/// How long a join token is valid for connecting. A connected participant
/// gets refreshed tokens from the server, so this only bounds the window
/// between "join" and "connected".
pub const JOIN_TOKEN_TTL_SECS: i64 = 600;
/// Lifetime of the bearer token on one room-service call.
const SERVICE_TOKEN_TTL_SECS: i64 = 60;
/// Request timeout for room-service calls.
const SERVICE_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors talking to LiveKit.
#[derive(Debug, thiserror::Error)]
pub enum LiveKitError {
    #[error("calls are not configured")]
    NotConfigured,
    #[error("livekit request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("livekit answered {status}: {body}")]
    Status { status: u16, body: String },
    #[error("unexpected livekit response: {0}")]
    Decode(String),
}

/// A configured server: where to reach it and how to sign.
#[derive(Clone)]
pub struct LiveKit {
    /// What browsers connect to (`wss://…`).
    pub server_url: String,
    api_url: String,
    api_key: String,
    api_secret: String,
}

impl std::fmt::Debug for LiveKit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveKit")
            .field("server_url", &self.server_url)
            .field("api_url", &self.api_url)
            .finish_non_exhaustive()
    }
}

/// `wss://host` → `https://host`, `ws://host` → `http://host`; anything else
/// unchanged. Trailing slashes dropped.
#[must_use]
pub fn http_url_of(server_url: &str) -> String {
    let u = server_url.trim().trim_end_matches('/');
    u.strip_prefix("wss://").map_or_else(
        || {
            u.strip_prefix("ws://")
                .map_or_else(|| u.to_owned(), |rest| format!("http://{rest}"))
        },
        |rest| format!("https://{rest}"),
    )
}

impl LiveKit {
    /// The server described by `s`, if calls are usable.
    #[must_use]
    pub fn from_settings(s: &CallSettings) -> Option<Self> {
        s.usable()
            .then(|| Self::new(&s.server_url, &s.api_url, &s.api_key, &s.api_secret))
    }

    /// A server from explicit values (an empty `api_url` is derived from
    /// `server_url`).
    #[must_use]
    pub fn new(server_url: &str, api_url: &str, api_key: &str, api_secret: &str) -> Self {
        let api_url = if api_url.trim().is_empty() {
            http_url_of(server_url)
        } else {
            api_url.trim().trim_end_matches('/').to_owned()
        };
        Self {
            server_url: server_url.trim().trim_end_matches('/').to_owned(),
            api_url,
            api_key: api_key.to_owned(),
            api_secret: api_secret.to_owned(),
        }
    }

    /// Sign `claims` (with `iss`, `nbf` and `exp` added) as an HS256 JWT.
    fn sign(&self, mut claims: serde_json::Map<String, Value>, ttl_secs: i64) -> String {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        claims.insert("iss".into(), json!(self.api_key));
        claims.insert("nbf".into(), json!(now.saturating_sub(5)));
        claims.insert("exp".into(), json!(now.saturating_add(ttl_secs)));
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(Value::Object(claims).to_string());
        let signing_input = format!("{header}.{payload}");
        let sig = hmac_sha256(self.api_secret.as_bytes(), signing_input.as_bytes());
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    /// A token for joining `room` as `identity`.
    #[must_use]
    pub fn join_token(&self, grant: &JoinGrant<'_>) -> String {
        let mut claims = serde_json::Map::new();
        claims.insert("sub".into(), json!(grant.identity));
        claims.insert("jti".into(), json!(grant.identity));
        claims.insert("name".into(), json!(grant.name));
        claims.insert("metadata".into(), json!(grant.metadata));
        if !grant.attributes.is_empty() {
            claims.insert("attributes".into(), json!(grant.attributes));
        }
        claims.insert(
            "video".into(),
            json!({
                "room": grant.room,
                "roomJoin": true,
                "canSubscribe": true,
                "canPublish": grant.can_publish,
                "canPublishData": grant.can_publish,
                // Raising a hand is an attribute the participant sets itself.
                "canUpdateOwnMetadata": true,
                "hidden": grant.hidden,
                "recorder": grant.hidden,
            }),
        );
        self.sign(claims, JOIN_TOKEN_TTL_SECS)
    }

    /// Bearer token for a room-service call on `room` (or any room).
    fn service_token(&self, room: Option<&str>) -> String {
        let mut video = serde_json::Map::new();
        video.insert("roomAdmin".into(), json!(true));
        video.insert("roomCreate".into(), json!(true));
        video.insert("roomList".into(), json!(true));
        video.insert("roomRecord".into(), json!(true));
        if let Some(r) = room {
            video.insert("room".into(), json!(r));
        }
        let mut claims = serde_json::Map::new();
        claims.insert("video".into(), Value::Object(video));
        self.sign(claims, SERVICE_TOKEN_TTL_SECS)
    }

    /// POST a Twirp JSON call to `service`/`method`.
    async fn twirp(
        &self,
        service: &str,
        method: &str,
        room: Option<&str>,
        body: &Value,
    ) -> Result<Value, LiveKitError> {
        let url = format!("{}/twirp/livekit.{service}/{method}", self.api_url);
        let resp = http_client()
            .post(url)
            .bearer_auth(self.service_token(room))
            .timeout(SERVICE_TIMEOUT)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(LiveKitError::Status {
                status: status.as_u16(),
                body: body.chars().take(500).collect(),
            });
        }
        resp.json::<Value>()
            .await
            .map_err(|e| LiveKitError::Decode(e.to_string()))
    }

    async fn room_call(
        &self,
        method: &str,
        room: &str,
        body: &Value,
    ) -> Result<Value, LiveKitError> {
        self.twirp("RoomService", method, Some(room), body).await
    }

    /// Everyone currently in `room` (empty when the room does not exist).
    pub async fn list_participants(
        &self,
        room: &str,
    ) -> Result<Vec<ParticipantInfo>, LiveKitError> {
        match self
            .room_call("ListParticipants", room, &json!({ "room": room }))
            .await
        {
            Ok(v) => {
                let list = v.get("participants").cloned().unwrap_or(Value::Null);
                if list.is_null() {
                    return Ok(Vec::new());
                }
                serde_json::from_value(list).map_err(|e| LiveKitError::Decode(e.to_string()))
            }
            // A room nobody has entered yet is "not found", i.e. empty.
            Err(LiveKitError::Status { status: 404, .. }) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// Mute (server-side) one published track.
    pub async fn mute_track(
        &self,
        room: &str,
        identity: &str,
        track_sid: &str,
    ) -> Result<(), LiveKitError> {
        self.room_call(
            "MutePublishedTrack",
            room,
            &json!({ "room": room, "identity": identity, "track_sid": track_sid, "muted": true }),
        )
        .await
        .map(drop)
    }

    /// Disconnect a participant.
    pub async fn remove_participant(&self, room: &str, identity: &str) -> Result<(), LiveKitError> {
        self.room_call(
            "RemoveParticipant",
            room,
            &json!({ "room": room, "identity": identity }),
        )
        .await
        .map(drop)
    }

    /// Set attributes on a participant (an empty value removes the key).
    pub async fn set_attributes(
        &self,
        room: &str,
        identity: &str,
        attributes: &BTreeMap<&str, &str>,
    ) -> Result<(), LiveKitError> {
        self.room_call(
            "UpdateParticipant",
            room,
            &json!({ "room": room, "identity": identity, "attributes": attributes }),
        )
        .await
        .map(drop)
    }

    /// Send a reliable data message on `topic` to `to` (everyone when empty).
    pub async fn send_data(
        &self,
        room: &str,
        topic: &str,
        payload: &Value,
        to: &[&str],
    ) -> Result<(), LiveKitError> {
        self.room_call(
            "SendData",
            room,
            &json!({
                "room": room,
                "data": STANDARD.encode(payload.to_string()),
                "kind": "RELIABLE",
                "topic": topic,
                "destination_identities": to,
            }),
        )
        .await
        .map(drop)
    }

    /// Close the room for everyone.
    pub async fn delete_room(&self, room: &str) -> Result<(), LiveKitError> {
        match self
            .room_call("DeleteRoom", room, &json!({ "room": room }))
            .await
        {
            Ok(_) | Err(LiveKitError::Status { status: 404, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Start recording `room` with LiveKit Egress: a room composite rendered
    /// by the page at `template_url` (Egress adds `url` and `token`), written
    /// as MP4 to `filepath` on Egress' side. 1080p at 15 fps keeps shared
    /// screens sharp and files small (below ~15 fps the encoder's look-ahead
    /// outgrows Egress' 3 s muxing latency and the recording fails); AAC
    /// audio plays everywhere. Returns the egress id.
    pub async fn start_recording(
        &self,
        room: &str,
        template_url: &str,
        filepath: &str,
    ) -> Result<String, LiveKitError> {
        let info = self
            .twirp(
                "Egress",
                "StartRoomCompositeEgress",
                Some(room),
                &json!({
                    "room_name": room,
                    "layout": "pilot",
                    "custom_base_url": template_url,
                    // No manifest: Pilot keeps its own record of each recording.
                    "file_outputs": [{
                        "file_type": "MP4",
                        "filepath": filepath,
                        "disable_manifest": true,
                    }],
                    "advanced": {
                        "width": 1920,
                        "height": 1080,
                        "framerate": 15,
                        "video_codec": "H264_MAIN",
                        "video_bitrate": 1500,
                        "audio_codec": "AAC",
                        "audio_bitrate": 128,
                    },
                }),
            )
            .await?;
        serde_json::from_value::<EgressInfo>(info)
            .ok()
            .map(|i| i.egress_id)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| LiveKitError::Decode("no egress id".into()))
    }

    /// Stop a recording. Stopping one that already ended is not an error.
    pub async fn stop_egress(&self, egress_id: &str) -> Result<(), LiveKitError> {
        match self
            .twirp(
                "Egress",
                "StopEgress",
                None,
                &json!({ "egress_id": egress_id }),
            )
            .await
        {
            Ok(_)
            | Err(LiveKitError::Status {
                status: 404 | 412, ..
            }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Check the server answers and accepts our credentials.
    pub async fn ping(&self) -> Result<(), LiveKitError> {
        self.twirp("RoomService", "ListRooms", None, &json!({}))
            .await
            .map(drop)
    }

    /// The `Authorization` value LiveKit puts on a webhook carrying `body`.
    /// Pilot only verifies these; signing one is for tests and tooling.
    #[must_use]
    pub fn webhook_token(&self, body: &[u8]) -> String {
        let mut claims = serde_json::Map::new();
        claims.insert(
            "sha256".into(),
            json!(STANDARD.encode(Sha256::digest(body))),
        );
        self.sign(claims, 300)
    }

    /// Verify a webhook: `auth` is the `Authorization` header, a token
    /// signed with our secret whose `sha256` claim is the body's hash.
    #[must_use]
    pub fn verify_webhook(&self, auth: &str, body: &[u8]) -> bool {
        let token = auth.strip_prefix("Bearer ").unwrap_or(auth).trim();
        let Some(claims) = self.verify(token) else {
            return false;
        };
        let want = STANDARD.encode(Sha256::digest(body));
        claims.get("sha256").and_then(Value::as_str) == Some(want.as_str())
    }

    /// Check an HS256 token's signature, issuer and validity window.
    fn verify(&self, token: &str) -> Option<serde_json::Map<String, Value>> {
        let mut parts = token.split('.');
        let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).ok()?).ok()?;
        if header.get("alg").and_then(Value::as_str) != Some("HS256") {
            return None;
        }
        let sig = URL_SAFE_NO_PAD.decode(s).ok()?;
        let mut mac = HmacSha256::new_from_slice(self.api_secret.as_bytes()).ok()?;
        mac.update(format!("{h}.{p}").as_bytes());
        mac.verify_slice(&sig).ok()?;
        let claims: serde_json::Map<String, Value> =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
        if claims.get("iss").and_then(Value::as_str) != Some(self.api_key.as_str()) {
            return None;
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        // A minute of leeway for clock skew between the two servers.
        if claims
            .get("exp")
            .and_then(Value::as_i64)
            .is_some_and(|e| e.saturating_add(60) < now)
            || claims
                .get("nbf")
                .and_then(Value::as_i64)
                .is_some_and(|n| n.saturating_sub(60) > now)
        {
            return None;
        }
        Some(claims)
    }
}

/// One shared HTTP client (connection pool) for every room-service call.
fn http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(reqwest::Client::new)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length; this cannot fail.
    let mut mac = HmacSha256::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// What a join token allows.
#[derive(Debug)]
pub struct JoinGrant<'a> {
    pub room: &'a str,
    pub identity: &'a str,
    pub name: &'a str,
    /// JSON the other participants see (user id, meeting role).
    pub metadata: &'a str,
    pub attributes: BTreeMap<&'a str, &'a str>,
    pub can_publish: bool,
    /// A hidden recorder (egress) rather than a person.
    pub hidden: bool,
}

/// One published track, as LiveKit reports it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TrackInfo {
    #[serde(default)]
    pub sid: String,
    /// `MICROPHONE`, `CAMERA`, `SCREEN_SHARE`, `SCREEN_SHARE_AUDIO`, …
    #[serde(default)]
    pub source: Value,
    #[serde(default)]
    pub muted: bool,
}

impl TrackInfo {
    /// The track source in lower snake case (`microphone`, `screen_share`).
    #[must_use]
    pub fn source_name(&self) -> String {
        match &self.source {
            Value::String(s) => s.to_ascii_lowercase(),
            // Numeric enum: 1 camera, 2 microphone, 3 screen share, 4 its audio.
            Value::Number(n) => match n.as_i64() {
                Some(1) => "camera",
                Some(2) => "microphone",
                Some(3) => "screen_share",
                Some(4) => "screen_share_audio",
                _ => "unknown",
            }
            .to_owned(),
            _ => "unknown".to_owned(),
        }
    }
}

/// One participant, as LiveKit reports it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ParticipantInfo {
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub metadata: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    #[serde(default)]
    pub tracks: Vec<TrackInfo>,
    /// `STANDARD`, `EGRESS`, … (or its number).
    #[serde(default)]
    pub kind: Value,
}

impl ParticipantInfo {
    /// Whether this is a person (not a recorder or other agent).
    #[must_use]
    pub fn is_person(&self) -> bool {
        match &self.kind {
            Value::String(s) => s.eq_ignore_ascii_case("standard"),
            Value::Number(n) => n.as_i64() == Some(0),
            _ => true,
        }
    }
}

/// A webhook event, tolerant of both protobuf JSON spellings.
#[derive(Debug, Clone, Deserialize)]
pub struct WebhookEvent {
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub room: Option<RoomInfo>,
    #[serde(default)]
    pub participant: Option<ParticipantInfo>,
    #[serde(default, alias = "egressInfo")]
    pub egress_info: Option<EgressInfo>,
}

/// An Egress job (recording), as in webhooks and Egress answers.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EgressInfo {
    #[serde(default, alias = "egressId")]
    pub egress_id: String,
    #[serde(default, alias = "roomName")]
    pub room_name: String,
    /// `EGRESS_STARTING` … as a name or as the enum number.
    #[serde(default)]
    pub status: Value,
    #[serde(default)]
    pub error: String,
}

/// Where an Egress job stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressStatus {
    Starting,
    Active,
    Ending,
    Complete,
    /// Failed, aborted or stopped at a limit.
    Failed,
}

impl EgressInfo {
    /// The job's status; unknown values count as starting.
    #[must_use]
    pub fn status(&self) -> EgressStatus {
        let code = match &self.status {
            Value::String(s) => match s.as_str() {
                "EGRESS_ACTIVE" => 1,
                "EGRESS_ENDING" => 2,
                "EGRESS_COMPLETE" => 3,
                "EGRESS_FAILED" | "EGRESS_ABORTED" | "EGRESS_LIMIT_REACHED" => 4,
                _ => 0,
            },
            Value::Number(n) => n.as_i64().unwrap_or(0),
            _ => 0,
        };
        match code {
            1 => EgressStatus::Active,
            2 => EgressStatus::Ending,
            3 => EgressStatus::Complete,
            4..=6 => EgressStatus::Failed,
            _ => EgressStatus::Starting,
        }
    }
}

/// The room a webhook event is about.
#[derive(Debug, Clone, Deserialize)]
pub struct RoomInfo {
    #[serde(default)]
    pub name: String,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn lk() -> LiveKit {
        LiveKit::new(
            "wss://rtc.example.com/",
            "",
            "key1",
            "secret-secret-secret-secret-1234",
        )
    }

    #[test]
    fn api_url_is_derived_from_server_url() {
        assert_eq!(lk().api_url, "https://rtc.example.com");
        assert_eq!(http_url_of("ws://localhost:7880"), "http://localhost:7880");
        let explicit = LiveKit::new("wss://a", "http://livekit:7880/", "k", "s");
        assert_eq!(explicit.api_url, "http://livekit:7880");
    }

    #[test]
    fn join_token_carries_the_grant() {
        let t = lk().join_token(&JoinGrant {
            room: "r1",
            identity: "u1",
            name: "Ann",
            metadata: "{}",
            attributes: BTreeMap::new(),
            can_publish: true,
            hidden: false,
        });
        let claims = lk().verify(&t).unwrap();
        assert_eq!(claims["sub"], "u1");
        assert_eq!(claims["iss"], "key1");
        assert_eq!(claims["video"]["room"], "r1");
        assert_eq!(claims["video"]["roomJoin"], true);
        assert!(claims["video"].get("roomAdmin").is_none());
    }

    #[test]
    fn webhook_signature_is_checked() {
        let body = br#"{"event":"room_started"}"#;
        let mut claims = serde_json::Map::new();
        claims.insert(
            "sha256".into(),
            json!(STANDARD.encode(Sha256::digest(body))),
        );
        let token = lk().sign(claims, 60);
        assert!(lk().verify_webhook(&token, body));
        assert!(!lk().verify_webhook(&token, b"{}"));
        let other = LiveKit::new("wss://x", "", "key1", "another-secret-another-secret-12");
        assert!(!other.verify_webhook(&token, body));
        let wrong_key = LiveKit::new("wss://x", "", "key2", "secret-secret-secret-secret-1234");
        assert!(!wrong_key.verify_webhook(&token, body));
    }

    #[test]
    fn egress_status_parses_names_and_numbers() {
        let info: EgressInfo = serde_json::from_value(json!({
            "egressId": "EG_1", "roomName": "r", "status": "EGRESS_COMPLETE"
        }))
        .unwrap();
        assert_eq!(info.egress_id, "EG_1");
        assert_eq!(info.status(), EgressStatus::Complete);
        let info: EgressInfo =
            serde_json::from_value(json!({ "egress_id": "EG_2", "status": 1 })).unwrap();
        assert_eq!(info.status(), EgressStatus::Active);
        let info: EgressInfo =
            serde_json::from_value(json!({ "status": "EGRESS_ABORTED" })).unwrap();
        assert_eq!(info.status(), EgressStatus::Failed);
        assert_eq!(EgressInfo::default().status(), EgressStatus::Starting);
    }

    #[test]
    fn track_sources_parse_both_spellings() {
        let t: TrackInfo =
            serde_json::from_value(json!({"sid":"TR_1","source":"MICROPHONE"})).unwrap();
        assert_eq!(t.source_name(), "microphone");
        let t: TrackInfo = serde_json::from_value(json!({"sid":"TR_2","source":3})).unwrap();
        assert_eq!(t.source_name(), "screen_share");
    }
}
