# Meeting calls — live audio, video and screen sharing

Plan for adding live calls (10–20 participants) to IntelliPilot's existing
project meetings. Status: **phase 1 done** (global meetings, meetings without a
project, calendar redesign; 0.8.0); **phases 2 and 3 done** (calls backend
and call UI; 0.8.1); phase 0 folded into them (verified against a real
LiveKit server and in browsers); **phases 4–7 done** (guests, calendar views
and recurrence, ringing, recording with a real LiveKit Egress; 0.8.2).
Phase 8 (hardening) done without a load test: the sizing figures below are
estimates from LiveKit's published numbers, not measured on Pilot.

Also lifts meetings out of projects: a top-level Meetings menu, and meetings
whose project is optional.

Builds on what already exists (V028): project meetings with date / time /
timezone, participants (= invitees), links to issues / epics / customers, a
per-project month calendar, and recordings / transcripts / summaries stored as
meeting artifacts with a player.

## Decisions

| Topic | Decision |
|---|---|
| Media server | **LiveKit**, self-hosted (SFU, Apache-2.0) |
| Platforms (MVP) | **Web first** (the call feature must be complete there). Desktop (macOS, Windows, Linux) optional in the MVP. **Mobile (Android, iOS) in a later phase** — until then mobile users see meetings and the calendar but cannot join calls |
| Call room | **Every meeting has a room** and a guest code (existing meetings are backfilled) |
| Who may join | Invited Pilot users, signed in; hosts; superadmin. External guests only with the meeting's code |
| Guest entry | **Per meeting**: `lobby` (host / co-host admits) or `direct` |
| Host rights | Creator = host; creator names **co-hosts** among invitees; **superadmin** always has host rights |
| Ringing trigger | The meeting's **scheduled start time** (meetings without a start time never ring) |
| Ringing channel | **In-app only** in v1: popup + looping sound while Pilot is open (web; desktop if shipped). No mobile ringing in the MVP |
| Recording content | **Mixed audio of all participants + the shared screen**; when nothing is shared, the company **logo and name**. No camera video |
| Recording start | Automatic when the meeting's `auto_record` is set, or manually by host / co-host during the call |
| Recurring meetings | **In v1** |
| Personal calendar | "My meetings" across all projects, shown in the **viewer's local time** |
| In-call chat | Yes; the chat log is **saved to the meeting** as an artifact when the call ends |
| Navigation | **Meetings** becomes a top-level item in the main navigation; the project rail keeps its **Meetings** tab showing that project's meetings only |
| Project | **Optional.** A meeting may have no project; a project can be selected when creating or later |
| Global Meetings page | Default: meetings **I'm invited to** (all projects + no-project). Filter: "all meetings I can see" and per project |
| No-project meeting visibility | **Invitees** (host, co-hosts, participants) **and superadmin** only |
| No-project meeting creation | **Any signed-in user**; may invite **any active Pilot user** (plus guests via code) |
| Project meeting invitees | Unchanged: **project members only**; outsiders join as guests or use a no-project meeting |

## Architecture

```
Flutter client (web / desktop / mobile)
   │  REST + per-user SSE                    │  WebRTC media
   ▼                                         ▼
Pilot API (Rust) ── signs join tokens ──▶ LiveKit server (SFU, embedded TURN)
   ▲   ▲   LiveKit webhooks (participant joined/left, room ended, egress ended)
   │   └──────────────────────────────── LiveKit Egress (recorder) ── Redis
   └── ingests the finished MP4 as a meeting artifact (existing storage)
```

- **Pilot is the gatekeeper.** LiveKit only accepts short-lived tokens the Pilot
  API signs after checking invitation, guest code or host rights.
- **Moderation is server-side** through LiveKit's RoomService API; clients
  never moderate each other directly.
- **Optional for existing installs.** Calls are enabled only when an admin
  configures LiveKit; without it, meetings behave exactly as today.

## Meetings without a project

Access rules by meeting kind:

| | Project meeting | No-project meeting |
|---|---|---|
| See (details, minutes, files, recording) | Project role with `meeting.view` (unchanged) | Invitees + superadmin |
| Create | `meeting.create` in the project (unchanged) | Any signed-in user |
| Edit | `meeting.modify` (unchanged), plus host / co-hosts | Host / co-hosts + superadmin |
| Delete | `meeting.delete` (unchanged), plus host | Host + superadmin |
| Invitees | Project members | Any active Pilot user |
| Join the call | Invitees, hosts, superadmin; guests by code | Same |
| Link issues / epics / customers | Yes, same project | No (they are project-scoped) |

Rules for changing the project afterwards (confirmed, implemented in phase 1):

- **Attach to a project** — allowed for host / co-hosts with `meeting.create`
  in the target project; rejected with a clear error if any invitee is not a
  member of that project.
- **Detach / move** — allowed for host / co-hosts with `meeting.modify`;
  issue / epic / customer links are removed after a confirmation dialog.

Database consequences: `attachments.project_id` and `search_index.project_id`
are `NOT NULL` today and become nullable for meeting rows only (check
constraint). Search returns a no-project meeting only to its invitees and
superadmin; file downloads check meeting access instead of project access.

## Data model (one additive migration)

- `meetings.project_id` becomes **nullable**; index on `(created_by)` and the
  per-user calendar query served via `meeting_participants (user_id)`.
- `meetings` + `guest_code` (unique, regenerable), `guest_mode`
  (`lobby` | `direct`), `auto_record`, `series_id`, `starts_at` (instant derived
  from date + time + timezone, used by the scheduler), `rung_at`, `live_since`.
  Existing meetings get a guest code.
- `meeting_participants` + `role` (`host` | `cohost` | `participant`).
- `meeting_series` — recurrence rule (daily, weekly on weekdays, every N weeks,
  monthly; until date or count) plus template fields. Occurrences are
  materialized as ordinary meeting rows over a rolling ~12-week horizon. Each
  occurrence keeps its own minutes, files and recording. Edits apply to
  "this occurrence" or "this and following".
- `meeting_attendance` — join / leave times per participant, guests with their
  entered display name.
- `meeting_recordings` — egress id, status, started_by, resulting attachment.

## Backend (Rust)

| Area | Work |
|---|---|
| Join | `POST …/meetings/{id}/join` → invitation / host / superadmin check → LiveKit token; hosts and co-hosts get `roomAdmin` |
| Guests | Public `POST /api/v1/guest/join {code, name}`, rate-limited per IP. `direct` → token. `lobby` → pending request pushed live to hosts; token only after admit. Guests can never record or moderate, and are never in the room before admission |
| Moderation | Mute one / mute all, ask to unmute, remove, lower hand, promote / demote co-host, end for all |
| Live events | New per-user SSE stream `/api/v1/me/events` (the current stream is per project): `meeting.ring`, `meeting.live`, `meeting.ended`, `lobby.request` |
| Scheduler | Background task (~20 s tick): rings invitees whose occurrence reached `starts_at` (once, via `rung_at`); extends recurring series as the horizon moves |
| Webhooks | `POST /api/v1/livekit/webhook` (signature-verified): live / ended state, attendance, recording ingest as artifact kind `recording` |
| Recording | Auto-start on first join when `auto_record`, or manual by host / co-host; auto-stop when the room empties |
| Global meetings API | Project-independent routes `/api/v1/meetings` (list with `from`, `to`, `scope=invited\|visible`, `project_id`; create with optional `project_id`) and `/api/v1/meetings/{id}/…` (get, update, delete, links, artifacts, join). Access resolved per meeting by the table above. The existing `/projects/{id}/meetings` routes stay for the project tab |
| Admin | Instance settings: LiveKit URL, API key / secret, recording quality; "test connection" |

## Recording layout

A small Pilot-served template page, rendered by LiveKit Egress
(RoomComposite with a custom layout): all audio mixed; the active screen share
full-frame, otherwise the logo and company name from the branding settings.
No camera tracks are decoded, so it is far lighter than a grid recording.
Output MP4 at 1080p, low frame rate (15 fps; lower makes Egress fail) to keep text sharp and files
small; plays in the existing recording player. A visible "recording" indicator
is shown to everyone in the call.

## Client (Flutter, `livekit_client`)

- **Call screen** — paged camera grid with active-speaker highlight; screen
  share as a large stage with **full-screen** (browser Fullscreen API; desktop
  window full screen when desktop ships). On platforms without call support
  yet (mobile) the Join button explains that calls are available on web.
- **Controls** — mic and camera on / off, share screen, raise / lower hand
  (ordered queue), chat, device selection (mic / camera / speaker), leave;
  hosts additionally: end for all, start / stop recording.
- **Participants panel** — mute state, raised hands; host actions: mute,
  mute all, ask to unmute, remove, make co-host, admit / reject lobby guests.
- **Ringing** — popup with meeting title and Join / Dismiss, looping ringtone
  until joined, dismissed or ~60 s; desktop: window brought to front plus OS
  notification; web: browser notification.
- **Navigation** — new top-level **Meetings** item next to Dashboard /
  Projects / Milestones / Timesheet, route `/meetings` (and
  `/meetings/{id}` for any meeting, with or without project). The project
  rail keeps **Meetings** (`/projects/{id}/meetings`), project meetings only.
- **Global Meetings page** — month / week (time grid) / agenda views in the
  viewer's local time; default "invited to me", filter "all I can see" and
  per project; project shown as a chip (or "No project"); live badge and Join
  button. The project tab reuses the same views, filtered to the project.
- **Meeting editor** — **project optional** (picker with "No project");
  invitee picker scoped to project members or, without a project, all active
  users; co-hosts, recurrence, auto-record, lobby / direct, guest code
  (copy link, regenerate). Issue / epic / customer links only when a project
  is set.
- **Guest page** — `/join` on the web client: code + name → lobby → call,
  reduced UI, no Pilot login.

## Deployment

- **Add-on compose file** `docker/compose.livekit.yaml`, layered on
  `compose.full.yaml` (or `compose.proxied.yaml`):
  `docker compose -f docker/compose.full.yaml -f docker/compose.livekit.yaml --env-file docker/.env up -d`.
  Without it Pilot runs as before and calls stay off.
- **Own hostname** for the media server (`LIVEKIT_DOMAIN`, e.g.
  `rtc.example.com`): nginx-proxy terminates TLS for it on 443 and gets the
  certificate, exactly like Pilot's own domain. Signalling (WebSocket) goes
  through it; Pilot calls the room service internally at
  `http://livekit:7880`.
- **Firewall**: 443/tcp (already open), plus **7882/udp** (media, one
  multiplexed port) and **7881/tcp** (media fallback for networks that block
  UDP). TURN is off by default; networks that allow only 443 need TURN/TLS on
  a separate IP or SNI routing (later, optional).
- **Configuration**: `LIVEKIT_DOMAIN`, `LIVEKIT_API_KEY`, `LIVEKIT_API_SECRET`
  in `docker/.env`; LiveKit reads its whole config from the `LIVEKIT_CONFIG`
  variable built in the compose file (webhooks go to
  `http://api:8080/api/v1/livekit/webhook`). Then **Admin → Calls** in Pilot:
  server URL `wss://$LIVEKIT_DOMAIN`, API URL `http://livekit:7880`, the same
  key and secret, "Test connection", enable.
- **Recording** is a second add-on, `docker/compose.recording.yaml`, layered
  on top of the LiveKit one (`… -f docker/compose.livekit.yaml -f
  docker/compose.recording.yaml …`). It adds LiveKit **Egress** (v1.15.0) and
  **Valkey** (8.1, in memory only), which LiveKit and Egress coordinate
  through (`REDIS_HOST` on the LiveKit server). Egress' headless Chrome opens
  the frontend's `/recording/` page at the public origin, which connects to
  `wss://$LIVEKIT_DOMAIN`, so the host must reach its own domains; set
  `INTELLIPILOT_RECORDING_TEMPLATE_URL` when it cannot. Egress writes MP4
  files into the shared `intellipilot_recordings` volume
  (`INTELLIPILOT_RECORDINGS_DIR=/recordings` in the API); Pilot moves each
  finished file into the meeting's files (kind `recording`). Then **Admin →
  Calls → Recording** on. A host or co-host starts and stops recording in the
  call; meetings with "record automatically" start when the call goes live;
  recording stops when the last person leaves.
- Sizing (20 people, estimated, not load-tested): LiveKit ≈ 2–4 vCPU; each
  active recording ≈ 2 vCPU;
  roughly 0.5–1 GB storage per recorded hour.

## Phases

| # | Phase | Deliverable |
|---|---|---|
| 0 | Spike (days) | LiveKit + Egress in dev compose; Flutter **web** client joins, publishes camera / mic / screen in Chrome, Firefox, Safari, Edge; recording template proven. Quick desktop check (screen share on Linux Wayland, macOS, Windows) to decide whether desktop joins the MVP |
| 1 | Global meetings | Optional project, access rules, `/api/v1/meetings` routes, top-level Meetings menu + page, editor with project picker. Independent of calls — useful on its own |
| 2 | Calls backend foundation | Migration, join tokens, guest codes, webhooks, attendance, admin settings |
| 3 | Call UI | Grid, all controls, screen share + full screen, raise hand, chat (saved to meeting), host moderation, co-hosts |
| 4 | Guests | `/join` page, lobby / direct, admit flow |
| 5 | Calendar + recurrence | Week / agenda views, local time, series, editor changes |
| 6 | Ringing | Per-user SSE, scheduler, popup + sound, desktop / web notifications |
| 7 | Recording | Logo-or-screen template, auto / manual, ingest, indicator |
| 8 | Hardening | 20-participant load test, TURN / firewall docs, OpenAPI, changelog |

Phases 1–8 target **web**; desktop is added within them where phase 0 shows it
works without extra native work.

### Next stage (after the MVP)

| Phase | Deliverable |
|---|---|
| Mobile calls | Android and iOS call support: audio routing, background audio, screen share (Android media projection; iOS Broadcast Upload Extension, extra target and signing) |
| Mobile ringing | Push relay (APNs / FCM) for ringing while the app is closed; CallKit / ConnectionService for a native incoming-call screen |

Each phase ships separately through the normal verify → hand over → finalize
cycle.

## Known limits and risks

- **Remote unmute is impossible** (browser / OS privacy): a host's "unmute" is
  a request the participant accepts. Host mute and mute-all work fully.
- **Screen sharing on desktop** (especially Linux Wayland) in Flutter is
  unproven — checked in phase 0; desktop stays optional for the MVP. iOS
  screen sharing is deferred with mobile.
- **Browser differences** — Safari has the most WebRTC quirks (screen share,
  autoplay, device switching); it is part of the phase 0 browser matrix.
- **Browser autoplay rules** can block the ring sound in a tab the user hasn't
  interacted with; the browser notification still appears.
- **No calls or ringing on mobile in the MVP.** The push relay and mobile
  call support come in the next stage without changing the rest of the design.
- **Guests are anonymous.** A guest removed from the call can ask to join
  again with the same link (in a `direct` meeting they are back at once);
  regenerating the guest code locks the old link out for everyone. The lobby
  lives in the API's memory, so waiting requests are lost on a restart and a
  multi-instance deployment needs sticky routing for `/api/v1/guest/`.
- **Recording runs at the public addresses** by default (see Deployment); a
  host that cannot reach its own domains needs
  `INTELLIPILOT_RECORDING_TEMPLATE_URL`. A recording that Egress could not
  finish is marked `failed` and leaves no meeting file.
