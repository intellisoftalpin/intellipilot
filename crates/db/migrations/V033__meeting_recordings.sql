-- ===========================================================================
-- V033: call recordings (LiveKit Egress).
--
--   1. `call_settings.recording_enabled` — recording is a separate switch:
--      it needs LiveKit Egress next to the server and a folder Egress and
--      Pilot share (INTELLIPILOT_RECORDINGS_DIR).
--   2. `meeting_recordings` — each recording of a call and the meeting file
--      it became.
-- ===========================================================================

ALTER TABLE call_settings
    ADD COLUMN recording_enabled boolean NOT NULL DEFAULT false;

-- --- 2. Recordings ---------------------------------------------------------
CREATE TABLE meeting_recordings (
    id            uuid         PRIMARY KEY DEFAULT uuidv7(),
    meeting_id    uuid         NOT NULL REFERENCES meetings(id) ON DELETE CASCADE,
    -- Set once Egress accepted the request; the row is claimed first so two
    -- moderators pressing record at once start one recording.
    egress_id     varchar(100) UNIQUE,
    -- starting → active → ending → complete | failed
    status        varchar(16)  NOT NULL DEFAULT 'starting',
    -- Who pressed record; null when it started automatically.
    started_by    uuid         REFERENCES users(id) ON DELETE SET NULL,
    started_at    timestamptz  NOT NULL DEFAULT now(),
    ended_at      timestamptz,
    -- The meeting file the recording became.
    attachment_id uuid         REFERENCES attachments(id) ON DELETE SET NULL,
    error         text         NOT NULL DEFAULT '',
    CONSTRAINT meeting_recordings_status_valid
        CHECK (status IN ('starting', 'active', 'ending', 'complete', 'failed'))
);
CREATE INDEX meeting_recordings_meeting_idx ON meeting_recordings (meeting_id, started_at);
-- At most one running recording per meeting.
CREATE UNIQUE INDEX meeting_recordings_one_running ON meeting_recordings (meeting_id)
    WHERE status IN ('starting', 'active', 'ending');

COMMENT ON TABLE meeting_recordings IS
    'Call recordings made by LiveKit Egress; attachment_id is the resulting meeting file.';
