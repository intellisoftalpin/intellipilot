-- ===========================================================================
-- V032: live calls in meetings (LiveKit).
--
--   1. `call_settings` — one row: the LiveKit server Pilot signs join tokens
--      for. Calls stay off until a superadmin enables and configures it.
--   2. Every meeting gets a call room (named after the meeting id) and the
--      fields around it: a guest code, how guests enter (`lobby` or
--      `direct`), automatic recording, the scheduled start as an instant
--      (`starts_at`, kept by a trigger), when invitees were rung and since
--      when the call is live.
--   3. `meeting_attendance` — who was in the call, from when to when.
--   4. `meeting_chat_messages` — the in-call chat, saved to the meeting as a
--      `chat` file when the call ends.
--   5. `meeting_series` — recurring meetings. Occurrences are ordinary
--      meetings created ahead over a rolling horizon; they share the
--      series' guest code (the link opens the current or next occurrence).
--
-- Additive for existing installs: existing meetings get a guest code and
-- their start instant; nothing is removed.
-- ===========================================================================

-- --- 1. Settings -----------------------------------------------------------
CREATE TABLE call_settings (
    id          smallint     PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled     boolean      NOT NULL DEFAULT false,
    -- What browsers connect to, e.g. wss://rtc.example.com.
    server_url  text         NOT NULL DEFAULT '',
    -- What Pilot calls for room management, e.g. http://livekit:7880. Empty
    -- means: derive it from server_url (wss → https, ws → http).
    api_url     text         NOT NULL DEFAULT '',
    api_key     varchar(200) NOT NULL DEFAULT '',
    -- Write-only, like ldap_settings.service_bind_password: stored for
    -- signing, never returned by the API.
    api_secret  varchar(500) NOT NULL DEFAULT '',
    updated_at  timestamptz  NOT NULL DEFAULT now(),
    updated_by  uuid         REFERENCES users(id) ON DELETE SET NULL
);
INSERT INTO call_settings (id) VALUES (1);

COMMENT ON TABLE call_settings IS
    'LiveKit server for meeting calls (single row). Calls are off unless enabled.';

-- --- 2. Meeting call fields ------------------------------------------------
ALTER TABLE meetings
    ADD COLUMN guest_code  varchar(12),
    ADD COLUMN guest_mode  varchar(8)  NOT NULL DEFAULT 'lobby',
    ADD COLUMN auto_record boolean     NOT NULL DEFAULT false,
    ADD COLUMN starts_at   timestamptz,
    ADD COLUMN rung_at     timestamptz,
    ADD COLUMN live_since  timestamptz,
    ADD CONSTRAINT meetings_guest_mode_valid CHECK (guest_mode IN ('lobby', 'direct'));

-- Guest codes: `xxx-xxxx-xxx` over 16 consonants (40 bits), from the first
-- hex digits of a random v4 UUID (cryptographically strong). New meetings get
-- one by default; regenerating calls the same function.
CREATE FUNCTION new_guest_code() RETURNS varchar AS $$
    SELECT substr(c, 1, 3) || '-' || substr(c, 4, 4) || '-' || substr(c, 8, 3)
    FROM (SELECT translate(substr(replace(gen_random_uuid()::text, '-', ''), 1, 10),
                           '0123456789abcdef', 'bcdfghjkmnpqrstv') AS c) g
$$ LANGUAGE sql VOLATILE;

UPDATE meetings SET guest_code = new_guest_code();
ALTER TABLE meetings ALTER COLUMN guest_code SET DEFAULT new_guest_code();
ALTER TABLE meetings ALTER COLUMN guest_code SET NOT NULL;
-- Not unique: the occurrences of a recurring series share one code.
CREATE INDEX meetings_guest_code_idx ON meetings (guest_code) WHERE deleted_at IS NULL;

-- The scheduled start as an instant: date + start time read in the meeting's
-- own zone. Null without a start time (such a meeting never rings). A
-- changed start re-arms the ring.
CREATE FUNCTION meetings_set_starts_at() RETURNS trigger AS $$
BEGIN
    IF NEW.start_time IS NULL THEN
        NEW.starts_at := NULL;
    ELSE
        NEW.starts_at := (NEW.meeting_date + NEW.start_time) AT TIME ZONE NEW.timezone;
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.starts_at IS DISTINCT FROM OLD.starts_at THEN
        NEW.rung_at := NULL;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER meetings_starts_at
    BEFORE INSERT OR UPDATE OF meeting_date, start_time, timezone ON meetings
    FOR EACH ROW EXECUTE FUNCTION meetings_set_starts_at();

UPDATE meetings
SET starts_at = (meeting_date + start_time) AT TIME ZONE timezone
WHERE start_time IS NOT NULL;

-- Past meetings never ring retroactively.
UPDATE meetings SET rung_at = now() WHERE starts_at < now();

-- The ringing scheduler's scan: due, not yet rung, not deleted.
CREATE INDEX meetings_ring_due_idx ON meetings (starts_at)
    WHERE rung_at IS NULL AND deleted_at IS NULL AND starts_at IS NOT NULL;

-- --- 3. Attendance ---------------------------------------------------------
CREATE TABLE meeting_attendance (
    id          uuid         PRIMARY KEY DEFAULT uuidv7(),
    meeting_id  uuid         NOT NULL REFERENCES meetings(id) ON DELETE CASCADE,
    -- The Pilot user, or null for a guest (and for a deleted account).
    user_id     uuid         REFERENCES users(id) ON DELETE SET NULL,
    -- The name a guest entered; empty for users.
    guest_name  varchar(100) NOT NULL DEFAULT '',
    -- LiveKit participant identity (user id, or `guest-<uuid>`).
    identity    varchar(100) NOT NULL,
    joined_at   timestamptz  NOT NULL,
    left_at     timestamptz
);
CREATE INDEX meeting_attendance_meeting_idx ON meeting_attendance (meeting_id, joined_at);

COMMENT ON TABLE meeting_attendance IS
    'Call attendance per meeting, one row per join; left_at null while in the call.';

-- --- 4. Chat ---------------------------------------------------------------
CREATE TABLE meeting_chat_messages (
    id          uuid         PRIMARY KEY DEFAULT uuidv7(),
    meeting_id  uuid         NOT NULL REFERENCES meetings(id) ON DELETE CASCADE,
    user_id     uuid         REFERENCES users(id) ON DELETE SET NULL,
    -- Display name at the time of sending (users and guests).
    sender_name varchar(200) NOT NULL,
    identity    varchar(100) NOT NULL,
    body        text         NOT NULL,
    sent_at     timestamptz  NOT NULL DEFAULT now(),
    -- Set once the message went into the meeting's chat file.
    archived_at timestamptz,
    CONSTRAINT meeting_chat_body_len CHECK (length(body) BETWEEN 1 AND 4000)
);
CREATE INDEX meeting_chat_meeting_idx ON meeting_chat_messages (meeting_id, sent_at);

-- Chat logs are meeting files of their own kind.
ALTER TABLE attachments DROP CONSTRAINT attachments_kind_valid;
ALTER TABLE attachments ADD CONSTRAINT attachments_kind_valid CHECK (
    (target_type = 'meeting' AND kind IN ('recording', 'transcript', 'summary', 'chat', 'other'))
    OR (target_type <> 'meeting' AND kind IS NULL)
);

-- --- 5. Recurring meetings -------------------------------------------------
CREATE TABLE meeting_series (
    id                   uuid        PRIMARY KEY DEFAULT uuidv7(),
    freq                 varchar(8)  NOT NULL,
    repeat_every         smallint    NOT NULL DEFAULT 1,
    -- Weekly: ISO weekdays (1 = Monday … 7 = Sunday).
    weekdays             smallint[]  NOT NULL DEFAULT '{}',
    -- Last possible date (inclusive) and/or number of occurrences.
    until_date           date,
    occurrence_count     integer,
    -- The first occurrence's date: the rule is anchored here.
    starts_on            date        NOT NULL,
    -- Occurrences exist up to this date; a background job moves it ahead.
    materialized_through date        NOT NULL,
    created_by           uuid        REFERENCES users(id) ON DELETE SET NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT meeting_series_freq_valid CHECK (freq IN ('daily', 'weekly', 'monthly')),
    CONSTRAINT meeting_series_interval_valid CHECK (repeat_every BETWEEN 1 AND 52),
    CONSTRAINT meeting_series_count_valid
        CHECK (occurrence_count IS NULL OR occurrence_count BETWEEN 1 AND 500)
);

COMMENT ON TABLE meeting_series IS
    'Repeat rule of a recurring meeting; occurrences are meetings with series_id.';

ALTER TABLE meetings
    ADD COLUMN series_id        uuid    REFERENCES meeting_series(id) ON DELETE SET NULL,
    -- 0 = the series' first meeting.
    ADD COLUMN occurrence_index integer;
CREATE INDEX meetings_series_idx ON meetings (series_id, meeting_date)
    WHERE series_id IS NOT NULL AND deleted_at IS NULL;
