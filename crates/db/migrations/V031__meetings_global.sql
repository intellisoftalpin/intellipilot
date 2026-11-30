-- ===========================================================================
-- V031: meetings outside projects, and meeting roles.
--
--   1. `meetings.project_id` becomes optional: a meeting may belong to no
--      project. Its visibility then comes from its invitation list alone.
--   2. `meeting_participants.role` — host, cohost or participant. Exactly one
--      host per meeting; the creator of each existing meeting becomes its
--      host (added as a participant when he was not one).
--   3. `attachments.project_id` and `search_index.project_id` may be NULL,
--      but only for meeting rows, so every other entity keeps its project.
--
-- Additive for existing installs: no data is removed, every existing meeting
-- keeps its project.
-- ===========================================================================

-- --- 1. Optional project ---------------------------------------------------
ALTER TABLE meetings ALTER COLUMN project_id DROP NOT NULL;

COMMENT ON TABLE meetings IS
    'Meetings, optionally of a project. meeting_date/start_time/end_time are '
    'local to timezone; the calendar always shows a meeting on meeting_date.';

-- --- 2. Roles --------------------------------------------------------------
ALTER TABLE meeting_participants
    ADD COLUMN role varchar(16) NOT NULL DEFAULT 'participant',
    ADD CONSTRAINT meeting_participants_role_valid
        CHECK (role IN ('host', 'cohost', 'participant'));

CREATE UNIQUE INDEX meeting_participants_one_host
    ON meeting_participants (meeting_id) WHERE role = 'host';

-- Backfill: each existing meeting's creator becomes its host.
INSERT INTO meeting_participants (meeting_id, user_id, role)
SELECT m.id, m.created_by, 'host'
FROM meetings m
WHERE m.created_by IS NOT NULL
ON CONFLICT (meeting_id, user_id) DO UPDATE SET role = 'host';

-- --- 3. Files and search of project-less meetings --------------------------
ALTER TABLE attachments ALTER COLUMN project_id DROP NOT NULL;
ALTER TABLE attachments ADD CONSTRAINT attachments_project_required
    CHECK (project_id IS NOT NULL OR target_type = 'meeting');

ALTER TABLE search_index ALTER COLUMN project_id DROP NOT NULL;
ALTER TABLE search_index ADD CONSTRAINT search_index_project_required
    CHECK (project_id IS NOT NULL OR entity_type = 'meeting');
