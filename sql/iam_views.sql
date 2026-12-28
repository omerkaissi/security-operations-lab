-- Keep the event IDs and recorded channels available for local review.
-- The report applies the same time bounds to both views.
BEGIN;

DROP VIEW IF EXISTS iam_session_mismatches;
CREATE VIEW iam_session_mismatches AS
SELECT event_id, timestamp, event_source, actor, session
FROM iam_events
WHERE action = 'flag_session_mismatch';

DROP VIEW IF EXISTS iam_access_grants;
CREATE VIEW iam_access_grants AS
SELECT event_id, timestamp, event_source, actor, action, action_target, action_data
FROM iam_events
WHERE action IN ('assign_role', 'assign_group', 'assign_app');

COMMIT;
