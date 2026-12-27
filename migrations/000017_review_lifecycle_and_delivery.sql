-- +goose Up
ALTER TABLE moderation_reviews DROP CONSTRAINT moderation_reviews_verdict_check;
ALTER TABLE moderation_reviews DROP CONSTRAINT moderation_reviews_check;
ALTER TABLE moderation_reviews ADD CONSTRAINT moderation_reviews_verdict_check
    CHECK (verdict IN ('KEEP', 'SPAM', 'SUPERSEDED'));
ALTER TABLE moderation_reviews ADD CONSTRAINT moderation_reviews_check
    CHECK (
        (verdict IS NULL AND reviewer_id IS NULL AND reviewed_at IS NULL)
        OR (verdict IN ('KEEP', 'SPAM') AND reviewer_id > 0 AND reviewed_at IS NOT NULL)
        OR (verdict = 'SUPERSEDED' AND reviewer_id IS NULL AND reviewed_at IS NOT NULL)
    );

ALTER TABLE moderation_command_reply_outbox DROP CONSTRAINT moderation_command_reply_outbox_status_check;
ALTER TABLE moderation_command_reply_outbox ADD CONSTRAINT moderation_command_reply_outbox_status_check
    CHECK (status IN ('PENDING', 'CLAIMED', 'RETRYABLE', 'SENT', 'FAILED', 'CANCELLED'));
ALTER TABLE moderation_command_reply_outbox ADD COLUMN recipient_chat_id BIGINT NOT NULL DEFAULT 0;
UPDATE moderation_command_reply_outbox
SET recipient_chat_id = (payload->>'chat_id')::bigint
WHERE payload ? 'chat_id' AND (payload->>'chat_id') ~ '^-?[0-9]+$';
UPDATE moderation_command_reply_outbox o
SET recipient_chat_id = (e.snapshot->'Policy'->>'ModeratorChatID')::bigint
FROM moderation_reviews r
JOIN moderation_evidence e ON e.event_id = r.event_id
WHERE o.event_id = r.event_id
  AND o.recipient_chat_id = 0
  AND (e.snapshot->'Policy'->>'ModeratorChatID') ~ '^[1-9][0-9]*$';

CREATE INDEX moderation_evidence_message_idx ON moderation_evidence(tenant_id, chat_id, message_id);
CREATE INDEX message_activity_message_idx ON message_activity(tenant_id, chat_id, message_id);
CREATE INDEX moderation_command_reply_event_status_idx ON moderation_command_reply_outbox(event_id, status);

-- +goose Down
DROP INDEX IF EXISTS moderation_command_reply_event_status_idx;
DROP INDEX IF EXISTS message_activity_message_idx;
DROP INDEX IF EXISTS moderation_evidence_message_idx;
ALTER TABLE moderation_command_reply_outbox DROP COLUMN recipient_chat_id;
UPDATE moderation_command_reply_outbox SET status = 'FAILED' WHERE status = 'CANCELLED';
ALTER TABLE moderation_command_reply_outbox DROP CONSTRAINT moderation_command_reply_outbox_status_check;
ALTER TABLE moderation_command_reply_outbox ADD CONSTRAINT moderation_command_reply_outbox_status_check
    CHECK (status IN ('PENDING', 'CLAIMED', 'RETRYABLE', 'SENT', 'FAILED'));
DELETE FROM moderation_reviews WHERE verdict = 'SUPERSEDED';
ALTER TABLE moderation_reviews DROP CONSTRAINT moderation_reviews_check;
ALTER TABLE moderation_reviews DROP CONSTRAINT moderation_reviews_verdict_check;
ALTER TABLE moderation_reviews ADD CONSTRAINT moderation_reviews_verdict_check
    CHECK (verdict IN ('KEEP', 'SPAM'));
ALTER TABLE moderation_reviews ADD CONSTRAINT moderation_reviews_check
    CHECK (
        (verdict IS NULL AND reviewer_id IS NULL AND reviewed_at IS NULL)
        OR (verdict IS NOT NULL AND reviewer_id > 0 AND reviewed_at IS NOT NULL)
    );
