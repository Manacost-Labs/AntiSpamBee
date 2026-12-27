-- +goose Up
CREATE INDEX message_activity_observed_idx ON message_activity(observed_at);

-- +goose Down
DROP INDEX IF EXISTS message_activity_observed_idx;
