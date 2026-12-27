package postgresstore

import (
	"context"
	"time"

	"antispambee/internal/detection"
	"antispambee/internal/moderation"
)

const MaxAutomaticReviewDeliveries = 3

type OperationsStatus struct {
	ModeratorID     int64
	FailedActions   int
	RetryingActions int
	ModelErrors     int
	FailedReviews   int
	StuckActions    int
	StuckReviews    int
}

func (s *Store) OperationsStatus(ctx context.Context, chatID int64) (OperationsStatus, error) {
	var status OperationsStatus
	err := s.pool.QueryRow(ctx, `SELECT
		COALESCE((SELECT moderator_chat_id FROM community_policies WHERE chat_id=$1 AND moderator_chat_id>0 ORDER BY updated_at DESC LIMIT 1),0),
		(SELECT count(*) FROM moderation_actions WHERE chat_id=$1 AND status='PERMANENT_FAILED' AND updated_at >= now()-interval '5 minutes'),
		(SELECT count(*) FROM moderation_actions WHERE chat_id=$1 AND status='RETRYABLE' AND updated_at >= now()-interval '5 minutes'),
		(SELECT count(*) FROM detector_signals s WHERE s.detector='model.message_advertising'
			AND s.status='ERROR' AND s.created_at>=now()-interval '5 minutes'
			AND (EXISTS (SELECT 1 FROM moderation_evidence e WHERE e.event_id=s.event_id AND e.chat_id=$1)
			  OR EXISTS (SELECT 1 FROM message_activity a WHERE a.event_id=s.event_id AND a.chat_id=$1))),
		(SELECT count(DISTINCT r.event_id)
			FROM moderation_reviews r
			JOIN moderation_evidence e ON e.event_id = r.event_id
			JOIN moderation_decisions d ON d.event_id = r.event_id
			JOIN community_policies p ON p.tenant_id = e.tenant_id AND p.chat_id = e.chat_id AND p.moderator_chat_id > 0
			JOIN moderation_command_reply_outbox o ON o.event_id = r.event_id AND o.recipient_chat_id = p.moderator_chat_id
			WHERE e.chat_id = $1 AND e.expires_at > now() AND r.verdict IS NULL
			  AND d.authorization_reason NOT IN ($2, $3)
			  AND o.status = 'FAILED' AND o.updated_at >= now() - interval '24 hours'
			  AND NOT EXISTS (
				SELECT 1 FROM moderation_command_reply_outbox o2
				WHERE o2.event_id = r.event_id
				  AND o2.recipient_chat_id = p.moderator_chat_id
				  AND o2.status IN ('PENDING', 'CLAIMED', 'RETRYABLE', 'SENT')
			  )
			  AND (
				SELECT count(*) FROM moderation_command_reply_outbox o3
				WHERE o3.event_id = r.event_id
				  AND o3.recipient_chat_id = p.moderator_chat_id
			  ) < $4),
		(SELECT count(*) FROM moderation_actions
			WHERE chat_id=$1
			  AND ((status='PENDING' AND created_at <= now()-interval '2 minutes' AND next_attempt_at <= now()-interval '2 minutes')
			    OR (status='CLAIMED' AND lease_until <= now()-interval '2 minutes'))),
		(SELECT count(*) FROM moderation_command_reply_outbox o
			JOIN moderation_reviews r ON r.event_id = o.event_id
			JOIN moderation_evidence e ON e.event_id = r.event_id
			WHERE e.chat_id=$1 AND r.verdict IS NULL AND e.expires_at > now()
			  AND ((o.status='PENDING' AND o.created_at <= now()-interval '2 minutes' AND o.next_attempt_at <= now()-interval '2 minutes')
			    OR (o.status='CLAIMED' AND o.lease_until <= now()-interval '2 minutes')))`,
		chatID, detection.ReasonOpenRouterFailed, moderation.ReasonMediaAnalysisUnavailable, MaxAutomaticReviewDeliveries).
		Scan(&status.ModeratorID, &status.FailedActions, &status.RetryingActions, &status.ModelErrors, &status.FailedReviews, &status.StuckActions, &status.StuckReviews)
	return status, err
}

func (s *Store) ReserveOperationsAlert(ctx context.Context, chatID int64, kind string, cooldown time.Duration) (time.Time, error) {
	var reservedUntil time.Time
	err := s.pool.QueryRow(ctx, `INSERT INTO moderation_operation_alerts (chat_id, kind, next_available_at)
		VALUES ($1, $2, now()+$3*interval '1 second')
		ON CONFLICT (chat_id, kind) DO UPDATE SET next_available_at=EXCLUDED.next_available_at
		WHERE moderation_operation_alerts.next_available_at<=now()
		RETURNING next_available_at`, chatID, kind, cooldown.Seconds()).Scan(&reservedUntil)
	if errorsIsNoRows(err) {
		return time.Time{}, nil
	}
	return reservedUntil, err
}

func (s *Store) RescheduleOperationsAlert(ctx context.Context, chatID int64, kind string, reservedUntil time.Time, delay time.Duration) error {
	_, err := s.pool.Exec(ctx, `UPDATE moderation_operation_alerts SET next_available_at=now()+$4*interval '1 second'
		WHERE chat_id=$1 AND kind=$2 AND next_available_at=$3`, chatID, kind, reservedUntil, delay.Seconds())
	return err
}
