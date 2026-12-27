package postgresstore

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"antispambee/internal/detection"
	"antispambee/internal/events"
	"antispambee/internal/moderation"
	"github.com/jackc/pgx/v5"
)

func enqueueReview(ctx context.Context, tx pgx.Tx, event events.TelegramUpdate, outcome moderation.Outcome) error {
	evidence := outcome.Evidence
	if !outcome.QueueReview || !outcome.Decision.NeedsModeratorReview() || evidence == nil || evidence.Target.Kind != moderation.TargetMessage ||
		evidence.Target.ChatID == 0 || evidence.Target.UserID < 0 || evidence.Target.MessageID <= 0 || evidence.Protected {
		return nil
	}
	var superseded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM moderation_evidence e
			JOIN moderation_events me ON me.event_id = e.event_id
			JOIN moderation_event_features f ON f.event_id = e.event_id
			WHERE e.tenant_id = $1 AND e.chat_id = $2 AND e.message_id = $3
			  AND me.bot_id = $4 AND me.telegram_update_id > $5 AND f.update_kind LIKE 'edited_%'
		) OR EXISTS (
			SELECT 1 FROM message_activity a
			JOIN moderation_events me ON me.event_id = a.event_id
			JOIN moderation_event_features f ON f.event_id = a.event_id
			WHERE a.tenant_id = $1 AND a.chat_id = $2 AND a.message_id = $3
			  AND me.bot_id = $4 AND me.telegram_update_id > $5 AND f.update_kind LIKE 'edited_%'
		)`, event.TenantID, evidence.Target.ChatID, evidence.Target.MessageID, event.BotID, event.UpdateID).Scan(&superseded); err != nil {
		return fmt.Errorf("check newer message edit: %w", err)
	}
	if superseded {
		if _, err := tx.Exec(ctx, `INSERT INTO moderation_reviews(event_id,verdict,reviewed_at) VALUES ($1,'SUPERSEDED',now()) ON CONFLICT DO NOTHING`, event.EventID); err != nil {
			return fmt.Errorf("record superseded moderation review: %w", err)
		}
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO moderation_reviews(event_id) VALUES ($1) ON CONFLICT DO NOTHING`, event.EventID); err != nil {
		return fmt.Errorf("record moderation review: %w", err)
	}
	if evidence.Policy.ModeratorChatID <= 0 {
		return nil
	}
	text := formatReviewCardText(*evidence, outcome.Decision.AuthorizationReason, outcome.Signals)
	payload, err := json.Marshal(moderation.CommandReply{ChatID: evidence.Policy.ModeratorChatID, Text: text, ReviewEventID: event.EventID})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO moderation_command_reply_outbox(event_id,tenant_id,ordinal,recipient_chat_id,payload)
		VALUES($1,$2,0,$3,$4) ON CONFLICT (event_id,ordinal) DO NOTHING`, event.EventID, event.TenantID, evidence.Policy.ModeratorChatID, payload); err != nil {
		return fmt.Errorf("queue review notification: %w", err)
	}
	return nil
}

func formatReviewCardText(evidence moderation.Evidence, reason string, signals []detection.Signal) string {
	content := strings.TrimSpace(strings.Join([]string{evidence.Message.Text, evidence.Message.Caption, evidence.Message.OCRText}, "\n"))
	if content == "" {
		content = "Сообщение без текста. Откройте его в группе."
	}
	if runes := []rune(content); len(runes) > 900 {
		content = string(runes[:900]) + "…"
	}
	text := fmt.Sprintf("Сообщение на проверку\nГруппа %d, сообщение %d\n\n%s\n\nПричина: %s", evidence.Target.ChatID, evidence.Target.MessageID, content, reviewReason(reason))
	if evidence.Target.UserID == 0 {
		text += "\nСообщение отправлено от имени канала. Проверьте его в группе."
	}
	if strings.HasPrefix(fmt.Sprint(evidence.Target.ChatID), "-100") {
		text += fmt.Sprintf("\nhttps://t.me/c/%s/%d", strings.TrimPrefix(fmt.Sprint(evidence.Target.ChatID), "-100"), evidence.Target.MessageID)
	}
	for _, signal := range signals {
		if signal.EvidenceExcerpt != "" {
			runes := []rune(signal.EvidenceExcerpt)
			text += "\nФрагмент: " + string(runes[:min(300, len(runes))])
			break
		}
	}
	return text
}

func supersedePendingReviews(ctx context.Context, tx pgx.Tx, event events.TelegramUpdate, target moderation.ActionTarget) error {
	if _, err := tx.Exec(ctx, `UPDATE moderation_reviews r
		SET verdict = 'SUPERSEDED', reviewed_at = now()
		FROM moderation_evidence e
		JOIN moderation_events me ON me.event_id = e.event_id
		WHERE r.event_id = e.event_id
		  AND e.tenant_id = $1 AND e.chat_id = $2 AND e.message_id = $3
		  AND r.verdict IS NULL
		  AND e.event_id <> $4
		  AND me.bot_id = $5
		  AND me.telegram_update_id < $6`,
		event.TenantID, target.ChatID, target.MessageID, event.EventID, event.BotID, event.UpdateID); err != nil {
		return fmt.Errorf("supersede stale moderation reviews: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE moderation_command_reply_outbox o
		SET status = 'CANCELLED', last_error = 'review superseded by message edit',
		    payload = '{}'::jsonb, lease_owner = NULL, lease_until = NULL, updated_at = now()
		FROM moderation_reviews r
		JOIN moderation_evidence e ON e.event_id = r.event_id
		WHERE o.event_id = r.event_id
		  AND e.tenant_id = $1 AND e.chat_id = $2 AND e.message_id = $3
		  AND r.verdict = 'SUPERSEDED'
		  AND o.status IN ('PENDING', 'RETRYABLE')`,
		event.TenantID, target.ChatID, target.MessageID); err != nil {
		return fmt.Errorf("cancel superseded review notifications: %w", err)
	}
	return nil
}

func requeuePendingReviewsForChat(
	ctx context.Context, db queryExecutor,
	tenantID string, chatID, moderatorChatID int64, maxDeliveries int,
) (int, error) {
	if tenantID == "" || chatID == 0 || moderatorChatID <= 0 {
		return 0, nil
	}
	if maxDeliveries == 0 {
		if _, err := db.Exec(ctx, `UPDATE moderation_command_reply_outbox o
			SET status = 'CANCELLED', last_error = 'moderator changed',
			    payload = '{}'::jsonb, lease_owner = NULL, lease_until = NULL, updated_at = now()
			FROM moderation_reviews r
			JOIN moderation_evidence e ON e.event_id = r.event_id
			WHERE o.event_id = r.event_id
			  AND e.tenant_id = $1 AND e.chat_id = $2
			  AND r.verdict IS NULL
			  AND o.status IN ('PENDING', 'RETRYABLE')
			  AND o.recipient_chat_id <> $3`,
			tenantID, chatID, moderatorChatID); err != nil {
			return 0, fmt.Errorf("cancel previous moderator review cards: %w", err)
		}
	}
	query := `SELECT r.event_id::text, e.snapshot, d.authorization_reason,
			COALESCE((SELECT MAX(o.ordinal) FROM moderation_command_reply_outbox o WHERE o.event_id = r.event_id), -1)
		FROM moderation_reviews r
		JOIN moderation_evidence e ON e.event_id = r.event_id
		JOIN moderation_decisions d ON d.event_id = r.event_id
		WHERE e.tenant_id = $1 AND e.chat_id = $2
		  AND e.expires_at > now()
		  AND r.verdict IS NULL
		  AND d.authorization_reason NOT IN ($4, $5)
		  AND NOT EXISTS (
		      SELECT 1 FROM moderation_command_reply_outbox o
		      WHERE o.event_id = r.event_id
		        AND o.recipient_chat_id = $3
		        AND o.status IN ('PENDING', 'CLAIMED', 'RETRYABLE', 'SENT')
		  )`
	args := []any{tenantID, chatID, moderatorChatID, detection.ReasonOpenRouterFailed, moderation.ReasonMediaAnalysisUnavailable}
	if maxDeliveries > 0 {
		query += ` AND EXISTS (
		      SELECT 1 FROM moderation_command_reply_outbox o
		      WHERE o.event_id = r.event_id AND o.recipient_chat_id = $3 AND o.status = 'FAILED'
		  )
		  AND (
		      SELECT count(*) FROM moderation_command_reply_outbox o
		      WHERE o.event_id = r.event_id AND o.recipient_chat_id = $3
		  ) < $6`
		args = append(args, maxDeliveries)
	}
	query += ` ORDER BY e.created_at DESC LIMIT 25`
	rows, err := db.Query(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("list pending review cards for recovery: %w", err)
	}
	type pendingItem struct {
		eventID    string
		snapshot   []byte
		reason     string
		maxOrdinal int
	}
	var items []pendingItem
	for rows.Next() {
		var item pendingItem
		if err := rows.Scan(&item.eventID, &item.snapshot, &item.reason, &item.maxOrdinal); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan pending review card for recovery: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("iterate pending review cards for recovery: %w", err)
	}
	rows.Close()

	queued := 0
	for _, item := range items {
		var evidence moderation.Evidence
		if err := json.Unmarshal(item.snapshot, &evidence); err != nil {
			continue
		}
		if evidence.Protected || evidence.Target.Kind != moderation.TargetMessage || evidence.Target.ChatID == 0 || evidence.Target.MessageID <= 0 {
			continue
		}
		reason := item.reason
		if reason == "" {
			reason = evidence.Decision.AuthorizationReason
		}
		text := formatReviewCardText(evidence, reason, evidence.Signals)
		payload, err := json.Marshal(moderation.CommandReply{
			ChatID:        moderatorChatID,
			Text:          text,
			ReviewEventID: item.eventID,
		})
		if err != nil {
			return queued, err
		}
		tag, err := db.Exec(ctx, `INSERT INTO moderation_command_reply_outbox(event_id,tenant_id,ordinal,recipient_chat_id,payload)
			SELECT $1,$2,$3,$4,$5
			WHERE EXISTS (
				SELECT 1 FROM moderation_reviews r
				WHERE r.event_id = $1 AND r.verdict IS NULL
			)
			  AND NOT EXISTS (
				SELECT 1 FROM moderation_command_reply_outbox o
				WHERE o.event_id = $1 AND o.recipient_chat_id = $4
				  AND o.status IN ('PENDING', 'CLAIMED', 'RETRYABLE', 'SENT')
			)
			ON CONFLICT (event_id,ordinal) DO NOTHING`,
			item.eventID, tenantID, item.maxOrdinal+1, moderatorChatID, payload)
		if err != nil {
			return queued, fmt.Errorf("requeue review card: %w", err)
		}
		if tag.RowsAffected() == 1 {
			queued++
		}
	}
	return queued, nil
}

// RecoverPendingReviewsForChat re-enqueues undelivered pending review cards for
// a specific bound community after live administrator verification.
func (s *Store) RecoverPendingReviewsForChat(ctx context.Context, tenantID string, chatID, moderatorChatID int64) (int, error) {
	if tenantID == "" || chatID == 0 || moderatorChatID <= 0 {
		return 0, nil
	}
	var bound bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM community_policies
		WHERE tenant_id = $1 AND chat_id = $2 AND moderator_chat_id = $3
	)`, tenantID, chatID, moderatorChatID).Scan(&bound); err != nil {
		return 0, fmt.Errorf("verify moderator binding for review recovery: %w", err)
	}
	if !bound {
		return 0, nil
	}
	return requeuePendingReviewsForChat(ctx, s.pool, tenantID, chatID, moderatorChatID, 0)
}

// RecoverFailedReviewsForChat re-enqueues undelivered review cards for a group
// up to maxDeliveries total outbox attempts per review event.
func (s *Store) RecoverFailedReviewsForChat(ctx context.Context, chatID, moderatorChatID int64, maxDeliveries int) (int, error) {
	if chatID == 0 || moderatorChatID <= 0 || maxDeliveries <= 0 {
		return 0, nil
	}
	var tenantID string
	err := s.pool.QueryRow(ctx, `SELECT tenant_id::text FROM community_policies
		WHERE chat_id = $1 AND moderator_chat_id = $2
		ORDER BY updated_at DESC LIMIT 1`, chatID, moderatorChatID).Scan(&tenantID)
	if errorsIsNoRows(err) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("lookup community for review recovery: %w", err)
	}
	return requeuePendingReviewsForChat(ctx, s.pool, tenantID, chatID, moderatorChatID, maxDeliveries)
}

// RecoverFailedReviewsForModerator re-enqueues pending undelivered review cards
// across all communities bound to the moderator when they interact with the bot.
func (s *Store) RecoverFailedReviewsForModerator(ctx context.Context, tenantID string, moderatorChatID int64) (int, error) {
	if tenantID == "" || moderatorChatID <= 0 {
		return 0, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT chat_id FROM community_policies
		WHERE tenant_id = $1 AND moderator_chat_id = $2`, tenantID, moderatorChatID)
	if err != nil {
		return 0, fmt.Errorf("list moderator chats for review recovery: %w", err)
	}
	var chats []int64
	for rows.Next() {
		var chatID int64
		if err := rows.Scan(&chatID); err != nil {
			rows.Close()
			return 0, err
		}
		chats = append(chats, chatID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	total := 0
	for _, chatID := range chats {
		n, err := requeuePendingReviewsForChat(ctx, s.pool, tenantID, chatID, moderatorChatID, 0)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func reviewReason(reason string) string {
	switch reason {
	case moderation.ReasonUnreadableMedia:
		return "не удалось проверить вложение с рекламным призывом"
	case moderation.ReasonUnreadableSticker:
		return "не удалось проверить стикер, посмотрите его в группе"
	case moderation.ReasonLocalOffer:
		return "возможное рекламное предложение в сообщении"
	case moderation.ReasonLocalProfileOffer:
		return "проверьте имя автора, описание профиля и личный канал"
	case moderation.ReasonAdvertisingNotConfirmed:
		return "модели разошлись или подтверждение недоступно"
	case moderation.ReasonRepeatedCampaign:
		return "повторно использован подтверждённый рекламный контакт, ссылка или вложение"
	case moderation.ReasonMessageEvidenceRequired, moderation.ReasonInsufficientEvidence:
		return "не хватает подтверждения для автоматического удаления"
	case moderation.ReasonAutomaticActionsDisabled:
		return "для группы включена ручная модерация"
	default:
		return "бот не смог уверенно принять решение"
	}
}

func (s *Store) PendingReviewForModerator(ctx context.Context, tenant, eventID string, moderatorID int64) (moderation.ReviewCase, bool, error) {
	var review moderation.ReviewCase
	err := s.pool.QueryRow(ctx, `SELECT e.chat_id, e.message_id, (e.snapshot->'Target'->>'UserID')::bigint
		FROM moderation_reviews r JOIN moderation_evidence e USING(event_id)
		JOIN moderation_decisions d USING(event_id)
		JOIN community_policies p ON p.tenant_id=e.tenant_id AND p.chat_id=e.chat_id
		WHERE e.tenant_id=$1 AND e.event_id=$2 AND e.expires_at>now() AND r.verdict IS NULL AND p.moderator_chat_id=$3
		AND d.authorization_reason NOT IN ($4,$5)`, tenant, eventID, moderatorID,
		detection.ReasonOpenRouterFailed, moderation.ReasonMediaAnalysisUnavailable).Scan(&review.Target.ChatID, &review.Target.MessageID, &review.Target.UserID)
	if errorsIsNoRows(err) {
		return moderation.ReviewCase{}, false, nil
	}
	if err != nil {
		return moderation.ReviewCase{}, false, fmt.Errorf("read assigned review: %w", err)
	}
	review.Target.Kind = moderation.TargetMessage
	return review, true, nil
}

func (s *Store) ResolveReview(ctx context.Context, tenant, eventID string, moderatorID int64, spam bool) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	verdict := "KEEP"
	if spam {
		verdict = "SPAM"
	}
	var chatID, messageID, userID int64
	err = tx.QueryRow(ctx, `UPDATE moderation_reviews r SET verdict=$4,reviewer_id=$3,reviewed_at=now()
		FROM moderation_evidence e JOIN moderation_decisions d USING(event_id)
		JOIN community_policies p ON p.tenant_id=e.tenant_id AND p.chat_id=e.chat_id
		WHERE r.event_id=e.event_id AND e.event_id=$2 AND e.tenant_id=$1 AND e.expires_at>now()
		AND p.moderator_chat_id=$3 AND r.verdict IS NULL AND d.authorization_reason NOT IN ($5,$6)
  AND (e.snapshot->'Target'->>'UserID')::bigint > 0
		RETURNING e.chat_id,e.message_id,(e.snapshot->'Target'->>'UserID')::bigint`, tenant, eventID, moderatorID, verdict,
		detection.ReasonOpenRouterFailed, moderation.ReasonMediaAnalysisUnavailable).Scan(&chatID, &messageID, &userID)
	if errorsIsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("resolve moderation review: %w", err)
	}
	if spam {
		// Match only evidence present in the reviewed edit. Older snapshots
		// have no tags and cannot promote unrelated observations. Refreshing
		// observed_at keeps delayed moderator confirmations active for repeats.
		if _, err := tx.Exec(ctx, `UPDATE moderation_campaign_observations o
			SET confirmed_advertising=TRUE, observed_at=now()
			FROM moderation_evidence e
			WHERE e.event_id=$1 AND e.tenant_id=$2 AND o.tenant_id=e.tenant_id
			AND o.chat_id=e.chat_id AND o.message_id=e.message_id AND o.user_id=$3
			AND (e.snapshot->'CampaignTags') ? encode(sha256(convert_to(
				e.event_id::text || ':' || o.kind || ':' || encode(o.fingerprint,'hex'),'UTF8')),'hex')`,
			eventID, tenant, userID); err != nil {
			return false, fmt.Errorf("confirm reviewed campaign: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE moderation_events SET terminal_state='DECIDED_PENDING_ACTION',processed_at=now() WHERE event_id=$1`, eventID); err != nil {
			return false, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO moderation_actions(decision_id,event_id,tenant_id,idempotency_key,action_type,chat_id,user_id,message_id,manual_review)
			SELECT d.decision_id,$1,$2,'review-delete:' || d.event_id::text,'DELETE_MESSAGE',$3,$4,$5,TRUE FROM moderation_decisions d WHERE d.event_id=$1`,
			eventID, tenant, chatID, userID, messageID); err != nil {
			return false, fmt.Errorf("queue review deletion: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}
