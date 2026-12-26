package postgresstore

import (
	"context"
	"os"
	"testing"
	"time"

	"antispambee/internal/detection"
	"antispambee/internal/events"
	"antispambee/internal/moderation"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestStoreRecordTerminalIsIdempotent(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect to PostgreSQL: %v", err)
	}
	t.Cleanup(pool.Close)

	if _, err := pool.Exec(ctx, "TRUNCATE moderation_command_reply_outbox, moderation_command_commits, moderation_reviews, moderation_evidence, moderation_notification_outbox, user_reports, moderation_allowlist, community_policies, message_activity, moderation_audit_log, moderation_actions, moderation_decisions, detector_signals, moderation_event_features, moderation_events"); err != nil {
		t.Fatalf("truncate moderation_events: %v", err)
	}

	store, err := New(pool)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}

	event := events.TelegramUpdate{
		SchemaVersion: "1",
		TenantID:      "9d83e552-8910-4c46-b55a-63074078829e",
		EventID:       "82373d0f-5740-5f07-b4e8-02c2f4edd824",
		SourceKey:     "telegram:123456:789",
		BotID:         123456,
		UpdateID:      789,
	}

	score := 0.92
	messageScore := 0.95
	jevScore := 0.97
	jevConfidence := 0.91
	confidence := 0.95
	outcome := moderation.Outcome{
		State: moderation.DecidedPendingAction,
		Input: moderation.InputFeatures{
			UpdateKind:         "message",
			TextLength:         37,
			OCRTextLength:      12,
			HasLink:            true,
			MediaTypes:         []string{"photo"},
			ContentFingerprint: "privacy-safe-fingerprint",
		},
		Decision: moderation.Decision{
			RiskScore:           0.95,
			DecisionConfidence:  0.95,
			EvidenceCoverage:    1,
			RecommendedAction:   moderation.ActionDeleteMessage,
			AuthorizedAction:    moderation.ActionDeleteMessage,
			AuthorizationReason: moderation.ReasonLikelyAdvertising,
		},
		Actions: []moderation.ActionRequest{{
			Type: moderation.ActionDeleteMessage,
			Target: moderation.ActionTarget{
				Kind: moderation.TargetMessage, ChatID: -100777, UserID: 42, MessageID: 91,
			},
			IdempotencyKey: "delete-message:-100777:91:82373d0f-5740-5f07-b4e8-02c2f4edd824",
			Notification: moderation.DeletionNotification{
				ChatID: 9001, AuthorUsername: "spam_account", AuthorUserID: 42,
				Message:   "Подключай VPN со скидкой",
				Reasons:   []string{detection.ReasonCommercialPromotion, detection.ReasonVPNPromotion},
				RiskScore: 0.95,
			},
		}},
		Signals: []detection.Signal{
			{
				SchemaVersion:    "1",
				Detector:         "profile.personal_channel",
				DetectorVersion:  "profile-v3",
				Category:         "spam.profile",
				Status:           detection.StatusAvailable,
				Score:            &score,
				Confidence:       &confidence,
				Severity:         detection.SeverityHigh,
				EvidenceCoverage: 0.75,
				ReasonCodes:      []string{detection.ReasonMassJobOffer, detection.ReasonAdvertisingChannel},
				MatchedRules:     []string{"PROFILE_JOB_01", "PROFILE_JOB_02", "PROFILE_JOB_04"},
				CreatedAt:        time.Date(2026, 9, 15, 19, 0, 0, 0, time.UTC),
			},
			{
				SchemaVersion:    "1",
				Detector:         "message.commercial_promotion",
				DetectorVersion:  "message-ad-v2",
				Category:         "spam.advertising",
				Status:           detection.StatusAvailable,
				Score:            &messageScore,
				Confidence:       &confidence,
				Severity:         detection.SeverityHigh,
				EvidenceCoverage: 1,
				ReasonCodes:      []string{detection.ReasonCommercialPromotion, detection.ReasonVPNPromotion},
				MatchedRules:     []string{"MESSAGE_AD_VPN_01"},
				CreatedAt:        time.Date(2026, 9, 18, 12, 0, 0, 0, time.UTC),
			},
			{
				SchemaVersion:    "1",
				Detector:         "model.jev_advertising",
				DetectorVersion:  "jev-openrouter-v1",
				Category:         "spam.advertising",
				Status:           detection.StatusAvailable,
				Score:            &jevScore,
				Confidence:       &jevConfidence,
				Severity:         detection.SeverityHigh,
				EvidenceCoverage: 1,
				ReasonCodes:      []string{detection.ReasonCommercialPromotion, detection.ReasonGamblingPromotion},
				MatchedRules:     []string{"JEV_CATEGORY_GAMBLING", "JEV_PROHIBITED_AD_01"},
				CreatedAt:        time.Date(2026, 9, 18, 12, 1, 0, 0, time.UTC),
			},
		},
	}
	outcome.Evidence = &moderation.Evidence{Version: moderation.DecisionPolicyVersion, Target: outcome.Actions[0].Target, Message: detection.MessageContent{Text: "Подключай VPN со скидкой"}, Decision: outcome.Decision, Signals: outcome.Signals}
	if err := store.RecordTerminal(ctx, event, outcome); err != nil {
		t.Fatalf("record terminal event: %v", err)
	}
	replayedJevScore := 0.96
	outcome.Signals[2].Score = &replayedJevScore
	if err := store.RecordTerminal(ctx, event, outcome); err != nil {
		t.Fatalf("record replayed terminal event: %v", err)
	}

	var (
		count    int
		tenantID string
		state    string
	)
	if err := pool.QueryRow(ctx, `
		SELECT count(*), min(tenant_id::text), min(terminal_state)
		FROM moderation_events
		WHERE source_key = $1
	`, event.SourceKey).Scan(&count, &tenantID, &state); err != nil {
		t.Fatalf("query recorded event: %v", err)
	}

	if count != 1 {
		t.Fatalf("recorded row count = %d, want 1", count)
	}
	if tenantID != event.TenantID {
		t.Errorf("tenant ID = %q, want %q", tenantID, event.TenantID)
	}
	if state != string(moderation.DecidedPendingAction) {
		t.Errorf("terminal state = %q, want %q", state, moderation.DecidedPendingAction)
	}
	var (
		updateKind    string
		textLength    int
		ocrTextLength int
		hasLink       bool
		mediaTypes    []string
		fingerprint   string
	)
	if err := pool.QueryRow(ctx, `
		SELECT update_kind, text_length, ocr_text_length, has_link, media_types, content_fingerprint
		FROM moderation_event_features WHERE event_id = $1
	`, event.EventID).Scan(&updateKind, &textLength, &ocrTextLength, &hasLink, &mediaTypes, &fingerprint); err != nil {
		t.Fatalf("query moderation event features: %v", err)
	}
	if updateKind != "message" || textLength != 37 || ocrTextLength != 12 || !hasLink || len(mediaTypes) != 1 || mediaTypes[0] != "photo" || fingerprint != "privacy-safe-fingerprint" {
		t.Fatalf("stored input features = %q/%d/%d/%v/%v/%q", updateKind, textLength, ocrTextLength, hasLink, mediaTypes, fingerprint)
	}

	var (
		signalCount int
		status      string
		storedScore float64
		reasons     []string
	)
	if err := pool.QueryRow(ctx, `
		SELECT count(*) OVER (), status, score, reason_codes
		FROM detector_signals
		WHERE event_id = $1 AND detector = 'message.commercial_promotion'
		LIMIT 1
	`, event.EventID).Scan(&signalCount, &status, &storedScore, &reasons); err != nil {
		t.Fatalf("query detector signal: %v", err)
	}
	if signalCount != 1 || status != string(detection.StatusAvailable) || storedScore != messageScore {
		t.Errorf("signal count = %d, status = %q, score = %v", signalCount, status, storedScore)
	}
	if len(reasons) != 2 {
		t.Errorf("reason codes = %v", reasons)
	}
	var totalSignals int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM detector_signals WHERE event_id = $1
	`, event.EventID).Scan(&totalSignals); err != nil {
		t.Fatalf("count detector signals: %v", err)
	}
	if totalSignals != 3 {
		t.Errorf("total detector signals = %d, want 3", totalSignals)
	}
	var storedJevScore float64
	if err := pool.QueryRow(ctx, `
		SELECT score FROM detector_signals
		WHERE event_id = $1 AND detector = 'model.jev_advertising'
	`, event.EventID).Scan(&storedJevScore); err != nil {
		t.Fatalf("query Jev detector signal: %v", err)
	}
	if storedJevScore != jevScore {
		t.Errorf("stored Jev score = %v, want first result %v", storedJevScore, jevScore)
	}
	var actionCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM moderation_actions WHERE event_id = $1`, event.EventID).Scan(&actionCount); err != nil {
		t.Fatalf("count moderation actions: %v", err)
	}
	if actionCount != 1 {
		t.Errorf("action count = %d, want 1", actionCount)
	}

	claimed, found, err := store.ClaimAction(ctx, "worker-1", 30*time.Second)
	if err != nil || !found {
		t.Fatalf("ClaimAction() = %#v, %v, %v", claimed, found, err)
	}
	if claimed.Type != moderation.ActionDeleteMessage || claimed.AttemptCount != 1 {
		t.Fatalf("claimed action = %#v", claimed)
	}
	if claimed.Notification.ChatID != 9001 || claimed.Notification.AuthorUsername != "spam_account" ||
		claimed.Notification.Message != "Подключай VPN со скидкой" || len(claimed.Notification.Reasons) != 2 {
		t.Fatalf("claimed notification = %#v", claimed.Notification)
	}
	if _, found, err := store.ClaimAction(ctx, "worker-2", 30*time.Second); err != nil || found {
		t.Fatalf("second ClaimAction() found/error = %v/%v, want leased action hidden", found, err)
	}
	if err := store.MarkActionRetryable(ctx, claimed, time.Now().Add(-time.Second), "temporary failure"); err != nil {
		t.Fatalf("MarkActionRetryable() error = %v", err)
	}
	claimed, found, err = store.ClaimAction(ctx, "worker-2", 30*time.Second)
	if err != nil || !found || claimed.AttemptCount != 2 {
		t.Fatalf("reclaimed action = %#v, %v, %v", claimed, found, err)
	}
	if err := store.MarkActionSucceeded(ctx, claimed, false); err != nil {
		t.Fatalf("MarkActionSucceeded() error = %v", err)
	}
	var actionStatus, finalEventState string
	if err := pool.QueryRow(ctx, `
		SELECT a.status, e.terminal_state
		FROM moderation_actions a
		JOIN moderation_events e ON e.event_id = a.event_id
		WHERE a.event_id = $1
	`, event.EventID).Scan(&actionStatus, &finalEventState); err != nil {
		t.Fatalf("query completed action: %v", err)
	}
	if actionStatus != "SUCCEEDED" || finalEventState != string(moderation.ProcessedAction) {
		t.Fatalf("action/event status = %q/%q", actionStatus, finalEventState)
	}
	var notificationMessage string
	if err := pool.QueryRow(ctx, `SELECT notification_message FROM moderation_actions WHERE event_id = $1`, event.EventID).Scan(&notificationMessage); err != nil {
		t.Fatalf("query cleared notification: %v", err)
	}
	if notificationMessage != "" {
		t.Fatalf("notification message remains after action completion: %q", notificationMessage)
	}
	assertDurableEvidenceAndOutbox(t, ctx, pool, store, event)
	if err := store.RecordTerminal(ctx, event, outcome); err != nil {
		t.Fatalf("record event replay after completed action: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT terminal_state FROM moderation_events WHERE event_id = $1`, event.EventID).Scan(&finalEventState); err != nil {
		t.Fatal(err)
	}
	if finalEventState != string(moderation.ProcessedAction) {
		t.Fatalf("replayed event state = %q, want completed action preserved", finalEventState)
	}
	outcome.Decision.RiskScore = 1
	outcome.Decision.RecommendedAction = moderation.ActionBanUser
	outcome.Decision.AuthorizedAction = moderation.ActionBanUser
	outcome.Actions[0].Type = moderation.ActionBanUser
	outcome.Actions[0].IdempotencyKey = "ban:-100777:42:82373d0f-5740-5f07-b4e8-02c2f4edd824"
	if err := store.RecordTerminal(ctx, event, outcome); err != nil {
		t.Fatalf("record changed replayed decision: %v", err)
	}
	var storedActionType string
	if err := pool.QueryRow(ctx, `SELECT count(*), min(action_type) FROM moderation_actions WHERE event_id = $1`, event.EventID).Scan(&actionCount, &storedActionType); err != nil {
		t.Fatal(err)
	}
	if actionCount != 1 || storedActionType != string(moderation.ActionDeleteMessage) {
		t.Fatalf("changed replay created action: count/type = %d/%q", actionCount, storedActionType)
	}

	cancelledEvent := event
	cancelledEvent.EventID = "82373d0f-5740-5f07-b4e8-02c2f4edd825"
	cancelledEvent.UpdateID++
	cancelledEvent.SourceKey += ":cancel"
	cancelledOutcome := moderation.Outcome{
		State:    moderation.DecidedPendingAction,
		Input:    outcome.Input,
		Signals:  outcome.Signals,
		Decision: moderation.Decision{RiskScore: .95, DecisionConfidence: .95, EvidenceCoverage: 1, RecommendedAction: moderation.ActionDeleteMessage, AuthorizedAction: moderation.ActionDeleteMessage, AuthorizationReason: moderation.ReasonProfileChannelAdvertising},
		Actions:  []moderation.ActionRequest{{Type: moderation.ActionDeleteMessage, Target: moderation.ActionTarget{Kind: moderation.TargetMessage, ChatID: -100777, UserID: 42, MessageID: 93}, IdempotencyKey: "cancel-profile-action", Notification: moderation.DeletionNotification{ChatID: 9001}}},
	}
	if err := store.RecordTerminal(ctx, cancelledEvent, cancelledOutcome); err != nil {
		t.Fatal(err)
	}
	claimed, found, err = store.ClaimAction(ctx, "worker-cancel", 30*time.Second)
	if err != nil || !found || claimed.AuthorizationReason != moderation.ReasonProfileChannelAdvertising {
		t.Fatalf("claim cancellation: %+v %v %v", claimed, found, err)
	}
	if err := store.MarkActionCancelled(ctx, claimed, "profile-only deletion disabled"); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT a.status,e.terminal_state FROM moderation_actions a JOIN moderation_events e ON e.event_id=a.event_id WHERE a.action_id=$1`, claimed.ActionID).Scan(&actionStatus, &finalEventState); err != nil {
		t.Fatal(err)
	}
	if actionStatus != "CANCELLED" || finalEventState != string(moderation.ProcessedReview) {
		t.Fatalf("cancelled status = %s/%s", actionStatus, finalEventState)
	}
	var outboxCount, auditCount int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM moderation_notification_outbox WHERE action_id=$1),(SELECT count(*) FROM moderation_audit_log WHERE action_id=$1 AND operation='ACTION_CANCELLED')`, claimed.ActionID).Scan(&outboxCount, &auditCount); err != nil {
		t.Fatal(err)
	}
	if outboxCount != 0 || auditCount != 1 {
		t.Fatalf("cancelled outbox/audit = %d/%d", outboxCount, auditCount)
	}
}

func TestStoreObserveMessageCountsDuplicateAndFlood(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, "TRUNCATE message_activity CASCADE"); err != nil {
		t.Fatal(err)
	}
	store, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	target := moderation.ActionTarget{Kind: moderation.TargetMessage, ChatID: -1001, UserID: 42, MessageID: 1}
	content := detection.MessageContent{Text: "одинаковая реклама"}
	ids := []string{
		"00000000-0000-4000-8000-000000000001",
		"00000000-0000-4000-8000-000000000002",
		"00000000-0000-4000-8000-000000000003",
		"00000000-0000-4000-8000-000000000004",
		"00000000-0000-4000-8000-000000000005",
	}
	var stats detection.BehaviorStats
	for index, id := range ids {
		target.MessageID = int64(index + 1)
		stats, err = store.ObserveMessage(ctx, events.TelegramUpdate{
			EventID: id, TenantID: "9d83e552-8910-4c46-b55a-63074078829e",
		}, target, content)
		if err != nil {
			t.Fatal(err)
		}
	}
	if stats.DuplicateCount != 5 || stats.MessagesInWindow != 5 {
		t.Fatalf("behavior stats = %#v", stats)
	}
}

func TestStorePersistsCommunityPolicyAllowlistAndReportIdempotently(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, "TRUNCATE user_reports, moderation_allowlist, community_policies"); err != nil {
		t.Fatal(err)
	}
	store, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	tenantID := "9d83e552-8910-4c46-b55a-63074078829e"
	if err := store.SetCommunityProtection(ctx, tenantID, -1001, "OBSERVE"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetCommunityModerator(ctx, tenantID, -1001, 7); err != nil {
		t.Fatal(err)
	}
	if err := store.SetAllowlisted(ctx, tenantID, -1001, 42, 1, true); err != nil {
		t.Fatal(err)
	}
	policy, err := store.GetCommunityPolicy(ctx, tenantID, -1001, 42)
	if err != nil {
		t.Fatal(err)
	}
	if policy.ProtectionLevel != "OBSERVE" || policy.AutomaticActionsEnabled || policy.AutobanEnabled || !policy.IsAllowlisted || policy.ModeratorChatID != 7 {
		t.Fatalf("policy = %#v", policy)
	}
	senderChatPolicy, err := store.GetCommunityPolicy(ctx, tenantID, -1001, 0)
	if err != nil {
		t.Fatalf("load sender_chat policy: %v", err)
	}
	if senderChatPolicy.ProtectionLevel != "OBSERVE" || senderChatPolicy.AutomaticActionsEnabled || senderChatPolicy.AutobanEnabled || senderChatPolicy.IsAllowlisted {
		t.Fatalf("sender_chat policy = %#v", senderChatPolicy)
	}
	for i := range 2 {
		inserted, err := store.RecordUserReport(ctx, tenantID, -1001, 7, 42, 99)
		if err != nil || inserted != (i == 0) {
			t.Fatalf("report attempt %d inserted=%v err=%v", i, inserted, err)
		}
	}
	var reportCount int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM user_reports").Scan(&reportCount); err != nil {
		t.Fatal(err)
	}
	if reportCount != 1 {
		t.Fatalf("report count = %d", reportCount)
	}
}
