package postgresstore

import (
	"context"
	"fmt"
	"testing"
	"time"

	"antispambee/internal/detection"
	"antispambee/internal/moderation"
)

func TestOperationsAlertCooldownSurvivesWorkerRestart(t *testing.T) {
	store, pool := commandTestStore(t)
	ctx := context.Background()
	const group = int64(-100609994)
	const kind = "classification"
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM moderation_operation_alerts WHERE chat_id=$1`, group) })

	// Separate workers can see the same incident at the same time.
	restarted := &Store{pool: pool}
	type reservation struct {
		until time.Time
		err   error
	}
	results := make(chan reservation, 2)
	for _, worker := range []*Store{store, restarted} {
		go func() {
			until, err := worker.ReserveOperationsAlert(ctx, group, kind, 15*time.Minute)
			results <- reservation{until, err}
		}()
	}
	var reserved time.Time
	for range 2 {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		if !result.until.IsZero() {
			if !reserved.IsZero() {
				t.Fatal("both workers reserved the same alert")
			}
			reserved = result.until
		}
	}
	if reserved.IsZero() {
		t.Fatal("no worker reserved the alert")
	}
	if until, err := restarted.ReserveOperationsAlert(ctx, group, "queue_slow", 15*time.Minute); err != nil || until.IsZero() {
		t.Fatalf("another alert type was blocked: until=%v err=%v", until, err)
	}
	if err := restarted.RescheduleOperationsAlert(ctx, group, kind, reserved.Add(-time.Minute), 0); err != nil {
		t.Fatal(err)
	}
	if until, err := restarted.ReserveOperationsAlert(ctx, group, kind, 15*time.Minute); err != nil || !until.IsZero() {
		t.Fatalf("a stale reservation changed the cooldown: until=%v err=%v", until, err)
	}
	if err := store.RescheduleOperationsAlert(ctx, group, kind, reserved, 0); err != nil {
		t.Fatal(err)
	}
	if until, err := restarted.ReserveOperationsAlert(ctx, group, kind, 15*time.Minute); err != nil || until.IsZero() {
		t.Fatalf("alert not reserved after rescheduled cooldown: until=%v err=%v", until, err)
	}
}

func TestTechnicalOutageStaysInMonitoringAndCannotBeActedOnAsSpam(t *testing.T) {
	store, pool := commandTestStore(t)
	ctx := context.Background()
	const group, moderator = int64(-100609993), int64(70008)
	event := commandTestEvent(t, 901091)
	if _, err := pool.Exec(ctx, `DELETE FROM moderation_events WHERE event_id=$1`, event.EventID); err != nil {
		t.Fatal(err)
	}
	if err := setCommunityModerator(ctx, pool, event.TenantID, group, moderator); err != nil {
		t.Fatal(err)
	}
	outcome := moderation.Outcome{
		State: moderation.ProcessedReview, QueueReview: true,
		Decision: moderation.Decision{RecommendedAction: moderation.ActionReview, AuthorizedAction: moderation.ActionReview, AuthorizationReason: detection.ReasonOpenRouterFailed},
		Evidence: &moderation.Evidence{Target: moderation.ActionTarget{Kind: moderation.TargetMessage, ChatID: group, UserID: 44, MessageID: 62},
			Policy: moderation.CommunityPolicy{ModeratorChatID: moderator}},
		Signals: []detection.Signal{{SchemaVersion: "1", Detector: detection.SemanticMessageDetector, DetectorVersion: "outage-test", Category: "spam.advertising",
			Status: detection.StatusError, Severity: detection.SeverityInfo, ReasonCodes: []string{detection.ReasonOpenRouterFailed}, CreatedAt: time.Now()}},
	}
	if err := store.RecordTerminal(ctx, event, outcome); err != nil {
		t.Fatal(err)
	}
	var cards int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM moderation_reviews WHERE event_id=$1`, event.EventID).Scan(&cards); err != nil || cards != 0 {
		t.Fatalf("technical review generated cards=%d err=%v", cards, err)
	}
	status, err := store.OperationsStatus(ctx, group)
	if err != nil || status.ModelErrors != 1 {
		t.Fatalf("operations status=%+v err=%v", status, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO moderation_reviews(event_id) VALUES ($1)`, event.EventID); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.PendingReviewForModerator(ctx, event.TenantID, event.EventID, moderator); err != nil || found {
		t.Fatalf("old technical card still active=%t err=%v", found, err)
	}
	if accepted, err := store.ResolveReview(ctx, event.TenantID, event.EventID, moderator, true); err != nil || accepted {
		t.Fatalf("old technical card can delete=%t err=%v", accepted, err)
	}
}

func TestReviewDecisionPersistsLabelAndQueuesOnlyOneManualDelete(t *testing.T) {
	store, pool := commandTestStore(t)
	ctx := context.Background()
	const group, moderator = int64(-100609991), int64(70007)
	for index, spam := range []bool{false, true} {
		event := commandTestEvent(t, 901080+int64(index))
		if _, err := pool.Exec(ctx, `DELETE FROM moderation_events WHERE event_id=$1`, event.EventID); err != nil {
			t.Fatal(err)
		}
		if err := setCommunityModerator(ctx, pool, event.TenantID, group, moderator); err != nil {
			t.Fatal(err)
		}
		target := moderation.ActionTarget{Kind: moderation.TargetMessage, ChatID: group, UserID: 5432, MessageID: 880 + int64(index)}
		score, confidence := .90, .40
		outcome := moderation.Outcome{
			State: moderation.ProcessedReview, QueueReview: true,
			Decision: moderation.Decision{RiskScore: score, DecisionConfidence: confidence, RecommendedAction: moderation.ActionReview,
				AuthorizedAction: moderation.ActionReview, AuthorizationReason: moderation.ReasonInsufficientEvidence},
			Evidence: &moderation.Evidence{Target: target, Policy: moderation.CommunityPolicy{ModeratorChatID: moderator}, Message: detection.MessageContent{Text: "Пришлите подробности"}},
			Signals: []detection.Signal{{SchemaVersion: "1", Detector: "model.test", DetectorVersion: "v1", Category: "spam.advertising",
				Status: detection.StatusAvailable, Score: &score, Confidence: &confidence, Severity: detection.SeverityMedium, CreatedAt: time.Now()}},
		}
		reviewed := moderation.CampaignIndicator{Kind: "image", Fingerprint: []byte{byte(index), 1}}
		edited := moderation.CampaignIndicator{Kind: "image", Fingerprint: []byte{byte(index), 2}}
		if _, err := pool.Exec(ctx, "DELETE FROM moderation_campaign_observations WHERE chat_id=$1", group); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ObserveCampaign(ctx, event.TenantID, target, []moderation.CampaignIndicator{reviewed, edited}, false); err != nil {
			t.Fatal(err)
		}
		outcome.Evidence.BindCampaign(event.EventID, []moderation.CampaignIndicator{reviewed})
		if err := store.RecordTerminal(ctx, event, outcome); err != nil {
			t.Fatal(err)
		}
		if err := store.RecordTerminal(ctx, event, outcome); err != nil {
			t.Fatal(err)
		}
		var outboxCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM moderation_command_reply_outbox WHERE event_id=$1 AND payload->>'review_event_id'=$1::text`, event.EventID).Scan(&outboxCount); err != nil || outboxCount != 1 {
			t.Fatalf("review outbox rows=%d err=%v", outboxCount, err)
		}
		if _, found, err := store.PendingReviewForModerator(ctx, event.TenantID, event.EventID, moderator+1); err != nil || found {
			t.Fatalf("wrong moderator found=%v err=%v", found, err)
		}
		if review, found, err := store.PendingReviewForModerator(ctx, event.TenantID, event.EventID, moderator); err != nil || !found || review.Target != target {
			t.Fatalf("assigned moderator review=%+v found=%v err=%v", review, found, err)
		}
		if ok, err := store.ResolveReview(ctx, event.TenantID, event.EventID, moderator+1, spam); err != nil || ok {
			t.Fatalf("wrong moderator resolved=%v err=%v", ok, err)
		}
		if ok, err := store.ResolveReview(ctx, event.TenantID, event.EventID, moderator, spam); err != nil || !ok {
			t.Fatalf("resolve=%v err=%v", ok, err)
		}
		if ok, err := store.ResolveReview(ctx, event.TenantID, event.EventID, moderator, !spam); err != nil || ok {
			t.Fatalf("repeat changed outcome=%v err=%v", ok, err)
		}
		for i, indicator := range []moderation.CampaignIndicator{reviewed, edited} {
			next := moderation.ActionTarget{ChatID: group, UserID: 777, MessageID: int64(990 + i)}
			kinds, err := store.ObserveCampaign(ctx, event.TenantID, next, []moderation.CampaignIndicator{indicator}, false)
			if err != nil || (len(kinds) > 0) != (spam && i == 0) {
				t.Fatalf("manual spam=%t version=%d matched=%v err=%v", spam, i, kinds, err)
			}
		}
		var verdict string
		var actions int
		if err := pool.QueryRow(ctx, `SELECT verdict,(SELECT count(*) FROM moderation_actions WHERE event_id=$1 AND manual_review)
			FROM moderation_reviews WHERE event_id=$1`, event.EventID).Scan(&verdict, &actions); err != nil {
			t.Fatal(err)
		}
		if (!spam && (actions != 0 || verdict != "KEEP")) || (spam && (actions != 1 || verdict != "SPAM")) {
			t.Fatalf("spam=%v verdict=%s actions=%d", spam, verdict, actions)
		}
		if spam {
			if _, err := pool.Exec(ctx, `UPDATE moderation_actions SET next_attempt_at='1999-01-01' WHERE event_id=$1`, event.EventID); err != nil {
				t.Fatal(err)
			}
			action, found, err := store.ClaimAction(ctx, "review-test", time.Minute)
			if err != nil || !found || action.EventID != event.EventID || action.Type != moderation.ActionDeleteMessage || action.AuthorizationReason != moderation.ReasonModeratorCommand {
				t.Fatalf("manual action=%+v found=%v err=%v", action, found, err)
			}
			if err := store.MarkActionSucceeded(ctx, action, false); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := pool.Exec(ctx, `DELETE FROM moderation_command_reply_outbox WHERE event_id=$1`, event.EventID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCampaignMatchesConfirmedRepeatsForSameAndOtherAuthors(t *testing.T) {
	store, pool := commandTestStore(t)
	ctx := context.Background()
	tenant := commandTestEvent(t, 901090).TenantID
	const group = int64(-100609992)
	if _, err := pool.Exec(ctx, `DELETE FROM moderation_campaign_observations WHERE chat_id=$1`, group); err != nil {
		t.Fatal(err)
	}
	indicators := []moderation.CampaignIndicator{{Kind: "contact", Fingerprint: []byte("fixture-digest")}}
	for _, test := range []struct {
		user, message   int64
		confirmed, want bool
	}{
		{42, 1, false, false},
		{43, 2, false, false},
		{42, 3, true, false},
		{42, 3, false, false}, // same message redelivery/edit does not self-match
		{42, 4, false, true},  // same author reposting confirmed spam matches
		{43, 5, false, true},  // another author reposting confirmed spam matches
	} {
		target := moderation.ActionTarget{ChatID: group, UserID: test.user, MessageID: test.message}
		kinds, err := store.ObserveCampaign(ctx, tenant, target, indicators, test.confirmed)
		if err != nil || (len(kinds) > 0) != test.want {
			t.Fatalf("match for %+v = %v/%v", test, kinds, err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE moderation_campaign_observations SET observed_at=now()-interval '46 minutes' WHERE chat_id=$1`, group); err != nil {
		t.Fatal(err)
	}
	if kinds, err := store.ObserveCampaign(ctx, tenant, moderation.ActionTarget{ChatID: group, UserID: 43, MessageID: 6}, indicators, false); err != nil || len(kinds) == 0 {
		t.Fatalf("campaign after 46 minutes should still match: %v/%v", kinds, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE moderation_campaign_observations SET observed_at=now()-interval '25 hours' WHERE chat_id=$1`, group); err != nil {
		t.Fatal(err)
	}
	if kinds, err := store.ObserveCampaign(ctx, tenant, moderation.ActionTarget{ChatID: group, UserID: 43, MessageID: 7}, indicators, false); err != nil || len(kinds) > 0 {
		t.Fatalf("expired campaign matched: %v/%v", kinds, err)
	}
}

func TestSenderChatAlertChecksRecipientAndCannotQueueManualDelete(t *testing.T) {
	store, pool := commandTestStore(t)
	ctx := context.Background()
	const group, moderator = int64(-100609983), int64(70008)
	event := commandTestEvent(t, 901096)
	if _, err := pool.Exec(ctx, `DELETE FROM moderation_events WHERE event_id=$1`, event.EventID); err != nil {
		t.Fatal(err)
	}
	if err := setCommunityModerator(ctx, pool, event.TenantID, group, moderator); err != nil {
		t.Fatal(err)
	}
	out := moderation.Outcome{State: moderation.ProcessedReview, QueueReview: true,
		Decision: moderation.Decision{RecommendedAction: moderation.ActionReview, AuthorizedAction: moderation.ActionReview, AuthorizationReason: moderation.ReasonUnverifiedSender},
		Evidence: &moderation.Evidence{Target: moderation.ActionTarget{ChatID: group, Kind: moderation.TargetMessage, MessageID: 55}, Policy: moderation.CommunityPolicy{ModeratorChatID: moderator}}}
	out.Signals = []detection.Signal{detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: "Бесплатный VPN подключайся https://example.com"})}
	if err := store.RecordTerminal(ctx, event, out); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM moderation_command_reply_outbox WHERE event_id=$1 AND payload->>'review_event_id'=$1::text`, event.EventID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected one notice, count=%d, err=%v", count, err)
	}
	if _, ok, err := store.PendingReviewForModerator(ctx, event.TenantID, event.EventID, moderator+1); err != nil || ok {
		t.Fatal("notice exposed to another moderator")
	}
	if review, ok, err := store.PendingReviewForModerator(ctx, event.TenantID, event.EventID, moderator); err != nil || !ok || review.Target.UserID != 0 {
		t.Fatalf("notice=%+v ok=%t err=%v", review, ok, err)
	}
	if ok, err := store.ResolveReview(ctx, event.TenantID, event.EventID, moderator, true); err != nil || ok {
		t.Fatalf("unexpected deletion ok=%t err=%v", ok, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM moderation_command_reply_outbox WHERE event_id=$1`, event.EventID); err != nil {
		t.Fatal(err)
	}
}

type integrationBotStub struct{ ocr string }

func (*integrationBotStub) FetchProfile(context.Context, int64) (detection.Profile, error) {
	return detection.Profile{}, nil
}
func (*integrationBotStub) GetChatMemberStatus(context.Context, int64, int64) (string, error) {
	return "member", nil
}
func (b *integrationBotStub) ExtractText(context.Context, string) (string, error) {
	return b.ocr, nil
}
func (b *integrationBotStub) ExtractMedia(context.Context, string, string) (string, error) {
	return b.ocr, nil
}

func TestRepeatedConfirmedMediaCoordinatedSpamAndEditInvalidation(t *testing.T) {
	store, pool := commandTestStore(t)
	ctx := context.Background()
	tenant := commandTestEvent(t, 902000).TenantID
	const group, moderator = int64(-100609977), int64(70017)
	if _, err := pool.Exec(ctx, `DELETE FROM moderation_campaign_observations WHERE chat_id=$1`, group); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM message_activity WHERE chat_id=$1`, group); err != nil {
		t.Fatal(err)
	}
	if err := setCommunityModerator(ctx, pool, tenant, group, moderator); err != nil {
		t.Fatal(err)
	}
	bot := &integrationBotStub{}
	p, err := moderation.NewProcessor(
		store, bot, detection.NewProfileDetector(),
		moderation.WithImageTextExtractor(bot),
		moderation.WithPolicyStore(store),
		moderation.WithBehaviorStore(store),
		moderation.WithModerationOperations(group, []byte("fixture-key"), store),
	)
	if err != nil {
		t.Fatal(err)
	}
	updateSeq := int64(902001)
	send := func(uid, msg int64, body, ocr, kind string) (string, string, string, bool) {
		updateSeq++
		ev := commandTestEvent(t, updateSeq)
		if _, err := pool.Exec(ctx, `DELETE FROM moderation_events WHERE event_id=$1`, ev.EventID); err != nil {
			t.Fatal(err)
		}
		bot.ocr = ocr
		ev.Payload = []byte(fmt.Sprintf(`{"%s":{"message_id":%d,"from":{"id":%d},"chat":{"id":%d,"type":"supergroup"},%s}}`, kind, msg, uid, group, body))
		if err := p.Process(ctx, ev); err != nil {
			t.Fatal(err)
		}
		var action, reason string
		var card bool
		if err := pool.QueryRow(ctx, `SELECT authorized_action, authorization_reason,
			EXISTS(SELECT 1 FROM moderation_command_reply_outbox WHERE event_id=$1 AND status<>'CANCELLED')
			FROM moderation_decisions WHERE event_id=$1`, ev.EventID).Scan(&action, &reason, &card); err != nil {
			t.Fatal(err)
		}
		return ev.EventID, action, reason, card
	}

	// 1. All attachment types confirmed by moderator match repeats for same and other authors.
	const ad = "VPN ССЫЛКА В ПРОФИЛЕ"
	for i, mediaType := range []string{"sticker", "video", "voice", "audio", "document"} {
		body := fmt.Sprintf(`"%s":{"file_id":"f%d","file_unique_id":"uniq-%s","mime_type":"application/pdf"}`, mediaType, i, mediaType)
		baseMsg := int64(100 + i*10)
		evID, action, _, card := send(81, baseMsg, body, ad, "message")
		if action != "REVIEW" || !card {
			t.Fatalf("%s initial: action=%s card=%v", mediaType, action, card)
		}
		if ok, err := store.ResolveReview(ctx, tenant, evID, moderator, true); err != nil || !ok {
			t.Fatalf("%s resolve: ok=%v err=%v", mediaType, ok, err)
		}
		for _, repeat := range []struct {
			label string
			uid   int64
			msg   int64
		}{{"same", 81, baseMsg + 1}, {"other", 82, baseMsg + 2}} {
			_, rAction, rReason, rCard := send(repeat.uid, repeat.msg, body, "", "message")
			if rAction != "REVIEW" || rReason != moderation.ReasonRepeatedCampaign || !rCard {
				t.Fatalf("%s %s repeat: action=%s reason=%s card=%v", mediaType, repeat.label, rAction, rReason, rCard)
			}
		}
	}

	// 2. Delayed moderator confirmation (after 46 minutes) still activates repeat detection.
	const lateSticker = `"sticker":{"file_id":"late","file_unique_id":"uniq-late"}`
	lateEv, _, _, _ := send(91, 301, lateSticker, ad, "message")
	if _, err := pool.Exec(ctx, `UPDATE moderation_campaign_observations SET observed_at=now()-interval '46 minutes' WHERE chat_id=$1 AND message_id=301`, group); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.ResolveReview(ctx, tenant, lateEv, moderator, true); err != nil || !ok {
		t.Fatalf("late resolve: ok=%v err=%v", ok, err)
	}
	_, lateAction, lateReason, lateCard := send(92, 302, lateSticker, "", "message")
	if lateAction != "REVIEW" || lateReason != moderation.ReasonRepeatedCampaign || !lateCard {
		t.Fatalf("late repeat: action=%s reason=%s card=%v", lateAction, lateReason, lateCard)
	}

	// 3. Coordinated cross-author spam blast triggers review on 3rd distinct sender; greetings stay ALLOW.
	const blast = `"text":"Заходите в наш закрытый клуб, сегодня открыт набор участников"`
	for i := int64(0); i < 5; i++ {
		_, act, _, card := send(200+i, 400+i, blast, "", "message")
		wantReview := i >= 2
		if (act == "REVIEW") != wantReview || card != wantReview {
			t.Fatalf("blast #%d: action=%s card=%v wantReview=%v", i+1, act, card, wantReview)
		}
	}
	for i := int64(0); i < 5; i++ {
		_, act, _, card := send(220+i, 420+i, `"text":"Всем привет"`, "", "message")
		if act != "ALLOW" || card {
			t.Fatalf("greeting #%d: action=%s card=%v", i+1, act, card)
		}
	}

	// 4. Stale review card is superseded when message is edited to benign text.
	origEv, origAct, _, origCard := send(61, 500, `"text":"VPN ССЫЛКА В ПРОФИЛЕ"`, "", "message")
	if origAct != "REVIEW" || !origCard {
		t.Fatalf("orig review: action=%s card=%v", origAct, origCard)
	}
	_, editAct, _, editCard := send(61, 500, `"text":"Давайте сыграем"`, "", "edited_message")
	if editAct != "ALLOW" || editCard {
		t.Fatalf("benign edit: action=%s card=%v", editAct, editCard)
	}
	if _, found, err := store.PendingReviewForModerator(ctx, tenant, origEv, moderator); err != nil || found {
		t.Fatalf("stale review still pending after edit: found=%v err=%v", found, err)
	}
	if accepted, err := store.ResolveReview(ctx, tenant, origEv, moderator, true); err != nil || accepted {
		t.Fatalf("stale review accepted after edit: accepted=%v err=%v", accepted, err)
	}
	var outboxStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM moderation_command_reply_outbox WHERE event_id=$1`, origEv).Scan(&outboxStatus); err != nil || outboxStatus != "CANCELLED" {
		t.Fatalf("superseded outbox status=%s err=%v", outboxStatus, err)
	}
}

func TestFailedReviewRecoveryAndModeratorReassignment(t *testing.T) {
	store, pool := commandTestStore(t)
	ctx := context.Background()
	const group, modA, modB = int64(-100609976), int64(70021), int64(70022)
	event := commandTestEvent(t, 903001)
	if _, err := pool.Exec(ctx, `DELETE FROM moderation_events WHERE event_id=$1`, event.EventID); err != nil {
		t.Fatal(err)
	}
	if err := setCommunityModerator(ctx, pool, event.TenantID, group, modA); err != nil {
		t.Fatal(err)
	}
	target := moderation.ActionTarget{Kind: moderation.TargetMessage, ChatID: group, UserID: 55, MessageID: 601}
	score, confidence := 0.0, 0.92
	outcome := moderation.Outcome{
		State: moderation.ProcessedReview, Target: target, QueueReview: true,
		Decision: moderation.Decision{RecommendedAction: moderation.ActionReview, AuthorizedAction: moderation.ActionReview, AuthorizationReason: moderation.ReasonLocalOffer},
		Evidence: &moderation.Evidence{Target: target, Policy: moderation.CommunityPolicy{ModeratorChatID: modA}, Message: detection.MessageContent{Text: "Продам ключи Steam за 500 рублей, пишите в ЛС"}},
		Signals:  []detection.Signal{{SchemaVersion: "1", Detector: "message.commercial_promotion", DetectorVersion: "v1", Category: "spam.advertising", Status: detection.StatusAvailable, Score: &score, Confidence: &confidence, Severity: detection.SeverityInfo, CreatedAt: time.Now()}},
	}
	if err := store.RecordTerminal(ctx, event, outcome); err != nil {
		t.Fatal(err)
	}

	// Simulate failed delivery of the initial card to modA.
	if _, err := pool.Exec(ctx, `UPDATE moderation_command_reply_outbox SET status='FAILED', last_error='403 forbidden', payload='{}'::jsonb WHERE event_id=$1`, event.EventID); err != nil {
		t.Fatal(err)
	}
	status, err := store.OperationsStatus(ctx, group)
	if err != nil || status.FailedReviews != 1 {
		t.Fatalf("expected 1 failed review in operations status, got %+v err=%v", status, err)
	}

	// Automatic recovery re-queues the card (ordinal=1) and clears FailedReviews.
	recovered, err := store.RecoverFailedReviewsForChat(ctx, group, modA, 3)
	if err != nil || recovered != 1 {
		t.Fatalf("recovered=%d err=%v", recovered, err)
	}
	status, err = store.OperationsStatus(ctx, group)
	if err != nil || status.FailedReviews != 0 {
		t.Fatalf("expected 0 failed reviews after recovery, got %+v err=%v", status, err)
	}

	// Mark ordinal=1 as SENT to modA, then verify /start recovery does not duplicate it.
	if _, err := pool.Exec(ctx, `UPDATE moderation_command_reply_outbox SET status='SENT', payload='{}'::jsonb WHERE event_id=$1 AND ordinal=1`, event.EventID); err != nil {
		t.Fatal(err)
	}
	if dup, err := store.RecoverPendingReviewsForChat(ctx, event.TenantID, group, modA); err != nil || dup != 0 {
		t.Fatalf("already-sent card duplicated: dup=%d err=%v", dup, err)
	}

	// Reassign group moderator to modB: pending unresolved review must be forwarded to modB.
	if err := store.SetCommunityModerator(ctx, event.TenantID, group, modB); err != nil {
		t.Fatal(err)
	}
	var modBRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM moderation_command_reply_outbox
		WHERE event_id=$1 AND recipient_chat_id=$2 AND status='PENDING' AND payload->>'review_event_id'=$1::text`, event.EventID, modB).Scan(&modBRows); err != nil || modBRows != 1 {
		t.Fatalf("expected 1 forwarded review card for modB, got %d err=%v", modBRows, err)
	}
	if _, found, err := store.PendingReviewForModerator(ctx, event.TenantID, event.EventID, modB); err != nil || !found {
		t.Fatalf("modB should see forwarded review: found=%v err=%v", found, err)
	}
	if _, found, err := store.PendingReviewForModerator(ctx, event.TenantID, event.EventID, modA); err != nil || found {
		t.Fatalf("modA should no longer see review: found=%v err=%v", found, err)
	}

	// If modB's forwarded card fails, OperationsStatus must still report it even though modA had SENT,
	// and modB must get their own MaxAutomaticReviewDeliveries budget before alerts stop.
	for attempt := 0; attempt < MaxAutomaticReviewDeliveries; attempt++ {
		if _, err := pool.Exec(ctx, `UPDATE moderation_command_reply_outbox
			SET status='FAILED', last_error='502 bad gateway', payload='{}'::jsonb
			WHERE event_id=$1 AND recipient_chat_id=$2 AND status='PENDING'`, event.EventID, modB); err != nil {
			t.Fatal(err)
		}
		status, err = store.OperationsStatus(ctx, group)
		if err != nil {
			t.Fatal(err)
		}
		wantFailed := 1
		if attempt == MaxAutomaticReviewDeliveries-1 {
			wantFailed = 0
		}
		if status.FailedReviews != wantFailed {
			t.Fatalf("modB attempt %d: FailedReviews=%d want=%d", attempt+1, status.FailedReviews, wantFailed)
		}
		requeued, err := store.RecoverFailedReviewsForChat(ctx, group, modB, MaxAutomaticReviewDeliveries)
		if err != nil || requeued != wantFailed {
			t.Fatalf("modB attempt %d: requeued=%d want=%d err=%v", attempt+1, requeued, wantFailed, err)
		}
	}
	// Explicit moderator-initiated recovery (/start or /status) still recovers after automatic budget is exhausted.
	if requeued, err := store.RecoverPendingReviewsForChat(ctx, event.TenantID, group, modB); err != nil || requeued != 1 {
		t.Fatalf("manual recovery for modB: requeued=%d err=%v", requeued, err)
	}

	// Clean up outbox rows left for this test event.
	if _, err := pool.Exec(ctx, `DELETE FROM moderation_command_reply_outbox WHERE event_id=$1`, event.EventID); err != nil {
		t.Fatal(err)
	}
}

func TestStuckActionWorkerDetectionActivityPurgeAndSignalTimestamp(t *testing.T) {
	store, pool := commandTestStore(t)
	ctx := context.Background()
	const group, mod = int64(-100609975), int64(70025)
	event := commandTestEvent(t, 904001)
	if _, err := pool.Exec(ctx, `DELETE FROM moderation_events WHERE event_id=$1`, event.EventID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM message_activity WHERE chat_id=$1`, group); err != nil {
		t.Fatal(err)
	}
	if err := setCommunityModerator(ctx, pool, event.TenantID, group, mod); err != nil {
		t.Fatal(err)
	}
	target := moderation.ActionTarget{Kind: moderation.TargetMessage, ChatID: group, UserID: 99, MessageID: 701}
	score, confidence := 0.0, 0.92
	// Zero CreatedAt must be defaulted to a real timestamp in RecordTerminal.
	outcome := moderation.Outcome{
		State: moderation.ProcessedReview, Target: target, QueueReview: true,
		Decision: moderation.Decision{RecommendedAction: moderation.ActionReview, AuthorizedAction: moderation.ActionReview, AuthorizationReason: moderation.ReasonLocalOffer},
		Evidence: &moderation.Evidence{Target: target, Policy: moderation.CommunityPolicy{ModeratorChatID: mod}, Message: detection.MessageContent{Text: "Продам ключи Steam за 500 рублей, пишите в ЛС"}},
		Signals:  []detection.Signal{{SchemaVersion: "1", Detector: "behavior.spam", DetectorVersion: "v1", Category: "spam.behavior", Status: detection.StatusAvailable, Score: &score, Confidence: &confidence, Severity: detection.SeverityInfo}},
	}
	if err := store.RecordTerminal(ctx, event, outcome); err != nil {
		t.Fatal(err)
	}
	var createdAt time.Time
	if err := pool.QueryRow(ctx, `SELECT created_at FROM detector_signals WHERE event_id=$1`, event.EventID).Scan(&createdAt); err != nil || createdAt.Year() < 2020 {
		t.Fatalf("signal created_at = %v, err = %v", createdAt, err)
	}

	// Age the pending review outbox row >2m and verify OperationsStatus detects stalled action-worker.
	if _, err := pool.Exec(ctx, `UPDATE moderation_command_reply_outbox
		SET created_at=now()-interval '3 minutes', next_attempt_at=now()-interval '3 minutes'
		WHERE event_id=$1`, event.EventID); err != nil {
		t.Fatal(err)
	}
	status, err := store.OperationsStatus(ctx, group)
	if err != nil || status.StuckReviews != 1 {
		t.Fatalf("expected StuckReviews=1, got %+v err=%v", status, err)
	}

	// Verify PurgeExpiredEvidence purges message_activity older than 14 days while keeping recent rows.
	oldEv := commandTestEvent(t, 904002)
	recentEv := commandTestEvent(t, 904003)
	if _, err := store.ObserveMessage(ctx, oldEv, target, detection.MessageContent{Text: "old"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ObserveMessage(ctx, recentEv, target, detection.MessageContent{Text: "recent"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE message_activity SET observed_at=now()-interval '15 days' WHERE event_id=$1`, oldEv.EventID); err != nil {
		t.Fatal(err)
	}
	if err := store.PurgeExpiredEvidence(ctx); err != nil {
		t.Fatal(err)
	}
	var oldCount, recentCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM message_activity WHERE event_id=$1`, oldEv.EventID).Scan(&oldCount); err != nil || oldCount != 0 {
		t.Fatalf("old message_activity not purged: count=%d err=%v", oldCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM message_activity WHERE event_id=$1`, recentEv.EventID).Scan(&recentCount); err != nil || recentCount != 1 {
		t.Fatalf("recent message_activity purged prematurely: count=%d err=%v", recentCount, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM moderation_command_reply_outbox WHERE event_id=$1`, event.EventID); err != nil {
		t.Fatal(err)
	}
}
