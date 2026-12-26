package moderation

import (
	"context"
	"fmt"
	"testing"

	"antispambee/internal/detection"
)

func TestMultipleModeratedChats(t *testing.T) {
	for _, tc := range []struct {
		group     int
		confirmed bool
		want      ActionType
		card      bool
	}{
		{-1001, true, ActionBanUser, false},
		{-1002, true, ActionBanUser, false},
		{-1001, false, ActionReview, true},
		{-1002, false, ActionReview, true},
		{-1003, true, ActionAllow, false},
	} {
		t.Run(fmt.Sprintf("%d-%t", tc.group, tc.confirmed), func(t *testing.T) {
			s := &recordingStore{}
			m := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, .96, .96, 1)}
			verifier := &contentAnalyzerStub{}
			if tc.confirmed {
				verifier.signal = m.signal
			}
			images := &imageDownloaderStub{}
			p, err := NewProcessor(s, &profileFetcherStub{}, detection.NewProfileDetector(),
				WithContentAnalyzer(m, images, -1001), WithContentAnalyzer(m, images, -1002),
				WithAdvertisingAutoban(-1001, verifier), WithAdvertisingAutoban(-1002, verifier),
				WithModerationOperations(-1001, []byte("test"), campaignStoreStub{}), WithModerationOperations(-1002, []byte("test"), campaignStoreStub{}),
				WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
			if err != nil {
				t.Fatal(err)
			}
			event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},"text":"Сведу подкаст за 12 евро, пишите"}}`, tc.group))
			if err := p.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			o := s.outcome
			if o.Decision.AuthorizedAction != tc.want || o.QueueReview != tc.card || hasAction(o, ActionDeleteMessage) != (tc.want == ActionBanUser) || hasAction(o, ActionBanUser) != (tc.want == ActionBanUser) {
				t.Fatalf("got %s, card=%v actions=%d", o.Decision.AuthorizedAction, o.QueueReview, len(o.Actions))
			}
			if tc.group == -1003 && (m.input.Message.Text != "" || verifier.input.Message.Text != "") {
				t.Fatal("unconfigured group sent to content model")
			}
		})
	}
}
