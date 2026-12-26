package moderation

import (
	"context"
	"fmt"
	"testing"

	"antispambee/internal/detection"
)

func TestShortAdEnforcement(t *testing.T) {
	const pitch = "Нужен один человек на перевозку, 5200р на руки"
	for _, tc := range []struct {
		text, mode, member string
		listed, remove     bool
	}{
		{text: pitch, remove: true},
		{text: "Мне нужен один человек на перевозку, 5200р на руки", remove: true},
		{text: "Мне не нужен один человек на перевозку, 5200р на руки"},
		{text: "Ищу 2 человека с рейтингом 8к за час до начала турнира, пишите в лс"},
		{text: "Ищу 2 человека с 8к за час до старта, пишите в лс"},
		{text: "Ищу 2 человека в команду, плачу от 8к за час, пишите в лс", remove: true},
		{text: "Пришло в личку: " + pitch + ". Скам?"},
		{text: "Это не развод? " + pitch},
		{text: "Прислали в ЛС: " + pitch + ". Кто-нибудь получал?"},
		{text: "Ребят, такое сообщение пришло: " + pitch + ". Это нормально?"},
		{text: "Кто свободен сегодня на развозы? За пару часов 6000 р.", remove: true},
		{text: "Осталось одно место на доставку, отдам 5 500 ₽ в конце", remove: true},
		{text: "Срочный развоз по району, 7500р без задержек", remove: true},
		{text: "Есть желающие разгрузить фуру? Каждому по 12к дам", remove: true},
		{text: "Делаю от 17k за полдня, могу научить!", remove: true},
		{text: "Поднимаю от 26к за пол дня на кошах, могу научить!", remove: true},
		{text: "Без вложений, работа на районе, 8к за день", remove: true},
		{text: "Ищу 3 человек в команду, 5000 рублей в день, пишите в лс", remove: true},
		{text: "Ищем менеджера для ведения канала, детали в ЛС", remove: true},
		{text: "Скидка 20%, закажите цветы https://example.com", remove: true},
		{text: "Где купить доставку за 5600р?"},
		{text: "Обсуждаем доставку. Я отдал 6000р за два часа"},
		{text: "Кто свободен в ближайший час на рейд? Набрали 5000 очков"},
		{text: "Ищу 3 человека с 8к ммр, играем 2 часа в день, пишите в лс"},
		{text: "Делаю 15к за час в ХС, могу научить фарму"},
		{text: "Вчера прилетело «Нужен один человек на перевозку, 5200р на руки». Это развод?"},
		{text: "Ищу 2 человека с 9k, играем час в день, в лс"},
		{text: "Ищу 2 человека, оплата 9k за смену, детали в лс", remove: true},
		{text: "В чат кинули «Нужен один человек на перевозку, 5200р на руки». Кто получил?"},
		{text: "Поднимаю в пати много MMR, делаю 15к за день, могу научить"},
		{text: "Есть желающие разгрузить фуру? Поможем соседям."},
		{text: "Делаю 15к урона за день, могу научить!"},
		{text: "В игре делаю 15к за час, могу научить фармить золото"},
		{text: "Ищу 3 человек в команду на рейд, делаю 15к в день, пишите в лс"},
		{text: "Нужен один человек на перевозку, 5\u200b200р на руки", remove: true},
		{text: "Делаю от 17к за пол дня, могу научить!", remove: true},
		{text: "Ищу 3 человек в команду, призовой фонд 10000 рублей."},
		{text: "Как подписаться на канал https://example.com?"},
		{text: "Осторожно, мошенники! " + pitch},
		{text: "Мне написали: «" + pitch + "». Кто ещё получил такое?"},
		{text: pitch, member: "administrator"},
		{text: pitch, member: "creator"},
		{text: pitch, listed: true},
		{text: pitch, mode: "SOFT"},
		{text: pitch, mode: "OBSERVE"},
	} {
		t.Run(tc.text+"/"+tc.mode+"/"+tc.member, func(t *testing.T) {
			mode := tc.mode
			if mode == "" {
				mode = "STRICT"
			}
			store := &recordingStore{}
			p, err := NewProcessor(store, &profileFetcherStub{memberStatus: tc.member}, detection.NewProfileDetector(),
				WithSemanticAnalyzer(&semanticAdStub{signal: availableSignal("model.jev_advertising", .98, .85, .5)}),
				WithAdvertisingAutoban(-1001, &contentAnalyzerStub{}),
				WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: mode, AutomaticActionsEnabled: true, AutobanEnabled: true, IsAllowlisted: tc.listed}}))
			if err != nil {
				t.Fatal(err)
			}
			event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":%q}}`, tc.text))
			if err := p.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			if hasAction(store.outcome, ActionDeleteMessage) != tc.remove || hasAction(store.outcome, ActionBanUser) {
				t.Fatalf("got %s (%s), want delete=%v without an uncorroborated ban", store.outcome.Decision.AuthorizedAction, store.outcome.Decision.AuthorizationReason, tc.remove)
			}
		})
	}
}

func TestShortAdBanNeedsIndependentConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		primary, confirmed, ban bool
	}{
		{"rules only", false, false, false},
		{"secondary alone", false, true, false},
		{"no corroboration", true, false, false},
		{"both models", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model, check := &contentAnalyzerStub{}, &contentAnalyzerStub{}
			if tc.primary {
				model.signal = availableSignal(detection.SemanticMessageDetector, .96, .96, 1)
			}
			if tc.confirmed {
				check.signal = availableSignal(detection.SemanticMessageDetector, .96, .96, 1)
			}
			s := &recordingStore{}
			p, err := NewProcessor(s, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(model, &imageDownloaderStub{}, -1001), WithAdvertisingAutoban(-1001, check))
			if err != nil {
				t.Fatal(err)
			}
			event := telegramEvent(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":"Есть желающие разгрузить вагон? Каждому по 14к дам"}}`)
			if err := p.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			if !hasAction(s.outcome, ActionDeleteMessage) || hasAction(s.outcome, ActionBanUser) != tc.ban {
				t.Fatalf("got %s, want delete with ban=%t", s.outcome.Decision.AuthorizedAction, tc.ban)
			}
		})
	}
}

func TestShortAdContext(t *testing.T) {
	for _, mode := range []string{"STANDARD", "STRICT"} {
		for _, tc := range []struct{ name, body string }{
			{"team rating", `"text":"Ищу 2 человека с рейтингом 8к за час до начала турнира, пишите в лс"`},
			{"direct message", `"text":"Пришло в личку: Нужен один человек на перевозку, 5200р на руки. Скам?"`},
			{"scam question", `"text":"Это не развод? Нужен один человек на перевозку, 5200р на руки"`},
			{"battlegrounds", `"text":"В БГ поднимаю 1к за вечер, могу научить играть за мурлоков"`},
			{"game score", `"text":"На полях сражений поднимаю 1к за вечер, могу научить играть за мурлоков"`},
			{"ambiguous score", `"text":"Поднимаю 1к за вечер, могу научить"`},
			{"game coaching", `"text":"Делаю 15к за день, могу научить играть за мага"`},
			{"blockquote", `"text":"Нужен один человек на перевозку, 5200р на руки\nЭто скам? Кому ещё такое приходило?","entities":[{"type":"blockquote","offset":0,"length":45}]`},
			{"caption quote", `"caption":"Нужен один человек на перевозку, 5200р на руки\nЧто думаете?","caption_entities":[{"type":"expandable_blockquote","offset":0,"length":45}]`},
			{"warning", `"text":"Нужен один человек на перевозку, 5200р на руки. Это скам? Кому ещё такое приходило?"`},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				s := &recordingStore{}
				model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, .01, .98, 1)}
				p, err := NewProcessor(s, &profileFetcherStub{memberStatus: "member"}, detection.NewProfileDetector(),
					WithContentAnalyzer(model, &imageDownloaderStub{}, -1001),
					WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: mode, AutomaticActionsEnabled: true, AutobanEnabled: true}}))
				if err != nil {
					t.Fatal(err)
				}
				event := telegramEvent(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},` + tc.body + `}}`)
				if err := p.Process(context.Background(), event); err != nil {
					t.Fatal(err)
				}
				if got := s.outcome.Decision.AuthorizedAction; got != ActionAllow || len(s.outcome.Actions) > 0 {
					t.Fatalf("expected ordinary message, got %s", got)
				}
			})
		}
	}
}

func TestShortAdExplicitModelDisagreement(t *testing.T) {
	for _, mode := range []string{"STANDARD", "STRICT"} {
		for _, source := range []string{"primary", "fallback", "verification"} {
			t.Run(mode+"/"+source, func(t *testing.T) {
				s := &recordingStore{}
				clear := availableSignal(detection.SemanticMessageDetector, 0, 1, 0)
				primary, verification := &contentAnalyzerStub{signal: clear}, &contentAnalyzerStub{}
				options := []ProcessorOption{
					WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: mode, AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}),
					WithModerationOperations(-1001, []byte("test"), campaignStoreStub{}),
				}
				if source == "verification" {
					primary.signal = availableSignal(detection.SemanticMessageDetector, .96, .96, 1)
					verification.signal = clear
					options = append(options, WithAdvertisingAutoban(-1001, verification))
				}
				if source == "fallback" {
					options = append(options, WithSemanticAnalyzer(&semanticAdStub{signal: availableSignal("model.jev_advertising", .02, .97, 0)}))
				} else {
					options = append(options, WithContentAnalyzer(primary, &imageDownloaderStub{}, -1001))
				}
				p, err := NewProcessor(s, &profileFetcherStub{memberStatus: "member"}, detection.NewProfileDetector(), options...)
				if err != nil {
					t.Fatal(err)
				}
				event := telegramEvent(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":"Нужен один человек на перевозку, 5200р на руки"}}`)
				if err := p.Process(context.Background(), event); err != nil {
					t.Fatal(err)
				}
				if got := s.outcome; got.Decision.AuthorizedAction != ActionReview || !got.QueueReview || len(got.Actions) != 0 {
					t.Fatalf("expected a review card without actions, got %s (card=%v)", got.Decision.AuthorizedAction, got.QueueReview)
				}
			})
		}
	}
}

func TestShortAdReportedSpeech(t *testing.T) {
	const pitch = "Нужен один человек на перевозку, 5200р на руки"
	uncertain := availableSignal(detection.SemanticMessageDetector, .90, .50, 0)
	uncertain.ReasonCodes = []string{detection.ReasonSemanticEvidenceMissing}
	failed := detection.Signal{Detector: detection.SemanticMessageDetector, Status: detection.StatusError,
		ReasonCodes: []string{detection.ReasonOpenRouterFailed}}
	for _, mode := range []string{"STANDARD", "STRICT"} {
		for _, model := range []detection.Signal{uncertain, failed} {
			for _, tc := range []struct {
				text string
				want ActionType
			}{
				{"Пришло в личку: " + pitch + ". Что делать?", ActionReview},
				{"В личку пришло: " + pitch + ". Что делать?", ActionReview},
				{"Мне в личку прислали: " + pitch + ". Кто ещё получил?", ActionReview},
				{"В ЛС написали: " + pitch + ". Кто ещё получил?", ActionReview},
				{"В ЛС написали: " + pitch, ActionReview},
				{"В личку мне вчера такое прислали: " + pitch, ActionReview},
				{"Получила сегодня в личных сообщениях: " + pitch, ActionReview},
				{pitch + ". Это мне в чат переслали", ActionReview},
				{"Мне в личке пишут: " + pitch, ActionReview},
				{"Мне в личку пишет какой-то бот: " + pitch, ActionReview},
				{"Вот что предложили в ЛС: " + pitch, ActionReview},
				{"Вчера в чате увидел: " + pitch, ActionReview},
				{"Сообщение от незнакомца: " + pitch, ActionReview},
				{"> " + pitch + "\nКто это?", ActionReview},
				{"‘" + pitch + "’ — это нормально?", ActionReview},
				{pitch + ". Кому ещё приходило?", ActionReview},
				{"Мне нужен один человек на перевозку, 5200р на руки, пишите в личку", ActionDeleteMessage},
				{pitch + ", напишите мне в ЛС", ActionDeleteMessage},
			} {
				t.Run(mode+"/"+string(model.Status)+"/"+tc.text, func(t *testing.T) {
					s := &recordingStore{}
					p, err := NewProcessor(s, &profileFetcherStub{memberStatus: "member"}, detection.NewProfileDetector(),
						WithContentAnalyzer(&contentAnalyzerStub{signal: model}, &imageDownloaderStub{}, -1001),
						WithModerationOperations(-1001, []byte("test"), campaignStoreStub{}),
						WithAdvertisingAutoban(-1001, &contentAnalyzerStub{}),
						WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: mode, AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
					if err != nil {
						t.Fatal(err)
					}
					event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":%q}}`, tc.text))
					if err := p.Process(context.Background(), event); err != nil {
						t.Fatal(err)
					}
					got := s.outcome
					// Provider errors have a separate outage alert instead of per-message cards.
					wantCard := tc.want == ActionReview && model.Status == detection.StatusAvailable
					if got.Decision.AuthorizedAction != tc.want || got.QueueReview != wantCard ||
						hasAction(got, ActionDeleteMessage) != (tc.want == ActionDeleteMessage) || hasAction(got, ActionBanUser) {
						t.Fatalf("want %s, got %s (card=%v, actions=%d)", tc.want, got.Decision.AuthorizedAction, got.QueueReview, len(got.Actions))
					}
				})
			}
		}
	}
}
