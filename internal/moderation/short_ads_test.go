package moderation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"antispambee/internal/detection"
	"antispambee/internal/openrouter"
	"antispambee/internal/telegramapi"
)

func TestShortAdEnforcement(t *testing.T) {
	const pitch = "Нужен один человек на перевозку, 5200р на руки"
	for _, tc := range []struct {
		text, mode, member string
		listed, remove     bool
	}{
		{text: pitch, remove: true},
		{text: "Мне нужен один человек на перевозку, 5200р на руки, пишите в личку", remove: true},
		{text: pitch + ", напишите мне в ЛС", remove: true},
		{text: pitch + ", пишите в личные сообщения", remove: true},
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
			if hasAction(s.outcome, ActionDeleteMessage) != tc.primary || hasAction(s.outcome, ActionBanUser) != tc.ban ||
				(!tc.primary && s.outcome.Decision.AuthorizedAction != ActionReview) {
				t.Fatalf("got %s, want delete=%t ban=%t", s.outcome.Decision.AuthorizedAction, tc.primary, tc.ban)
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
			for _, text := range []string{
				"Мне в личку пришла такая реклама: " + pitch,
				"В ЛС приходят такие сообщения: " + pitch,
				"Кому-нибудь ещё в личку прилетала такая реклама? " + pitch,
				"В ЛС пришли два одинаковых сообщения: " + pitch,
				"Пришло в личку: " + pitch + ". Что делать?",
				"В личку пришло: " + pitch + ". Что делать?",
				"Мне в личку прислали: " + pitch + ". Кто ещё получил?",
				"В ЛС написали: " + pitch + ". Кто ещё получил?",
				"В ЛС написали: " + pitch,
				"В личку мне вчера такое прислали: " + pitch,
				"Получила сегодня в личных сообщениях: " + pitch,
				pitch + ". Это мне в чат переслали",
				"Мне в личке пишут: " + pitch,
				"Мне в личку пишет какой-то бот: " + pitch,
				"Вот что предложили в ЛС: " + pitch,
				"Вчера в чате увидел: " + pitch,
				"Сообщение от незнакомца: " + pitch,
				"> " + pitch + "\nКто это?",
				"‘" + pitch + "’ — это нормально?",
				pitch + ". Кому ещё приходило?",
			} {
				t.Run(mode+"/"+string(model.Status)+"/"+text, func(t *testing.T) {
					s := &recordingStore{}
					p, err := NewProcessor(s, &profileFetcherStub{memberStatus: "member"}, detection.NewProfileDetector(),
						WithContentAnalyzer(&contentAnalyzerStub{signal: model}, &imageDownloaderStub{}, -1001),
						WithSemanticAnalyzer(&semanticAdStub{signal: detection.Signal{Detector: "model.jev_advertising", Status: detection.StatusError}}),
						WithModerationOperations(-1001, []byte("test"), campaignStoreStub{}),
						WithAdvertisingAutoban(-1001, &contentAnalyzerStub{}),
						WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: mode, AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
					if err != nil {
						t.Fatal(err)
					}
					event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":%q}}`, text))
					if err := p.Process(context.Background(), event); err != nil {
						t.Fatal(err)
					}
					got := s.outcome
					// Provider errors have a separate outage alert instead of per-message cards.
					wantCard := model.Status == detection.StatusAvailable
					if got.Decision.AuthorizedAction != ActionReview || got.QueueReview != wantCard || len(got.Actions) != 0 {
						t.Fatalf("want review, got %s (card=%v, actions=%d)", got.Decision.AuthorizedAction, got.QueueReview, len(got.Actions))
					}
					assertNoShortPitch(t, got)
				})
			}
		}
	}
}

func assertNoShortPitch(t *testing.T, got Outcome) {
	t.Helper()
	for _, signal := range got.Signals {
		if slices.Contains(signal.ReasonCodes, detection.ReasonShortSolicitation) {
			t.Fatal("quoted or reported text counted as an original pitch")
		}
	}
}

func TestShortAdBareBlockquote(t *testing.T) {
	for _, body := range []string{
		`"text":"Нужен один человек на перевозку, 5200р на руки","entities":[{"type":"blockquote","offset":0,"length":45}]`,
		`"caption":"Нужен один человек на перевозку, 5200р на руки","caption_entities":[{"type":"expandable_blockquote","offset":0,"length":45}]`,
	} {
		s := &recordingStore{}
		uncertain := availableSignal(detection.SemanticMessageDetector, .90, .50, 0)
		p, err := NewProcessor(s, &profileFetcherStub{memberStatus: "member"}, detection.NewProfileDetector(),
			WithContentAnalyzer(&contentAnalyzerStub{signal: uncertain}, &imageDownloaderStub{}, -1001))
		if err != nil {
			t.Fatal(err)
		}
		event := telegramEvent(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},` + body + `}}`)
		if err := p.Process(context.Background(), event); err != nil {
			t.Fatal(err)
		}
		assertNoShortPitch(t, s.outcome)
		if got := s.outcome; got.Decision.AuthorizedAction != ActionReview || len(got.Actions) != 0 {
			t.Fatalf("expected a review for %s, got %s", body, got.Decision.AuthorizedAction)
		}
	}
}

func TestShortAdRequiresModelEvidence(t *testing.T) {
	const jev = "model.jev_advertising"
	for _, tc := range []struct {
		name  string
		model detection.Signal
		want  ActionType
	}{
		{"uncertain", availableSignal(detection.SemanticMessageDetector, .90, .50, 0), ActionReview},
		{"unavailable", detection.Signal{Detector: detection.SemanticMessageDetector, Status: detection.StatusError}, ActionReview},
		{"profile", availableSignal(detection.SemanticProfileDetector, .96, .96, 1), ActionReview},
		{"weak evidence", availableSignal(jev, .99, .98, 0), ActionReview},
		{"low risk", availableSignal(jev, .89, .95, .5), ActionReview},
		{"below corroboration risk", availableSignal(jev, .949, .89, .5), ActionReview},
		{"below evidence threshold", availableSignal(jev, .96, .89, .49), ActionReview},
		{"uncertain category", availableSignal(jev, .96, .59, .5), ActionReview},
		{"strong support", availableSignal(jev, .95, .60, .5), ActionDeleteMessage},
		{"verified", availableSignal(detection.SemanticMessageDetector, .96, .96, 1), ActionDeleteMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			short := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: "Нужен один человек на перевозку, 5200р на руки"})
			if !slices.Contains(short.ReasonCodes, detection.ReasonShortSolicitation) {
				t.Fatal("expected a short pitch")
			}
			for _, signals := range [][]detection.Signal{{short, tc.model}, {tc.model, short}} {
				in := DecisionInput{Target: ActionTarget{Kind: TargetMessage}, HasMessageContent: true, Signals: signals}
				if got := NewDecisionEngine().Decide(in); got.AuthorizedAction != tc.want {
					t.Fatalf("want %s, got %s", tc.want, got.AuthorizedAction)
				}
			}
		})
	}
}

func TestShortAdCaptionStillUsesOCR(t *testing.T) {
	const pitch = "Нужен один человек на перевозку, 5200р на руки"
	const warning = "Осторожно, мошенники! Не переходите по ссылке"
	// The document is too large for the model. Only OCR can supply the warning.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		verdict := fmt.Sprintf(`{"message":{"verdict":"advertising","source":"caption","evidence":%q},"profile":{"verdict":"other","source":"","evidence":""}}`, pitch)
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "test", "choices": []any{map[string]any{
			"finish_reason": "stop", "message": map[string]string{"content": verdict},
		}}})
	}))
	defer server.Close()
	client, err := openrouter.NewClient(openrouter.ClientConfig{APIKey: "test", BaseURL: server.URL, Model: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ocrText string
		want    ActionType
	}{{warning, ActionReview}, {"", ActionBanUser}} {
		store := &recordingStore{}
		ocr := &imageTextExtractorStub{text: tc.ocrText}
		images := &imageDownloaderStub{}
		p, err := NewProcessor(store, &profileFetcherStub{}, detection.NewProfileDetector(),
			WithImageTextExtractor(ocr), WithContentAnalyzer(client, images, -1001), WithAdvertisingAutoban(-1001, client))
		if err != nil {
			t.Fatal(err)
		}
		event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"caption":%q,"document":{"file_id":"large","file_size":5100000,"mime_type":"image/png"}}}`, pitch))
		if err := p.Process(context.Background(), event); err != nil {
			t.Fatal(err)
		}
		got := store.outcome
		if ocr.calls != 1 || ocr.fileID != "large" || images.fileID != "" || got.Decision.AuthorizedAction != tc.want ||
			hasAction(got, ActionDeleteMessage) != (tc.want == ActionBanUser) || hasAction(got, ActionBanUser) != (tc.want == ActionBanUser) {
			t.Errorf("OCR calls=%d, image=%q, got %s (%d actions), want %s", ocr.calls, images.fileID, got.Decision.AuthorizedAction, len(got.Actions), tc.want)
		}
	}
}

func TestShortAdFallbackVerifierCanVetoButNotBan(t *testing.T) {
	const pitch = "Нужен один человек на перевозку, 5200р на руки"
	for _, confidence := range []float64{.60, .95} {
		for _, tc := range []struct {
			verdict detection.Signal
			want    ActionType
		}{
			{availableSignal(detection.SemanticMessageDetector, 0, 1, 0), ActionReview},
			{availableSignal(detection.SemanticMessageDetector, .96, .96, 1), ActionDeleteMessage},
		} {
			t.Run(fmt.Sprintf("%.2f/%s", confidence, tc.want), func(t *testing.T) {
				store := &recordingStore{}
				model := &contentAnalyzerStub{signal: detection.Signal{Detector: detection.SemanticMessageDetector, Status: detection.StatusError}}
				fallback := &semanticAdStub{signal: availableSignal("model.jev_advertising", .96, confidence, .50)}
				verify := &contentAnalyzerStub{signal: tc.verdict}
				p, err := NewProcessor(store, &profileFetcherStub{}, detection.NewProfileDetector(),
					WithContentAnalyzer(model, &imageDownloaderStub{}, -1001), WithSemanticAnalyzer(fallback), WithAdvertisingAutoban(-1001, verify),
					WithModerationOperations(-1001, []byte("test"), campaignStoreStub{}))
				if err != nil {
					t.Fatal(err)
				}
				event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":%q}}`, pitch))
				if err := p.Process(context.Background(), event); err != nil {
					t.Fatal(err)
				}
				got := store.outcome
				if verify.input.Message.Text != pitch || got.Decision.AuthorizedAction != tc.want || got.QueueReview != (tc.want == ActionReview) ||
					hasAction(got, ActionDeleteMessage) != (tc.want == ActionDeleteMessage) || hasAction(got, ActionBanUser) {
					t.Fatalf("checked=%v, got %s, actions=%d, want %s", verify.input.Message.Text == pitch, got.Decision.AuthorizedAction, len(got.Actions), tc.want)
				}
			})
		}
	}
}

func TestShortAdDoesNotMaskIndependentChannel(t *testing.T) {
	const offer = "Помогаем получить Официально Высшее и Среднее образование всего за 1-3 месяца! Подписывайся! https://example.com"
	channel := &detection.PersonalChannel{Title: "Высшее и среднее образование 1-2 месяца", RecentPosts: []string{offer}}
	for _, tc := range []struct {
		mode   string
		scoped bool
		want   ActionType
	}{
		{"STRICT", false, ActionDeleteMessage},
		{"STRICT", true, ActionBanUser},
		{"STANDARD", true, ActionReview},
	} {
		t.Run(fmt.Sprintf("%s/scoped=%t", tc.mode, tc.scoped), func(t *testing.T) {
			store := &recordingStore{}
			model, verify := &contentAnalyzerStub{}, &contentAnalyzerStub{}
			opts := []ProcessorOption{WithContentAnalyzer(model, &imageDownloaderStub{}, -1001),
				WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: tc.mode, AutomaticActionsEnabled: true, AutobanEnabled: true}})}
			if tc.scoped {
				opts = append(opts, WithAdvertisingAutoban(-1001, verify))
			}
			p, err := NewProcessor(store, &profileFetcherStub{profile: detection.Profile{PersonalChannel: channel}}, detection.NewProfileDetector(), opts...)
			if err != nil {
				t.Fatal(err)
			}
			event := telegramEvent(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":"Нужен один человек на перевозку, 5200р на руки"}}`)
			if err := p.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			got := store.outcome
			if got.Decision.AuthorizedAction != tc.want || hasAction(got, ActionDeleteMessage) != (tc.want != ActionReview) ||
				hasAction(got, ActionBanUser) != (tc.want == ActionBanUser) || verify.input.Message.Text != "" || (model.input.Message.Text != "") != (tc.mode == "STANDARD") {
				t.Fatalf("got %s, reason=%s actions=%d, want %s", got.Decision.AuthorizedAction, got.Decision.AuthorizationReason, len(got.Actions), tc.want)
			}
		})
	}
}

func TestShortAdRetriesTemporaryProfileFailure(t *testing.T) {
	store := &recordingStore{}
	outage := &telegramapi.APIError{ErrorCode: 503, Description: "unavailable"}
	fetcher := &profileFetcherStub{err: outage}
	p, err := NewProcessor(store, fetcher, detection.NewProfileDetector())
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":"Нужен один человек на перевозку, 5200р на руки"}}`)
	if err := p.Process(context.Background(), event); !errors.Is(err, outage) || store.event.EventID != "" {
		t.Fatalf("want profile retry before committing, got err=%v, decision=%s", err, store.outcome.Decision.AuthorizedAction)
	}
	fetcher.err = nil
	fetcher.profile.PersonalChannel = &detection.PersonalChannel{Title: "Высшее и среднее образование 1-2 месяца", RecentPosts: []string{"Помогаем получить официально высшее и среднее образование всего за 1-3 месяца! Подписывайся! https://example.com"}}
	if err := p.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if got := store.outcome; got.Decision.AuthorizationReason != ReasonConfirmedAdvertisingChannel || !hasAction(got, ActionDeleteMessage) {
		t.Fatalf("expected independent channel enforcement on redelivery, got %+v", got.Decision)
	}
}

func TestShortAdRetriesTemporaryContentFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		recover bool
	}{{"recovered", true}, {"expired", false}} {
		t.Run(tc.name, func(t *testing.T) {
			store := &recordingStore{}
			model := &contentAnalyzerStub{signal: detection.Signal{Detector: detection.SemanticMessageDetector, Status: detection.StatusError, ReasonCodes: []string{detection.ReasonOpenRouterTemporarilyUnavailable}}}
			fallback := &semanticAdStub{signal: detection.Signal{Detector: "model.jev_advertising", Status: detection.StatusError}}
			p, err := NewProcessor(store, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(model, &imageDownloaderStub{}, -1001), WithSemanticAnalyzer(fallback))
			if err != nil {
				t.Fatal(err)
			}
			at := func(when time.Time) string {
				return fmt.Sprintf(`{"message":{"message_id":7,"date":%d,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":"Нужен один человек на перевозку, 5200р на руки"}}`, when.Unix())
			}
			now := time.Now()
			if err := p.Process(context.Background(), telegramEvent(at(now))); !errors.Is(err, ErrContentUnavailable) || store.event.EventID != "" {
				t.Fatalf("want retry before terminal decision, got err=%v, decision=%s", err, store.outcome.Decision.AuthorizedAction)
			}
			want := ActionReview
			if tc.recover {
				model.signal = availableSignal(detection.SemanticMessageDetector, .96, .96, 1)
				want = ActionDeleteMessage
			} else {
				now = now.Add(-time.Minute)
			}
			if err := p.Process(context.Background(), telegramEvent(at(now))); err != nil {
				t.Fatal(err)
			}
			if got := store.outcome; got.Decision.AuthorizedAction != want || hasAction(got, ActionDeleteMessage) != tc.recover || hasAction(got, ActionBanUser) {
				t.Fatalf("got %+v, want %s", got.Decision, want)
			}
		})
	}
}
