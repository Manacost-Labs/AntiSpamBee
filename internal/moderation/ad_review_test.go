package moderation

import (
	"context"
	"errors"
	"testing"

	"antispambee/internal/detection"
	"antispambee/internal/telegramapi"
)

type observedCampaigns struct{ seen []CampaignIndicator }

func (c *observedCampaigns) ObserveCampaign(_ context.Context, _ string, _ ActionTarget, v []CampaignIndicator, _ bool) ([]string, error) {
	c.seen = append(c.seen, v...)
	return nil, nil
}

func TestAdditionalAdReview(t *testing.T) {
	const sticker = `"sticker":{"file_id":"f","file_unique_id":"st1"}`
	const hello = `"text":"Всем привет"`
	for _, tc := range []struct {
		name, body, ocr, display, channel string
		fail, review                      bool
	}{
		{name: "partial", body: sticker, ocr: "ОБХОД ГЛУШИЛОК VPN", review: true},
		{name: "vpn referral", body: sticker, ocr: "VPN ЖМИ https://example.com/?offer=1", review: true},
		{name: "profile link", body: sticker, ocr: "VPN ССЫЛКА В ПРОФИЛЕ", review: true},
		{name: "vpn slogan", body: sticker, ocr: "VPN БЕЗ ОГРАНИЧЕНИЙ", review: true},
		{name: "bets", body: sticker, ocr: "СТАВКИ НА СПОРТ БОНУС 5000 ЖМИ", review: true},
		{name: "casino", body: sticker, ocr: "КАЗИНО 100 ФРИСПИНОВ ЖМИ", review: true},
		{name: "game", body: sticker, ocr: "КУПИ РУННЫЕ КАМНИ СО СКИДКОЙ 30% ПИШИ В ЛС", review: true},
		{name: "runes", body: `"text":"Продам руны Hearthstone за 500 рублей, пишите в ЛС"`, review: true},
		{name: "battle pass", body: `"text":"Продам боевой пропуск Hearthstone за 500 рублей, пишите в ЛС"`, review: true},
		{name: "steam keys", body: `"text":"Продам ключи Steam за 500 рублей, пишите в ЛС"`, review: true},
		{name: "buy runes", body: `"text":"Куплю руны Hearthstone за 500 рублей, пишите в ЛС"`, review: true},
		{name: "coaching", body: `"text":"Разбор партий Hearthstone за 500 рублей, пишите в ЛС"`, review: true},
		{name: "spotify", body: `"text":"Продажа подписок Spotify Premium"`, review: true},
		{name: "wow boost", body: `"text":"Платная прокачка WoW и прохождение арены"`, review: true},
		{name: "wow boost homoglyph", body: `"text":"Плaтная прокачка WoW"`, review: true},
		{name: "subscription pitch", body: `"text":"Подписка на месяц со скидкой. Остались места, пишите мне"`, review: true},
		{name: "delivery", body: `"text":"Доставка цветов за 999 рублей, пишите в ЛС"`, review: true},
		{name: "buyer repair story", body: `"text":"Я оплатил ремонт за 3000 рублей, пишите в ЛС, расскажу как всё прошло"`},
		{name: "buyer boost story", body: `"text":"Купил платную прокачку, зря потратил деньги"`},
		{name: "patch buff chat", body: `"text":"Этот патч сильно бустанул мага за 500 игр"`},
		{name: "free battle pass grind", body: `"text":"Бесплатная прокачка боевого пропуска"`},
		{name: "free coaching chat", body: `"text":"Бесплатный разбор партий для новичков"`},
		{name: "free delivery", body: `"text":"Бесплатная доставка, пишите в ЛС"`},
		{name: "casual buy pass", body: `"text":"Куплю боевой пропуск за 1500 рублей"`},
		{name: "sale mention", body: `"text":"На распродаже руны дешевле"`},
		{name: "display", body: hello, display: "ОБХОД ГЛУШИЛОК VPN ЖМИ", review: true},
		{name: "partial channel", body: hello, channel: "Быстрая работёнка 5000 рублей в ЛС", review: true},
		{name: "channel slogan", body: hello, channel: "VPN ССЫЛКА В ПРОФИЛЕ", review: true},
		{name: "contact", body: `"contact":{"first_name":"Бесплатный VPN подключайся https://example.com","phone_number":"123"}`, review: true},
		{name: "document", body: `"document":{"file_name":"Бесплатный VPN подключайся.pdf","file_id":"f","mime_type":"application/pdf"}`, review: true},
		{name: "video error with pitch", body: `"video":{"file_id":"f"},"caption":"Ссылка в профиле"`, fail: true, review: true},
		{name: "ordinary video error", body: `"video":{"file_id":"f"},"caption":"Новая карта"`, fail: true},
		{name: "normal channel", body: hello, channel: "Новые карты"},
		{name: "unreadable", body: sticker, fail: true, review: true},
		{name: "no preview", body: `"sticker":{"file_id":"f","is_animated":true}`, review: true},
		{name: "blank sticker", body: sticker},
		{name: "chat", body: sticker, ocr: "Мой VPN не работает"},
		{name: "warning", body: sticker, ocr: "Не жми на рекламу VPN"},
		{name: "discussion", body: `"text":"Как купить рунные камни за 500 рублей?"`},
		{name: "casino deck", body: `"text":"Казино маг, жми силу героя"`},
		{name: "free game", body: `"text":"Ищу игроков, призовой фонд 500 рублей, пишите в ЛС"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &recordingStore{}
			fetch := &profileFetcherStub{profile: detection.Profile{DisplayName: tc.display}}
			if tc.channel != "" {
				fetch.profile.PersonalChannel = &detection.PersonalChannel{Title: tc.channel}
				fetch.err = &telegramapi.APIError{ErrorCode: 403}
			}
			local := &mediaReaderStub{recognized: tc.ocr, failed: tc.fail}
			m := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, 0, 1, 0)}
			p, err := NewProcessor(s, fetch, detection.NewProfileDetector(), WithContentAnalyzer(m, &imageDownloaderStub{}, -1001), WithImageTextExtractor(local), WithModerationOperations(-1001, []byte("test"), &observedCampaigns{}), WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ModeratorChatID: 501, ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true}}))
			if err != nil {
				t.Fatal(err)
			}
			event := telegramEvent(`{"message":{"message_id":19,"chat":{"type":"supergroup","id":-1001},"from":{"id":8},` + tc.body + `}}`)
			if err = p.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			o := s.outcome
			if o.QueueReview != tc.review || len(o.Actions) > 0 || (tc.review && (o.Evidence == nil || o.Evidence.Policy.ModeratorChatID != 501)) {
				t.Errorf("decision=%s card=%v actions=%d", o.Decision.AuthorizedAction, o.QueueReview, len(o.Actions))
			}
			if tc.name == "partial" && (o.Evidence == nil || len(o.Evidence.CampaignTags) != 1) {
				t.Fatal("missing campaign binding")
			}
			if (tc.name == "contact" || tc.name == "document") && m.input.Message.Text != "" {
				t.Fatal("private metadata sent to model")
			}
			if m.input.Profile.PersonalChannel != nil || m.input.Profile.DisplayName != "" || m.input.Message.OCRText != "" {
				t.Fatal("private or incomplete evidence sent to model")
			}
			if tc.channel != "" {
				fetch.err = &telegramapi.APIError{ErrorCode: 503}
				if err = p.Process(context.Background(), event); !errors.Is(err, fetch.err) {
					t.Fatal("expected retry")
				}
			}
		})
	}
}

func TestRepeatedMediaIdentity(t *testing.T) {
	for _, kind := range []string{"sticker", "video", "video_note", "animation", "voice", "audio", "document"} {
		c := &observedCampaigns{}
		p, err := NewProcessor(&recordingStore{}, &profileFetcherStub{}, detection.NewProfileDetector(), WithModerationOperations(-1001, []byte("test"), c))
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"a", "b"} {
			extra := ""
			if kind == "document" {
				extra = `,"mime_type":"application/pdf"`
			}
			event := telegramEvent(`{"message":{"message_id":19,"chat":{"type":"supergroup","id":-1001},"from":{"id":8},"` + kind + `":{"file_id":"` + id + `","file_unique_id":"stable"` + extra + `}}}`)
			if err = p.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
		}
		if len(c.seen) != 2 || string(c.seen[0].Fingerprint) != string(c.seen[1].Fingerprint) {
			t.Errorf("missing stable %s campaign", kind)
		}
	}
}
