package moderation

import (
	"context"
	"errors"
	"strings"
	"testing"

	"antispambee/internal/detection"
)

func TestPollAndButtonTextReachesModeration(t *testing.T) {
	const ad = "Быстрая работенка 5000 рублей"
	for _, tc := range []struct {
		body string
		link bool
	}{
		{`"poll":{"question":"` + ad + `","options":[{"text":"Подробнее в ЛС"}]}`, false},
		{`"poll":{"question":"Выбирайте","options":[{"text":"` + ad + `"}]}`, false},
		{`"reply_markup":{"inline_keyboard":[[{"text":"` + ad + `","url":"https://example.com/ref"}]]}`, true},
	} {
		got := messageContent([]byte(`{"edited_message":{` + tc.body + `}}`))
		if !strings.Contains(got.Text, ad) || got.HasLink != tc.link || (tc.link && (len(got.URLs) != 1 || got.URLs[0] != "https://example.com/ref")) {
			t.Errorf("dropped visible content %+v", got)
		}
		st := &recordingStore{}
		model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, .96, .96, 1)}
		p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(model, &imageDownloaderStub{}, -1001))
		if err != nil {
			t.Fatal(err)
		}
		if err = p.Process(context.Background(), telegramEvent(`{"edited_message":{"message_id":19,"chat":{"type":"supergroup","id":-1001},"from":{"id":8},`+tc.body+`}}`)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(model.input.Message.Text, ad) || !hasAction(st.outcome, ActionDeleteMessage) {
			t.Error("confirmed poll/button pitch was missed")
		}
	}
}

type mediaReaderStub struct {
	imageTextExtractorStub
	recognized, kind, id string
	failed               bool
}

func (s *mediaReaderStub) ExtractMedia(_ context.Context, kind, id string) (string, error) {
	s.kind, s.id = kind, id
	if s.failed {
		return "", errors.New("bad media")
	}
	return s.recognized, nil
}

func TestPrivateMediaReviewUsesLocalTextOnly(t *testing.T) {
	for _, tc := range []struct{ kind, body string }{
		{"video", `"video":{"file_id":"f"}`},
		{"video", `"video_note":{"file_id":"f"}`},
		{"video", `"animation":{"file_id":"f"}`},
		{"video", `"animation":{"file_id":"f"},"document":{"file_id":"f","mime_type":"image/gif"}`},
		{"video", `"document":{"file_id":"f","mime_type":"image/gif"}`},
		{"video", `"document":{"file_id":"f","mime_type":"video/mp4"}`},
		{"audio", `"document":{"file_id":"f","mime_type":"audio/ogg"}`},
		{"audio", `"voice":{"file_id":"f"}`},
		{"audio", `"audio":{"file_id":"f"}`},
		{"pdf", `"document":{"file_id":"f","mime_type":"application/pdf"}`},
		{"sticker", `"sticker":{"file_id":"f"}`},
		{"video", `"sticker":{"file_id":"f","is_video":true,"thumbnail":{"file_id":"preview"}}`},
		{"sticker", `"sticker":{"file_id":"animated","is_animated":true,"thumbnail":{"file_id":"f"}}`},
	} {
		for _, input := range []struct {
			text         string
			review, fail bool
		}{
			{"быстрая работа пять тысяч рублей пишите в личку", true, false},
			{"подключайся к бесплатному ви пи эн ссылка в профиле", true, false},
			{"ОБХОД ГЛУШИЛОК VPN ЖМИ", true, false},
			{"VPN", strings.Contains(tc.body, `"sticker"`), false},
			{"К S\n‘VPN A)\n№ ` 15:36", strings.Contains(tc.body, `"sticker"`), false},
			{"У меня VPN не работает", false, false},
			{"OpenVPN", false, false},
			{"VPN?", false, false},
			{"ВПН НАЖМИ", true, false},
			{"Не жми на рекламу VPN", false, false},
			{"Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в лс", true, false},
			{"Всем привет как вам новая карта", false, false},
			{"", strings.Contains(tc.body, `"sticker"`), true},
		} {
			s := &recordingStore{}
			local := &mediaReaderStub{recognized: input.text, failed: input.fail}
			model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, 0, 1, 0)}
			p, err := NewProcessor(s, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(model, &imageDownloaderStub{}, -1001), WithImageTextExtractor(local), WithModerationOperations(-1001, []byte("test"), campaignStoreStub{}), WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ModeratorChatID: 501, ProtectionLevel: "STRICT", AutomaticActionsEnabled: true}}))
			if err != nil {
				t.Fatal(err)
			}
			event := telegramEvent(`{"message":{"message_id":19,"chat":{"type":"supergroup","id":-1001},"from":{"id":8},` + tc.body + `}}`)
			if err = p.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			out := s.outcome
			if local.kind != tc.kind || local.id != "f" || out.QueueReview != input.review || len(out.Actions) > 0 || (input.fail && out.Decision.AuthorizedAction != ActionReview) {
				t.Errorf("%s unexpected media route %q/%q card=%t decision=%s", tc.body, local.kind, local.id, out.QueueReview, out.Decision.AuthorizedAction)
			}
			if local.calls != 0 || len(model.input.Image) != 0 || model.input.Message.OCRText != "" || (out.Evidence != nil && out.Evidence.Message.OCRText != "") {
				t.Fatal("private transcript stored or sent to external classifier")
			}
		}
	}
}

func TestPollLocalRecruitmentMatchCannotSkipClassification(t *testing.T) {
	const pitch = "Нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Интересны детали?"
	st := &recordingStore{}
	model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, .96, .96, 1)}
	p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(model, &imageDownloaderStub{}, -1001))
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Process(context.Background(), telegramEvent(`{"message":{"message_id":19,"chat":{"type":"supergroup","id":-1001},"from":{"id":8},"poll":{"question":"`+pitch+`"}}}`)); err != nil {
		t.Fatal(err)
	}
	if !hasAction(st.outcome, ActionDeleteMessage) || !strings.Contains(model.input.Message.Text, pitch) {
		t.Error("poll recruitment rule preempted the required model confirmation")
	}
}

func TestNoMediaRecognitionOutsideOperationsChats(t *testing.T) {
	r := &mediaReaderStub{recognized: "быстрая работа пять тысяч рублей пишите в личку"}
	st := &recordingStore{}
	p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(), WithImageTextExtractor(r), WithModerationOperations(-1002, []byte("test"), campaignStoreStub{}))
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Process(context.Background(), telegramEvent(`{"message":{"message_id":19,"chat":{"type":"supergroup","id":-1001},"from":{"id":8},"voice":{"file_id":"f"}}}`)); err != nil {
		t.Fatal(err)
	}
	if r.id != "" || st.outcome.QueueReview || len(st.outcome.Actions) > 0 {
		t.Fatal("unconfigured voice processed")
	}
}

func TestChannelModelFallbackCannotOverrideQuoteInStandardMode(t *testing.T) {
	const docs = "Помогаем получить Официально Высшее и Среднее образование всего за 1-3 месяца! Подписывайся! https://example.com"
	st := &recordingStore{}
	model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, .96, .96, 1)}
	p, err := NewProcessor(st, &profileFetcherStub{profile: detection.Profile{PersonalChannel: &detection.PersonalChannel{RecentPosts: []string{docs}}}}, detection.NewProfileDetector(), WithContentAnalyzer(model, &imageDownloaderStub{}, -1001), WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STANDARD", AutomaticActionsEnabled: true}}))
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Process(context.Background(), telegramEvent(`{"message":{"message_id":19,"chat":{"type":"supergroup","id":-1001},"from":{"id":8},"text":"Ищу курьера, пишите в ЛС","entities":[{"type":"blockquote","offset":0,"length":24}]}}`)); err != nil {
		t.Fatal(err)
	}
	if len(st.outcome.Actions) > 0 || model.input.Message.Text == "" {
		t.Fatal("late classifier may not act on a quotation")
	}
}
