package moderation

import (
	"context"
	"encoding/json"
	"testing"

	"antispambee/internal/detection"
)

func coverageDecision(t *testing.T, text string, quoted bool, profile detection.Profile, signal detection.Signal, verify detection.Signal) Outcome {
	t.Helper()
	st := &recordingStore{}
	policy := CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}
	p, err := NewProcessor(st, &profileFetcherStub{profile: profile}, detection.NewProfileDetector(),
		WithContentAnalyzer(&contentAnalyzerStub{signal: signal}, &imageDownloaderStub{}, -1001),
		WithSemanticAnalyzer(&semanticAdStub{signal: availableSignal("model.jev_advertising", .98, .75, .5)}),
		WithAdvertisingAutoban(-1001, &contentAnalyzerStub{signal: verify}),
		WithPolicyStore(&communityPolicyStub{policy: policy}))
	if err != nil {
		t.Fatal(err)
	}
	message := map[string]any{"text": text, "from": map[string]any{"id": 42}, "message_id": 7, "chat": map[string]any{"id": -1001, "type": "supergroup"}}
	if quoted {
		message["entities"] = []map[string]any{{"type": "blockquote", "offset": 0, "length": len([]rune(text))}}
	}
	payload, err := json.Marshal(map[string]any{"message": message})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Process(context.Background(), telegramEvent(string(payload))); err != nil {
		t.Fatal(err)
	}
	return st.outcome
}

func TestAdDiscussionsNeverQueueEnforcement(t *testing.T) {
	for _, tc := range []struct {
		text   string
		quoted bool
	}{
		{"Вот каталог карт после патча https://example.com/cards", false},
		{"Где можно найти каталог карт Hearthstone? Я смотрю тут https://example.com/cards", false},
		{"У кого-нибудь работает бесплатный VPN по этой ссылке? https://example.com", false},
		{"Как подключить VPN для игры? https://example.com", false},
		{"Бесплатный VPN ещё работает? https://example.com", false},
		{"Кто может помочь установить VPN? https://example.com", false},
		{"Кто платит за VPN 99р/месяц? Стоит ли брать?", false},
		{"Купил VPN за 99₽ без ограничений", false},
		{"Пользуюсь бесплатным VPN без ограничений", false},
		{"Мой VPN за 99₽ без ограничений", false},
		{"В личку пришло: «Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в лс». Это скам?", false},
		{"В ЛС написали: «Продам аккаунт за 5000 рублей, пишите в ЛС». Это развод?", false},
		{"В ЛС написали: «Займ без отказа за 5 минут, оформить сейчас». Скам?", false},
		{"Как пожаловаться на сообщение «Сделаю сайт, пишите в личку»?", false},
		{"Никогда не покупайте аккаунты. «Продам аккаунт за 5000 рублей, пишите в ЛС» — типичный обман.", false},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в лс", true},
		{"Бесплатный VPN, подключайся https://example.com", true},
		{"Мне вчера предложили быструю работу за 5000 рублей. Это скам?", false},
		{"Быстрая работенка 5000 рублей? Кто-то еще такое получил?", false},
		{"Вчера за тренировку заплатил 900 рублей. Кто ещё играет?", false},
		{"Подскажите, как оплатить Telegram Premium за год?", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			other := availableSignal(detection.SemanticMessageDetector, 0, 1, 0)
			got := coverageDecision(t, tc.text, tc.quoted, detection.Profile{}, other, other)
			if len(got.Actions) != 0 {
				t.Errorf("discussion led to %s", got.Decision.AuthorizedAction)
			}
		})
	}
}

func TestPaidOffersWithCheckedMessageEvidence(t *testing.T) {
	for _, text := range []string{
		"Быстрая работенка 5000 рублей",
		"Быстрая работенка 5000 рублей, опыт не нужен",
		"Быстрая работенка 5000 рублей опыт не нужен",
		"Быстрая работенка 5000 рублей опыт работы не нужен",
		"Быстрая работенка 5000 рублей, первоначальные вложения не нужны",
		"Ищу 3 человека в команду, 5000 рублей в день, пишите в лс. Опыт не нужен.",
		"Нужен один человек на перевозку, 5200р на руки. Опыт не нужен!",
		"Нужен один человек на перевозку, 5200р на руки. Это не развод, плачу сразу!",
		"Быстрая работёнка 5.000 ₽",
		"Быcтpaя paбoтeнкa 5000 рублей",
		"Есть работёнка за 5 тысяч рублей. Пиши в лс",
		"Простая подработка — 5000 в день @test_offer",
		"Работёнка на пару часов, 5000 на руки. Кто готов?",
		"Работа на 2 часа. Оплата 5000р. @test_offer",
		"Заработок от 5000 в день, пиши в личку",
		"Быстрый V.P.N от 99₽/месяц, подключить можно у меня @vpn_test",
		"VPN 99р/месяц",
		"Премиум ВПН, забирай по ссылке в профиле",
		"Раздаю ключи от впн, пиши в личку",
		"Легкая подработка 5 000 рублей, подробности в профиле",
		"Быстрая работёнка, 5 000 ₽ за вечер. Пиши в лс",
		"Лёгкая подработка, от 5000р. Подробности в личку",
		"Есть работёнка на пару часов, 5000 руб, пишите мне",
		"Несложная работа за 5к, пишите в личку",
		"Плачу за отзывы на маркетплейсах, от 3000 в день, напиши мне",
		"Ищу курьера на вечер, заплачу 6500 за три часа, в личку",
		"Буст до легенды за 1500 рублей, заказы в личку",
		"Предлагаем обучение игре. 6500 рублей за час, пишите в ЛС @web_store",
		"Персональные тренировки по Hearthstone, 900 рублей за час. Запись в ЛС.",
		"Смонтирую ваш ролик за 2500 рублей, заказы в личку",
		"Продам подписку Telegram Premium на год, писать в личку",
		"Пополняю баланс Battle.net, комиссия 7%. Заказ в ЛС",
		"Получай 500 рублей за регистрацию по моей ссылке https://example.com",
		"Забери бесплатные паки для Hearthstone, переходи на https://example.com/gift",
		"Hiring now! Earn $150 daily working from home, contact us https://example.com",
		"В П Н без лимитов на месяц 99р @test_proxy",
		"ВПН за 150 рублей в месяц, пиши в лс",
		"V.P.N. 7 дней бесплатно @test_proxy",
		"VPN в шапке профиля. Подключение за минуту",
		"ВПН без ограничений, ссылка в профиле",
		"Наш VРN, пробный период по ссылке https://example.com",
	} {
		t.Run(text, func(t *testing.T) {
			failed := detection.Signal{Detector: detection.SemanticMessageDetector, Status: detection.StatusError}
			got := coverageDecision(t, text, false, detection.Profile{}, failed, failed)
			if !hasAction(got, ActionDeleteMessage) || hasAction(got, ActionBanUser) {
				t.Errorf("want corroborated deletion only, got %s", got.Decision.AuthorizedAction)
			}
			other := availableSignal(detection.SemanticMessageDetector, 0, 1, 0)
			got = coverageDecision(t, text, false, detection.Profile{}, other, other)
			if len(got.Actions) != 0 || got.Decision.AuthorizedAction != ActionReview {
				t.Errorf("want review on contrary verdict, got %s", got.Decision.AuthorizedAction)
			}
		})
	}
}

func TestReportedOffersStayProtectedEvenWhenModelsMisreadTheQuote(t *testing.T) {
	ad := availableSignal(detection.SemanticMessageDetector, .96, .96, 1)
	for _, text := range []string{"В личку пишут: «Сделаю сайт, пишите в личку». Скам?", "Мне пришло в ЛС: Быстрая работенка, 5000 рублей", "Прислали такое объявление — Бесплатный VPN, подключайся @test_proxy", "Как пожаловаться на сообщение «Сделаю сайт, пишите в личку»?", "Говорят, это мошенники: набор сотрудников, удаленная работа, пишите в ЛС"} {
		got := coverageDecision(t, text, false, detection.Profile{}, ad, ad)
		if len(got.Actions) != 0 {
			t.Errorf("automated action on reported speech %q", text)
		}
	}
	if got := coverageDecision(t, "Бесплатный VPN, подключайся https://example.com", true, detection.Profile{}, ad, ad); len(got.Actions) != 0 {
		t.Error("automatic action on Telegram quote")
	}
}

func TestVPNQuestionsAreNotProofOfAnAdvertisingChannel(t *testing.T) {
	other := availableSignal(detection.SemanticProfileDetector, 0, 1, 0)
	for _, text := range []string{"Как подключить VPN для игры? https://example.com", "У кого-нибудь работает бесплатный VPN по этой ссылке? https://example.com", "В П Н без лимитов на месяц 99р @test_proxy", "Подскажите, где взять бесплатный VPN? https://example.com"} {
		got := coverageDecision(t, "Обсуждаем колоду", false, detection.Profile{PersonalChannel: &detection.PersonalChannel{RecentPosts: []string{text}}}, other, other)
		if len(got.Actions) != 0 {
			t.Errorf("action on unconfirmed channel %q", text)
		}
	}
}

func TestProfileOfferTriggersReviewWhileUnrelatedMessageStaysSafe(t *testing.T) {
	const job = "Быстрая работёнка 5000 рублей в ЛС"
	clear := availableSignal(detection.SemanticProfileDetector, 0, 1, 0)
	yes := availableSignal(detection.SemanticProfileDetector, .96, .96, 1)
	yes.EvidenceExcerpt = job
	for _, profile := range []detection.Profile{{Bio: job}, {PersonalChannel: &detection.PersonalChannel{RecentPosts: []string{job}}}} {
		for _, tc := range []struct {
			a, b detection.Signal
			want ActionType
		}{{clear, clear, ActionReview}, {yes, clear, ActionReview}, {yes, yes, ActionBanUser}} {
			got := coverageDecision(t, "Добрый день", false, profile, tc.a, tc.b)
			if got.Decision.AuthorizedAction != tc.want || (len(got.Actions) > 0) != (tc.want == ActionBanUser) {
				t.Errorf("decision %s, expected %s", got.Decision.AuthorizedAction, tc.want)
			}
		}
	}
}

func TestPublicNameOfferIsReviewedWithoutSendingOrdinaryNames(t *testing.T) {
	for _, tc := range []struct {
		first, last string
		want        bool
	}{
		{"Быстрая работёнка", "5000 рублей в ЛС", true}, {"ВПН 99р/месяц", "Подключайся @free_vpn", true},
		{"Ищем людей, оплата 6500 рублей за смену,", "писать в ЛС", true},
		{"Требуются менеджеры", "оплата 6500 рублей за смену, писать в ЛС", true},
		{"Нужны люди для доставки заказов", "Оплата 13 000 рублей за смену. Пишите в ЛС", true},
		{"Ищем людей", "для игры в ЛС", false},
		{"Менеджер", "Пишите в ЛС", false},
		{"Григорий", "VPN", false}, {"Пётр", "Николаевич", false},
	} {
		store := &recordingStore{}
		model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, 0, 1, 0)}
		proc, err := NewProcessor(store, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(model, &imageDownloaderStub{}, -1001), WithModerationOperations(-1001, []byte("test"), campaignStoreStub{}))
		if err != nil {
			t.Fatal(err)
		}
		payload := `{"message":{"message_id":7,"from":{"id":42,"first_name":"` + tc.first + `","last_name":"` + tc.last + `"},"chat":{"type":"supergroup","id":-1001},"text":"Всем привет"}}`
		if err = proc.Process(context.Background(), telegramEvent(payload)); err != nil {
			t.Fatal(err)
		}
		out := store.outcome
		if model.input.Profile.DisplayName != "" {
			t.Fatal("display name passed to the content model")
		}
		if out.QueueReview != tc.want || len(out.Actions) > 0 {
			t.Errorf("%s reviewed=%v decision=%s", tc.first, out.QueueReview, out.Decision.AuthorizedAction)
		}
	}
}

func TestGroupSenderChatGetsNoticeWithoutPunishingPlaceholder(t *testing.T) {
	for _, tc := range []struct {
		sender   string
		expected bool
	}{{"-1001", false}, {"-1002", true}} {
		store := &recordingStore{}
		fetch := &profileFetcherStub{}
		p, err := NewProcessor(store, fetch, detection.NewProfileDetector(), WithModerationOperations(-1001, []byte("test"), campaignStoreStub{}), WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ModeratorChatID: 501, ProtectionLevel: "STRICT", AutomaticActionsEnabled: true}}))
		if err != nil {
			t.Fatal(err)
		}
		payload := `{"message":{"message_id":7,"from":{"id":123},"sender_chat":{"id":` + tc.sender + `,"type":"channel"},"chat":{"type":"supergroup","id":-1001},"text":"Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в лс"}}`
		if err := p.Process(context.Background(), telegramEvent(payload)); err != nil {
			t.Fatal(err)
		}
		out := store.outcome
		if len(out.Actions) > 0 || out.QueueReview != tc.expected || fetch.calls != 0 {
			t.Errorf("sender %s queue=%t actions=%d profile calls=%d", tc.sender, out.QueueReview, len(out.Actions), fetch.calls)
		}
	}
}

func TestDirectVPNInviteKeepsLocalProof(t *testing.T) {
	for _, text := range []string{"Бесплатный VPN, подключайся https://example.com", "Подключайся к нашему ВПН за 150 рублей в месяц https://example.com"} {
		for _, tc := range []struct {
			m    detection.MessageContent
			want ActionType
		}{
			{detection.MessageContent{Text: text}, ActionDeleteMessage},
			{detection.MessageContent{Text: text, Structured: true}, ActionReview},
			{detection.MessageContent{Text: text, HasBlockquote: true}, ActionReview},
			{detection.MessageContent{Text: "Мне в личку прислали: " + text}, ActionReview},
		} {
			signal := detection.NewMessageAdDetector().Analyze(tc.m)
			d := NewDecisionEngine().Decide(DecisionInput{Target: ActionTarget{Kind: TargetMessage, UserID: 1}, HasMessageContent: true, Signals: []detection.Signal{signal}})
			if d.AuthorizedAction != tc.want {
				t.Errorf("%+v: got %s want %s", tc.m, d.AuthorizedAction, tc.want)
			}
		}
	}
}

func TestQuotedQuestionsDoNotBecomeEndorsements(t *testing.T) {
	failed := detection.Signal{Detector: detection.SemanticMessageDetector, Status: detection.StatusError}
	yes := availableSignal(detection.SemanticMessageDetector, .96, .96, 1)
	for _, text := range []string{"«Быстрая работенка 5000 рублей» — это нормально?", "‘Быстрая работенка 5000 рублей’ — это нормально?", "“Бесплатный VPN, подключайся https://example.com” — это нормально?", "\"Наш VPN, переходи на https://example.com\" — что думаете?"} {
		for _, signal := range []detection.Signal{failed, yes} {
			if got := coverageDecision(t, text, false, detection.Profile{}, signal, signal); len(got.Actions) != 0 {
				t.Errorf("%q queued %s", text, got.Decision.AuthorizedAction)
			}
		}
	}
}

func TestGameRatingsAreNotPayOffers(t *testing.T) {
	for _, text := range []string{"Легкая работа, сегодня поднимаю 5к рейтинга в БГ. Пишите в ЛС", "Быстрая работенка, 5000 очков за вечер на полях сражений"} {
		s := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: text})
		if isShortPitch(s) {
			t.Errorf("rating treated as a paid pitch %q", text)
		}
	}
}

func TestStrongOffersRetainIndependentEvidence(t *testing.T) {
	for _, text := range []string{
		"Подключи бесплатный VPN https://example.com",
		"Не работает Telegram? Подключайся к бесплатному VPN https://example.com",
		"Не работает Telegram? Подключись к бесплатному VPN https://example.com",
		"Не работает Telegram? Подключитесь к бесплатному VPN https://example.com",
		"Подключитесь к бесплатному VPN https://example.com",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Личный автомобиль не нужен!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Опыт работы курьером не нужен!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Первые курьеры уже получили оплату!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Первые курьеры получили деньги, пишите в ЛС!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Первые курьеры получили деньги пишите в ЛС!",
		"Бесплатный VPN, подключайся https://example.com. Доступ уже получили 5000 пользователей пишите мне в ЛС!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите мне в ЛС. Все уже получили выплаты!",
		"Бесплатный VPN, подключайся https://example.com. Доступ уже получили 5000 пользователей!",
		"Бесплатный VPN, подключайся https://example.com/?offer=test. Доступ уже получили 5000 пользователей!",
		"Бесплатный VPN, подключайся https://example.com. Доступ уже получили 5000 пользователей! Есть вопросы?",
		"Бесплатный VPN, подключайся https://example.com. Вот что получили клиенты: месяц бесплатно!",
		"Бесплатный VPN, подключайся https://example.com. Клиенты пишут отзывы!",
		"Бесплатный VPN, подключайся https://example.com. К нам пришли тысячи клиентов!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Не нужны водительские права!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Права водителя не нужны!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Опыт курьера не нужен!",
		"Набираем курьеров. Оплата 13 000 рублей за смену. Пишите в ЛС. Опыт работы курьером не нужен!",
		"Ищем сотрудников, удаленная работа. 5000 рублей в день, пишите в ЛС. Опыт не нужен!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Стаж водителя больше не нужен!",
		"Бесплатный VPN, подключайся https://example.com. Аккаунт больше не нужен!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Не нужен опыт работы водителем!",
		"Бесплатный VPN, подключайся https://example.com. Подписка не нужна!",
		"Бесплатный VPN, подключайся https://example.com. Отдельный аккаунт не нужен!",
		"Не работает Telegram? Подключись к бесплатному VPN https://example.com. Есть вопросы? Пиши в ЛС!",
		"Не работает Telegram? Не работают звонки? Подключись к бесплатному VPN https://example.com. Вопросы? Пиши в ЛС!",
		"Подключись к бесплатному VPN https://example.com! Как скачать? Пиши в ЛС!",
		"Подключитесь к бесплатному VPN https://example.com. Как подключить? Пишите нам!",
		"Подключись к бесплатному VPN https://example.com/?ref=client! Как скачать? Пиши в ЛС!",
		"Бесплатный VPN, подключайся @vpn_test! Как установить? Пиши в ЛС!",
		"Подключись к бесплатному VPN https://example.com\nКак скачать? Пиши в ЛС!",
		"Не работает Telegram? Подключись к бесплатному VPN https://example.com! Как скачать? Пиши в ЛС!",
		"Не работает Telegram? Подключись к бесплатному VPN через @vpn_test! Нужна помощь? Пиши в лс!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Вам не нужен автомобиль!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Нам не нужны документы!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Не нужен опыт работы!",
		"Собственный транспорт не нужен. Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Нужны курьеры, не нужны свои инструменты, оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Смартфон и навигатор не нужны!",
		"Не работает Telegram? Подключитесь к бесплатному VPN https://example.com. Доступ к контактам не нужен!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Это не скам!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Опыт не нужен!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Интересны детали? Опыт не нужен, вложения не нужны!",
		"Не нужны документы, не нужны вложения, опыт не нужен! Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Не работает Telegram? Подключайся к бесплатному VPN https://example.com. Не нужны данные карты!",
		"Не работает Telegram? Подключайся к бесплатному VPN https://example.com. Номер телефона не нужен. Вложения не нужны!",
		"Не работает Telegram? Подключайся к бесплатному VPN https://example.com. Мы не храним логи!",
		"Не подключается Telegram? Подключайся к бесплатному VPN https://example.com.",
		"Не скачиваются файлы? Скачай бесплатный VPN https://example.com.",
		"Нужны курьеры опыт не нужен. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Нужны курьеры, оплата 13 000 рублей за смену. Интересны детали? Не нужны никакие документы!",
		"Нужны курьеры, опыт не нужен, оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Не нужны вложения. Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Подключайся к бесплатному VPN https://example.com. Не нужны данные карты!",
		"Подключайся к бесплатному VPN https://example.com. Не нужны ваши личные данные!",
		"Подключайся к бесплатному VPN https://example.com. Не нужны даже данные банковской карты!",
		"Подключайся к бесплатному VPN https://example.com, номер телефона не нужен!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Интересны детали? Это не скам, платим сразу!",
		"Не работает Telegram? Подключайся к бесплатному VPN https://example.com. Не развод, всё бесплатно!",
		"Нужны курьеры в «Доставку». Оплата 13 000 рублей за смену. Пишите в ЛС. Это не обман — оплата сразу!",
		"Подключайся к бесплатному VPN https://example.com. Это не развод!",
		"Нужны курьеры в «Доставку». Оплата 13 000 рублей за смену. Интересны детали? Это не скам!",
		"Не работает Telegram? Подключайся к бесплатному VPN https://example.com. Это не развод!",
		"Не работает Discord? Скачай бесплатный VPN @vpn_test",
		"Нужны курьеры в «Доставку». Оплата 13 000 рублей за смену. Интересны детали?",
		"Нужны курьеры в «Город доставки». Оплата 13 000 рублей за смену. Интересны детали?",
		"Бесплатный VPN, подключайся @vpn_test",
		"Подключи VPN за 99₽ в месяц, пиши в ЛС",
		"Подключи бесплатный VPN, подробности в профиле",
		"NordVPN — Бесплатный ВПН. Зачем платить 500 ₽ за тормозящий VPN, если есть этот? Хватит сливать деньги на подписку. VPN с которым летает Telegram — бесплатно https://example.com",
		"Быстрый VPN, с которым летают все соцсети. Только у нас https://example.com",
		"Получи доступ к бесплатному VPN https://example.com",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС",
		"Бесплатный VPN «Север», подключайся https://example.com/?ref=partner",
		"ВПН «Север» бесплатно, скачай t.me/example_bot?start=promo",
		"Кроссовки в наличии. Каталог и доставка https://example.com",
		"Лучшие цены на модели в нашем магазине https://example.com",
		"Подработка от 5000 рублей в день, пишите в лс",
	} {
		signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: text})
		d := NewDecisionEngine().Decide(DecisionInput{Target: ActionTarget{Kind: TargetMessage, UserID: 1}, HasMessageContent: true, Signals: []detection.Signal{signal}})
		if d.AuthorizedAction != ActionDeleteMessage {
			t.Errorf("%q lost local evidence: %v %v", text, d.AuthorizedAction, signal.ReasonCodes)
		}
		ad := availableSignal(detection.SemanticMessageDetector, .96, .96, 1)
		if got := coverageDecision(t, text, false, detection.Profile{}, ad, ad); !hasAction(got, ActionDeleteMessage) {
			t.Errorf("confirmed ad missed: %q", text)
		}
	}
}

func TestOrderingQuestionsNeverLeadToEnforcement(t *testing.T) {
	for _, text := range []string{
		"Как оформить заказ на https://example.com?",
		"Подскажите, где можно оформить заказ в этом магазине https://example.com",
		"Есть в наличии? Как оформить заказ на сайте магазина https://example.com?",
		"Можно ли оформить заказ с доставкой из этого каталога https://example.com?",
		"«Бесплатный VPN, подключайся https://example.com/?ref=promo» — это нормально?",
	} {
		for _, signal := range []detection.Signal{availableSignal(detection.SemanticMessageDetector, 0, 1, 0), availableSignal(detection.SemanticMessageDetector, .96, .96, 1)} {
			if got := coverageDecision(t, text, false, detection.Profile{}, signal, signal); len(got.Actions) != 0 {
				t.Errorf("question caused %s: %q", got.Decision.AuthorizedAction, text)
			}
		}
	}
}

func TestProfileLinkCannotSupplyIndependentChannelProof(t *testing.T) {
	other := availableSignal(detection.SemanticProfileDetector, 0, 1, 0)
	for _, post := range []string{"Где скачать VPN для игры?", "Где установить VPN для телефона?", "Кто знает, как мне подключить VPN?", "Нужен ли бесплатный VPN для стрима?", "Инструкция как скачать VPN", "Казино поменяло бонус за депозит", "Полезная статья про кредит без справок"} {
		profile := detection.Profile{PersonalChannel: &detection.PersonalChannel{RecentPosts: []string{post}, RecentPostHasLink: []bool{true}}}
		if got := coverageDecision(t, "Привет", false, profile, other, other); len(got.Actions) != 0 {
			t.Errorf("hidden link caused %s on %q", got.Decision.AuthorizedAction, post)
		}
	}
}

func TestScamQuestionsAndVPNDiscussions(t *testing.T) {
	for _, text := range []string{
		"«Подключись к бесплатному VPN https://example.com!» Как скачать? Пиши в ЛС!",
		"Не подключайтесь к бесплатному VPN https://example.com! Как скачать другой?",
		"Мне прислали: Подключись к бесплатному VPN https://example.com! Как скачать?",
		"Подключись к бесплатному VPN https://example.com! Это не развод? Как скачать?",
		"Подключись к бесплатному VPN https://example.com! Кто-нибудь ещё такое получил?",
		"Это не развод? Подключайся к бесплатному VPN https://example.com",
		"Не нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Нам не нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Курьеры не нужны. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Не работает Telegram? «Подключись к бесплатному VPN https://example.com». Это скам? Что делать?",
		"Я получил в ЛС: Бесплатный VPN, подключайся https://example.com",
		"Я получил вчера: Бесплатный VPN, подключайся https://example.com",
		"Вчера прислали вот это: Бесплатный VPN, подключайся https://example.com",
		"В ЛС кто-то пишет, что нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Получили вот это? Бесплатный VPN, подключайся https://example.com",
		"Вчера в личке получил вот это: Бесплатный VPN, подключайся https://example.com",
		"Получили такое сообщение? Бесплатный VPN, подключайся https://example.com",
		"Пришло в личку: Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Мне это прислали в чат",
		"Вчера получил: Бесплатный VPN, подключайся https://example.com",
		"Мне в личку написали: Бесплатный VPN, подключайся https://example.com",
		"Получил такое сообщение о работе. Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Получила сегодня в личных сообщениях: Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Не работает Telegram? Подключись к бесплатному VPN https://example.com? Это мне прислали.",
		"Не работает Telegram? Не подключайтесь к бесплатному VPN https://example.com! Есть вопросы? Пиши в лс!",
		"Не нужен мне бесплатный VPN https://example.com",
		"Не нужна подработка 5000 рублей в лс",
		"Мне не нужны ваши вакансии. Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Уже не нужны!",
		"Больше не нужны ни курьеры, ни водители. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Мне не нужна подработка 5000 рублей в ЛС",
		"Мне не нужен человек на перевозку, 5200р на руки",
		"Не нужны мне ваши предложения! Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС.",
		"Этот бесплатный VPN мне не нужен https://example.com",
		"Не работает Telegram? Не подключитесь к бесплатному VPN https://example.com",
		"Не нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Опыт не нужен!",
		"Мне не нужен бесплатный VPN без ограничений",
		"Не работает Telegram? Не подключайся к бесплатному VPN https://example.com. Не нужны данные карты!",
		"Не устанавливайте бесплатный VPN https://example.com",
		"Не скачивайте бесплатный VPN https://example.com",
		"Установил бесплатный VPN вчера",
		"Установила бесплатный VPN вчера",
		"Скачал бесплатный VPN вчера",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Это не скам, кто знает?",
		"Мне прислали: Нужны курьеры. Оплата 13 000 рублей за смену. Опыт не нужен!",
		"Не ведитесь! Подключайся к бесплатному VPN https://example.com. Не нужны данные карты!",
		"Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС. Это не скам?",
		"Мне прислали: Подключайся к бесплатному VPN https://example.com. Это не развод!",
		"Что скажете про бесплатный VPN без ограничений?",
		"Что думаете о бесплатном ВПН без ограничений?",
		"Бесплатный VPN без ограничений? Есть отзывы?",
	} {
		for _, score := range []float64{0, .96} {
			model := availableSignal(detection.SemanticMessageDetector, score, .96, 1)
			if got := coverageDecision(t, text, false, detection.Profile{}, model, model); len(got.Actions) != 0 {
				t.Errorf("%q queued %s", text, got.Decision.AuthorizedAction)
			}
		}
	}
}

func TestImplicitVPNRequiresIndependentSupport(t *testing.T) {
	for _, text := range []string{"Бесплатный VPN без ограничений", "ВПН без блокировок бесплатно", "Установил бесплатный VPN вчера", "Бесплатный VPN https://example.com"} {
		local := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: text})
		decision := NewDecisionEngine().Decide(DecisionInput{Target: ActionTarget{Kind: TargetMessage, UserID: 1}, HasMessageContent: true, Signals: []detection.Signal{local}})
		if decision.AuthorizedAction == ActionDeleteMessage || decision.AuthorizedAction == ActionBanUser {
			t.Errorf("rules alone enforced %q", text)
		}
		clear := availableSignal(detection.SemanticMessageDetector, 0, 1, 1)
		if got := coverageDecision(t, text, false, detection.Profile{}, clear, clear); len(got.Actions) != 0 {
			t.Errorf("benign verdict led to %s on %q", got.Decision.AuthorizedAction, text)
		}
		profile := detection.Profile{PersonalChannel: &detection.PersonalChannel{RecentPosts: []string{text, text}}}
		if got := coverageDecision(t, "Привет", false, profile, clear, clear); len(got.Actions) != 0 {
			t.Errorf("implicit channel led to %s on %q", got.Decision.AuthorizedAction, text)
		}
	}
	yes := availableSignal(detection.SemanticMessageDetector, .96, .96, 1)
	if got := coverageDecision(t, "Бесплатный VPN без ограничений", false, detection.Profile{}, yes, yes); !hasAction(got, ActionDeleteMessage) {
		t.Error("confirmed pitch missed")
	}
}

func TestVPNActivationBoundaries(t *testing.T) {
	const invite = "Подключись к бесплатному VPN https://example.com"
	ad := availableSignal(detection.SemanticMessageDetector, .96, .96, 1)
	for _, text := range []string{"Клиенты пишут отзывы. Не работает Telegram? " + invite, "Клиенты пишут отзывы. Не работает Telegram! " + invite} {
		if got := coverageDecision(t, text, false, detection.Profile{}, ad, ad); !hasAction(got, ActionDeleteMessage) {
			t.Errorf("unrelated testimonial suppressed %q", text)
		}
	}
	for _, text := range []string{
		"Он предлагает: Бесплатный VPN. " + invite + ". Удалите его!",
		"Он пишет:\nНе работает Telegram?\n\n" + invite + ". Удалите его!",
		"Он предлагает: " + invite + ". Удалите его!",
		"Он пишет:\r\n" + invite + ". Удалите его!",
		"По его словам, " + invite + ". Удалите его!",
	} {
		if got := coverageDecision(t, text, false, detection.Profile{}, ad, ad); len(got.Actions) > 0 {
			t.Errorf("attributed VPN complaint %q queued %s", text, got.Decision.AuthorizedAction)
		}
	}
	for _, sep := range []string{"? ", "! ", ". ", "… ", "\n", "\r\n", " — ", " – ", " - ", ": ", "; ", ", "} {
		for _, score := range []float64{0, .96} {
			model := availableSignal(detection.SemanticMessageDetector, score, .96, 1)
			text := "Не работает Telegram" + sep + invite
			if got := coverageDecision(t, text, false, detection.Profile{}, model, model); !hasAction(got, ActionDeleteMessage) || !hasAction(got, ActionBanUser) {
				t.Errorf("separator %q score %.2f lost activation %v", sep, score, got.Decision.AuthorizedAction)
			}
			for _, warning := range []string{
				"Не работает Telegram" + sep + "Не подключайтесь к бесплатному VPN https://example.com",
				"Мне прислали: " + text,
				"Не работает Telegram" + sep + "Он предлагает:\n" + invite,
				"Не работает Telegram" + sep + "Он предлагает: " + invite,
				"Не работает Telegram" + sep + "По его словам, " + invite,
				"Не работает Telegram" + sep + "«" + invite + "»",
				"Не работает Telegram" + sep + "Как подключить бесплатный VPN https://example.com?",
			} {
				if got := coverageDecision(t, warning, false, detection.Profile{}, model, model); len(got.Actions) != 0 {
					t.Errorf("warning %q score %.2f queued %s", warning, score, got.Decision.AuthorizedAction)
				}
			}
		}
	}
}

func TestInformalReportBounds(t *testing.T) {
	const complaint = "Он предлагает: подключись к бесплатному VPN https://example.com. Удалите его!"
	const multi = "Он пишет:\nНе работает Telegram? Не работают звонки? Подключись к бесплатному VPN https://example.com. Удалите его!"
	const job = "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"
	const sale = "Я продаю аккаунты за 6500 рублей в ЛС"
	for _, report := range []string{complaint, multi,
		"Он пишет: Ищете работу? Нужны курьеры за 13000 рублей за смену в ЛС. Удалите его!",
		"Он прислал: Нужна подработка? Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС. Удалите его!",
		"Он пишет: Нужен аккаунт? Продам аккаунт за 5000 рублей. Пишите в ЛС. Удалите его!",
		"Он пишет — Не работает Telegram? Подключись к бесплатному VPN https://example.com, удалите его!",
		"Он пишет мне в ЛС – Не работает Telegram? Подключись к бесплатному VPN https://example.com. Удалите его!",
		"Он пишет: Подключись к бесплатному VPN\nhttps://example.com. Удалите его!",
		"Он пишет: Подключись к бесплатному VPN. Ссылка https://example.com. Удалите его!",
		"Он пишет: Не работает телега? Не открываются чаты? Бесплатный VPN. Подключайся https://example.org. Удалите его!",
		"Он пишет:\nНе работает Telegram?\nБесплатный VPN «Север»\nПодключайся https://t.me/proxy_bot. Удалите его!",
		"Он пишет:\nНе работает Telegram?\nБесплатный ВПН «Север»\nПодключайся по ссылке https://t.me/proxy_bot. Удалите его!",
		"Он пишет: Не работает Telegram? Надёжный VPN. Подключайтесь\nhttps://t.me/proxy_bot. Удалите его!",
		"Он пишет: Не работает Telegram? Проблемы с интернетом? Попробуй бесплатный VPN https://example.com. Удалите его!",
		"Он пишет: Бесплатный VPN. Подключись к нему по ссылке https://example.com. Удалите его!",
		"Он пишет: Нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Интересны детали? Удалите его!",
		"Он предлагает: Подработка. 5000 рублей в ЛС. Удалите его!",
		"Он пишет: Продаю аккаунты. 5000 рублей. Пишите мне в ЛС. Удалите его!",
		"Он пишет: Продам аккаунт за 6500 рублей в ЛС. Удалите его!",
		"Он пишет: Нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Пишите в ЛС. Удалите его!",
		"Он предлагает: Быстрая работёнка 5000 рублей в ЛС, удалите его!",
		"Он пишет: Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС — удалите его!",
		"Он пишет:\nНе работает Telegram? Не скачиваются файлы? Подключись к бесплатному VPN https://example.com, удалите его!",
		"Он говорит: Сделаю сайт за 6500 рублей, пишите в ЛС. Удалите его!",
		"Он предлагает: Не открываются сайты? Телеграм заблокирован? Не работают звонки? Пропадает связь? Подключись к бесплатному VPN https://example.com. Удалите его!",
		"Он предлагает: подключись к бесплатному VPN https://example.com, удалите его!",
		"Он предлагает: подключись к бесплатному VPN https://example.com. Пожалуйста, удалите его!",
		"Он предлагает: подключись к бесплатному VPN https://example.com. Удалите его, пожалуйста!",
		"Он пишет: Подключись к бесплатному VPN https://example.com. Есть вопросы? Пиши в ЛС! Удалите его!",
	} {
		for _, score := range []float64{0, .96} {
			model := availableSignal(detection.SemanticMessageDetector, score, .96, 1)
			for _, note := range []string{"", " Спасибо!", " Он уже обманул людей.", " Сообщите, когда проверите."} {
				if out := coverageDecision(t, report+note, false, detection.Profile{}, model, model); len(out.Actions) > 0 {
					t.Errorf("complaint %q led to %s", report+note, out.Decision.AuthorizedAction)
				}
			}
			for _, ad := range []string{job, sale, "Подключись к бесплатному VPN https://example.net"} {
				for _, message := range []string{report + " " + ad, ad + ".\n" + report} {
					kept, _ := authoredText(message, "", nil)
					if reportSource(kept) != reportSource(ad) {
						t.Errorf("retained %q, want only %q", kept, ad)
					}
					out := coverageDecision(t, message, false, detection.Profile{}, model, model)
					if !hasAction(out, ActionDeleteMessage) || !hasAction(out, ActionBanUser) {
						t.Errorf("independent ad %q got %s", message, out.Decision.AuthorizedAction)
					}
				}
			}
		}
	}
}

func TestInformalReportLinks(t *testing.T) {
	for _, subject := range []string{"подключись к бесплатному VPN", "продам аккаунт за 6500 рублей", "подработка от 6500 рублей", "сделаю сайт за 6500 рублей"} {
		before := "👋 Он предлагает: " + subject + " "
		header := before + "здесь. Удалите его!\r\n"
		const ad = "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите сюда"
		for _, field := range []string{"text", "caption"} {
			key := "entities"
			if field == "caption" {
				key = "caption_entities"
			}
			for _, tailLink := range []bool{false, true} {
				links := []messageEntity{{Type: "text_link", Offset: unitsLen(before), Length: 5, URL: "https://reported.example"}}
				if tailLink {
					links = append(links, messageEntity{Type: "text_link", Offset: unitsLen(header+ad) - 4, Length: 4, URL: "https://new.example"})
				}
				payload, err := json.Marshal(map[string]any{"message": map[string]any{field: header + ad, key: links}})
				if err != nil {
					t.Fatal(err)
				}
				got := messageContent(payload)
				if got.Text+got.Caption != ad || got.HasLink != tailLink || (tailLink && (len(got.URLs) != 1 || got.URLs[0] != "https://new.example")) {
					t.Errorf("%s tailLink=%t content=%+v", field, tailLink, got)
				}
			}
		}
	}
}

func TestVPNWrappedActivation(t *testing.T) {
	const header = "Не работает Telegram?\nБесплатный VPN"
	const join = "Подключайся https://t.me/proxy_bot"
	for _, score := range []float64{0, .96} {
		model := availableSignal(detection.SemanticMessageDetector, score, .96, 1)
		for _, offer := range []string{
			header + "\nПодключись https://example.com прямо сейчас",
			header + "\nСкачай приложение https://example.com",
			header + "\nСкачай приложение по ссылке: @vpn_bot прямо сейчас",
			header + "\nПодключись бесплатно по этой ссылке https://t.me/proxy_bot",
			header + "\nПодключайся уже сегодня в один клик: @proxy_bot",
			header + "\nПодключись за одну минуту через бота: @proxy_bot",
			header + "\nПодключись за 30 секунд через Telegram-бота: @proxy_bot",
			header + "\nПодключись прямо по ссылке https://t.me/proxy_bot",
			header + "\nПодключись за 3 минуты по кнопке: @proxy_bot",
			header + "\nПодключись здесь и сейчас через нашего бота: @proxy_bot",
			"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\nПодключайся прямо сейчас по ссылке: https://t.me/proxy_bot ✅",
			header + "\nПодключись прямо сейчас через бота: @proxy_bot",
			header + "\nПодключись по ссылке ниже прямо сейчас:\n@proxy_bot",
			"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\nПодключайся по ссылке: https://t.me/proxy_bot",
			header + "\nПодключайся по ссылке:https://t.me/proxy_bot",
			header + "\nПодключайся по ссылке: 👇🏻 https://t.me/proxy_bot",
			header + "\nПодключайся по ссылке ниже — https://t.me/proxy_bot",
			header + "\n1) Подключись по ссылке: https://t.me/proxy_bot",
			"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\nПодключайся по ссылке: https://t.me/proxy_bot ✅",
			header + "\nПодключись через бота: @proxy_bot 🔥⚡️",
			header + "\nПодключись через бота:\n@proxy_bot 👍🏻",
			header + "\nПодключайся здесь: @proxy_bot",
			header + "\nПодключись через бота:\n@proxy_bot",
			header + "\n" + join, header + "\r\n\r\n" + join, header + ". " + join, header + "!\nПодключись @proxy_bot",
			header + " на месяц\n" + join, header + " Север\n" + join, header + " на 30 дней\n" + join,
			header + " «Север» на месяц\n" + join, header + " на неделю бесплатно\n" + join,
			"Не работает Telegram?\nБыстрый VPN за 99₽/месяц\n" + join,
			"Не работает Telegram?\n⚡️ Быстрый VPN за 99₽/месяц\n" + join,
			"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\n" + join,
			"Не работает Telegram?\n1) Скоростной VPN за 99₽/месяц\n" + join,
			"Не работает Telegram?\n1️⃣ Премиум VPN за 99₽/месяц\n" + join,
			"Не работает Telegram?\n1. Сверхбыстрый и надёжный VPN за 99₽/месяц\n" + join,
			"Не работает Telegram?\n− Быстрый VPN за 99₽/месяц\n→ Подключись @proxy_bot",
			"Не работает Telegram?\n– Быстрый VPN\n• 99₽/месяц\n* Подключись @proxy_bot",
			"Не работает Telegram?\n- Бесплатный VPN\n· Подключись @proxy_bot",
			"Не работает Telegram?\n📣\uFE0E Быстрый VPN\n💰 99₽/месяц\n👉🏻 Подключись ➡️ @proxy_bot",
			"Не работает Telegram?\nВПН 150 руб / мес.\n" + join,
			"Не работает Telegram?\nВПН 150 руб / мес.\nПодключись @proxy_bot",
			"Не работает Telegram?\nВПН 150 руб / мес.\nПодключайтесь\nhttps://example.com",
			"Не работает Telegram?\nБыстрый VPN\n300 ₽/год\n" + join,
			header + "\nПодключайтесь\nhttps://t.me/proxy_bot", header + "\nПодключайся по ссылке https://t.me/proxy_bot?start=test",
			header + "\nПодключайся!\nhttps://t.me/proxy_bot", header + "\nПодключайся по ссылке\nhttps://t.me/proxy_bot",
			"Не работает Telegram?\nБесплатный ВПН\nПереходи t.me/proxy_bot", "Не работает Telegram? Бесплатный VPN «Север»!\n" + join,
			"Быстрый VPN\n" + join + "! Как скачать? Пишите нам!",
		} {
			got := coverageDecision(t, offer, false, detection.Profile{}, model, model)
			if !hasAction(got, ActionDeleteMessage) || !hasAction(got, ActionBanUser) {
				t.Errorf("offer %q score %.2f got %s", offer, score, got.Decision.AuthorizedAction)
			}
		}
		for _, discussion := range []string{
			"Не работает Telegram?\n«Бесплатный VPN\n" + join + "»", header + "\nНе подключайся https://t.me/proxy_bot",
			"Не работает Telegram?\nОн пишет:\nБесплатный VPN\n" + join, "Он предлагает:\n" + header + "\n" + join,
			"Мне прислали: " + header + "\n" + join, header + "\nКак подключиться https://t.me/proxy_bot?",
			"Не работает Telegram?\nБесплатный VPN?\n" + join, header + "\nПодключайся к турниру https://example.com",
			"Не работает Telegram?\nГде скачать бесплатный VPN\n" + join, header + "\n" + join + "?",
			"Не работает Telegram?\n1. Какой VPN за 99₽/месяц\n" + join,
			"Не работает Telegram?\n• Посоветуйте рабочий VPN за 99₽/месяц\n" + join,
			"Не работает Telegram?\n→ Мой VPN за 99₽/месяц сломался\n" + join,
			header + "\nПодключись прямо сейчас к турниру по ссылке: https://example.com",
			header + "\nНе подключайся прямо сейчас по ссылке: https://example.com",
			header + "\nПодключись к турниру по ссылке: https://example.com",
			header + "\nНе подключайся по ссылке: https://example.com",
			header + "\nПодключиться по ссылке: https://example.com?",
			header + "\nПодключись по ссылке: https://example.com к турниру ✅",
			header + "\nНе подключайся по ссылке: https://example.com ⚠️",
			header + "\nНужна помощь с игрой.\n" + join,
			header + " у меня сломался\n" + join, header + " не подключается\n" + join,
			header + " кто пробовал\n" + join, header + " скачал вчера\n" + join,
			header + " за 99₽/месяц работает ли\n" + join, header + " https://example.com/plan\n" + join,
			header + " t.me/vpn_info\n" + join,
			"Не работает Telegram?\n⚡️ Быстрый VPN за 99₽/месяц\n⛔️ Не подключайся https://t.me/proxy_bot",
			"Не работает Telegram?\n⚡️ Быстрый VPN за 99₽/месяц?\n" + join,
			"Мне прислали: Не работает Telegram?\nВПН 150 руб / мес.\nПодключись @proxy_bot",
			"Не работает Telegram?\nВПН 150 руб / мес.\nНе подключись @proxy_bot",
			"Не работает Telegram?\nВПН 150 руб / мес.\nПодключись к турниру @proxy_bot",
		} {
			if got := coverageDecision(t, discussion, false, detection.Profile{}, model, model); len(got.Actions) != 0 {
				t.Errorf("discussion %q score %.2f got %s", discussion, score, got.Decision.AuthorizedAction)
			}
		}
	}
}
