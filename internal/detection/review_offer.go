package detection

import (
	"regexp"
	"strings"
)

var (
	offerPhonePattern  = regexp.MustCompile(`\+[0-9][0-9 ()-]{8,20}[0-9]`)
	paidWordPattern    = regexp.MustCompile(`(?:^| )платн`)
)

// ReviewOffer is a local triage signal, never proof for deletion or a ban.
// Match each source independently so unrelated fields cannot form a pitch.
func ReviewOffer(m MessageContent) bool {
	if m.HasBlockquote || m.SharedReportPrefix {
		return false
	}
	for _, raw := range []string{m.Text, m.Caption, m.OCRText} {
		if raw == "" {
			continue
		}
		text := normalize(raw)
		if reviewPitch(raw, text) && !IsAdDiscussion(MessageContent{Text: raw}) {
			return true
		}
	}
	return false
}

func reviewPitch(raw, text string) bool {
	if strings.Contains(raw, "?") && strings.Contains(linkQuery.ReplaceAllString(raw, ""), "?") ||
		containsAny(text, "не жми", "не нажми", "не кликай", "не покупай", "не заказывай", "не скачивай",
			"не продаю", "не продам", "не куплю", "не скупаю") {
		return false
	}
	click := containsOfferToken(text, "жми", "нажми", "кликай", "переходи", "подключайся", "скачай")
	contact := containsAny(text,
		"в лс", "в личку", "в личные", "в директ", "пишите", "пиши", "обращайтесь",
		"заказывайте", "ссылка в профиле", "ссылка в био", "в шапке профиля",
		"в описании профиля", "подробности в профиле",
	) || compactOfferContactPattern.MatchString(raw) || containsLikelyLink(raw) || offerPhonePattern.MatchString(raw)
	if containsOfferToken(text, "vpn", "впн") && (click || containsAny(text, "обход глушилок", "обход блокировок", "без ограничений", "ссылка в профиле", "ссылка в био")) {
		return true
	}
	gambling := containsOfferToken(text, "казино", "букмекер", "букмекеры", "беттинг", "слоты") || containsAny(text, "ставки на спорт")
	if gambling && containsAny(text, "бонус", "фриспин", "промокод", "депозит") && (click || contact || containsAny(text, "промокод", "фриспин")) {
		return true
	}
	price := compactOfferPricePattern.MatchString(raw) || rublePrice.MatchString(raw)
	discount := containsAny(text, "скидк", "дешевле", "недорого", "выгодно", "прайс", "по низкой цене", "лучшие цены", "остались места")
	sellTrade := containsOfferToken(text,
		"продам", "продаю", "продаем", "продажа",
		"купи", "купите", "покупай", "покупайте",
		"пополню", "пополняю", "пополнение", "оформлю", "оформляю", "оформление",
	)
	trade := sellTrade || containsOfferToken(text,
		"распродажа", "куплю", "скупаю", "скупка", "выкуплю", "выкупаю",
	)
	sellerCue := trade || click || containsOfferToken(text,
		"сделаю", "оказываю", "предлагаю", "предлагаем", "выполню", "заказывайте", "прокачаю", "прокачаем", "забущу", "откалибрую", "настрою", "смонтирую", "доставлю", "доставим", "отремонтирую",
	) || containsAny(text, "ссылка в профиле", "ссылка в био", "прайс")
	buyerExperience := !sellerCue && containsOfferToken(text,
		"купил", "купила", "купили", "оплатил", "оплатила", "оплатили",
		"заказал", "заказала", "заказали", "оформил", "оформила", "оформили",
		"потратил", "потратила", "потратили", "заплатил", "заплатила", "заплатили",
		"покупал", "покупала", "покупали", "обошелся", "обошлась", "обошлось",
	)
	if buyerExperience {
		return false
	}
	if trade && contact && (price || discount) {
		return true
	}
	digitalGood := containsAny(text,
		"подписк", "подписок", "рунные камни", "рунных камней", "игровую валюту", "боевой пропуск",
		"ключи steam", "ключ steam", "гифт карт", "подарочн", "telegram premium", "телеграм премиум",
		"spotify", "netflix", "youtube premium", "discord nitro", "game pass", "ps plus", "chatgpt plus", "gpt plus",
	) || containsOfferToken(text, "руны", "рун", "голду", "алмазы", "кристаллы", "донат", "premium", "премиум", "nitro")
	if digitalGood && (sellTrade && (contact || price || discount) || trade && contact) {
		return true
	}
	subscriptionBrand := containsAny(text,
		"spotify", "netflix", "youtube", "telegram", "телеграм", "discord", "gpt", "chatgpt",
		"steam", "xbox", "playstation", "ps plus", "premium", "премиум", "nitro", "apple", "яндекс", "кинопоиск",
	)
	if containsOfferToken(text, "продажа", "продам", "продаю", "продаем", "оформление", "оформлю") &&
		containsAny(text, "подписк", "подписок") && subscriptionBrand {
		return true
	}
	if containsAny(text, "подписк", "подписок") && contact && (price || discount) {
		return true
	}
	gamingService := containsAny(text,
		"прокачк", "прокачаю", "прокачаем", "коучинг",
		"разбор партий", "разбор игр", "разбор реплеев", "прохождение арен", "прохождение рейд",
		"калибровк", "откалибрую", "подниму рейтинг", "апну рейтинг", "апну легенду",
		"обучение игре", "тренировки по", "фарм голды", "фарм золота",
	) || containsOfferToken(text, "буст", "буста", "бустом", "бустинг", "бустер", "забущу")
	explicitPaid := paidWordPattern.MatchString(foldConfusables(text)) || containsAny(text, "недорого", "прайс", "гарантия результата", "по предоплате")
	if gamingService && (explicitPaid || price || (contact && discount)) {
		return true
	}
	if !contact {
		return false
	}
	generalService := containsOfferToken(text,
		"доставка", "доставлю", "доставим", "ремонт", "отремонтирую",
		"услуги", "услуга", "репетитор", "монтаж", "смонтирую",
		"настройка", "настрою", "дизайн", "верстка", "клининг", "перевозки", "грузчики",
	) || containsAny(text, "на заказ", "под ключ", "консультаци")
	return generalService && (price || discount || explicitPaid)
}

// MediaInvitation warrants review only when an attachment failed to decode.
func MediaInvitation(caption string) bool {
	text := normalize(caption)
	return containsAny(text, "ссылка в профиле", "ссылка в био", "пиши в лс", "пишите в лс", "жми по ссылке") && !IsAdDiscussion(MessageContent{Text: caption})
}
