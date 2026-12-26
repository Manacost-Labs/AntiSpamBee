package detection

import (
	"regexp"
	"strings"
)

// Renderings like «V.Р.N» and «в п н» survive ordinary word splitting.
// Require a transaction or direction to the advertiser in addition to the name.
var (
	vpnPriceHandle = regexp.MustCompile(`(?i)(?:^|_)vpn_?[1-9][0-9]{1,4}(?:rub|rubles|r)(?:_|$)`)
	vpnSpelling    = regexp.MustCompile(`(?:[vν] [pр] ?n|[vν][pр] n|[vν][pр]n|в ?п ?н)(?:$| )`)
	rublePrice     = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])[1-9][0-9]{1,5}(?: [0-9]{3})?\s*(?:₽|р|руб(?:лей|ля|ль)?)(?:$|[^\pL\pN])`)
	paidTask       = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])(?:` + largePayment + `|[1-9][0-9]? ?[кk])(?:$|[^\pL\pN])`)
)

// IsAdDiscussion protects both local and semantic message evidence. An
// independent advertising channel is assessed separately.
func IsAdDiscussion(m MessageContent) bool {
	if m.HasBlockquote {
		return true
	}
	raw := strings.Join([]string{m.Text, m.Caption, m.OCRText}, " ")
	text := normalize(raw)
	if IsPromotionWarning(raw) || compactOfferDiscussion(text) || negatedPitch.MatchString(text) ||
		containsAny(text, "как пожаловаться", "пожалуйтесь", "типичный обман", "не покупайте", "это развод",
			"это скам", "это не развод", "это не скам", "не ведитесь", "не нажимайте", "что за спам", "осторожно скам",
			"кому еще такое", "кто еще получил", "кто то еще такое получил", "разбор мошен", "пример сообщения", "сообщение от незнакомца") ||
		strings.HasPrefix(strings.TrimSpace(raw), ">") {
		return true
	}
	if reportedPitch.MatchString(text) && (strings.ContainsAny(raw, "«“„\"?:") ||
		containsAny(text, "в лич", "в лс", "в чат", "мне ", "такое объявление", "такое сообщение", "такие сообщения", "рекламу", "рассылают")) {
		return true
	}
	if containsOfferToken(text, "скам", "развод", "обман", "спам", "мошенники", "мошенник") &&
		strings.ContainsAny(raw, "?«“„\"") {
		return true
	}
	if vpnSpelling.MatchString(text) {
		return containsAny(text, "у кого", "у вас", "у меня", "как подключ", "как установ", "как скачать", "подскажите", "посоветуйте", "кто пробовал", "кто пользуется", "кто нибудь", "какой впн", "какой vpn", "не работает", "не подключается", "перестал работать", "кто еще", "работает ли")
	}
	return false
}

// Each new match is provisional. The model must independently support
// advertising in this message. Never use a price or a bare handle alone.
func offeredDeal(raw string, linked bool) string {
	raw = strings.Join(strings.Fields(invisibleSeparators.Replace(raw)), " ")
	text := normalize(raw)
	contact := linked || compactOfferContactPattern.MatchString(raw) || containsAny(text, "в лс", "в лич", "в директ", "напиши мне", "пишите мне", "связь со мной", "ссылка в профиле", "в шапке профиля", "в описании профиля", "подробности в профиле", "ссылка в био")
	price := rublePrice.MatchString(raw)
	if vpnSpelling.MatchString(text) &&
		((contact && (price || containsAny(text, "подключ", "пробн", "бесплатн", "без лимит", "без огранич", "без блокиров", "установи", "без рекламы", "наш vpn", "безлимит", "мой впн", "мой vpn", "стабильный", "быстрый"))) ||
			(price && containsAny(text, "за месяц", "в месяц", "в год", "на месяц", "подключ", "тариф", "подписк"))) {
		return ReasonVPNPromotion
	}
	quickJob := containsAny(text, "быстрая работа", "легкая работа", "несложная работа", "простая работа", "разовая работа", "быстрая подработка", "легкая подработка", "срочная подработка", "работенка", "работенку", "работа на пару часов", "работа на вечер", "подработка на вечер", "быстрый заработок", "легкие деньги")
	if (quickJob && shortPayPattern.MatchString(raw)) ||
		(contact && paidTask.MatchString(raw) && containsAny(text, "плачу за отзывы", "оплата за отзывы", "платим за отзывы", "ищу курьера", "ищем курьера", "нужен курьер", "нужны курьеры", "плачу за лайки", "плачу за подписки")) ||
		(contact && containsAny(text, "hiring now", "work from home", "working from home") && containsAny(text, "earn", "daily pay") && compactOfferPricePattern.MatchString(raw)) {
		return ReasonInformalJobOffer
	}
	if contact && price && containsAny(text, "буст до легенды", "буст рейтинга", "буст аккаунта", "подниму рейтинг", "тренировки по", "смонтирую", "монтаж видео", "сделаю монтаж", "индивидуальные занятия") {
		return ReasonServiceOffer
	}
	if contact && containsOfferToken(text, "продам", "продаю", "продаем", "оформлю") && containsAny(text, "telegram premium", "телеграм премиум", "тг премиум", "подписку на", "подписки на") {
		return ReasonSubscriptionSale
	}
	if contact && containsAny(text, "пополняю баланс", "пополню баланс", "пополнение баланса") && containsAny(text, "комиссия", "комиссии", "процентов", "заказ") {
		return ReasonServiceOffer
	}
	if linked && ((price && containsAny(text, "получай", "получи", "забери") && containsAny(text, "за регистрацию", "по моей ссылке")) ||
		(containsAny(text, "бесплатные паки", "бесплатные наборы", "бесплатные скины") && containsAny(text, "забери", "получи") && containsAny(text, "переходи", "по ссылке"))) {
		return ReasonCommercialPromotion
	}
	return ""
}
