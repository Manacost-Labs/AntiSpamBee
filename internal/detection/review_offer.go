package detection

import "strings"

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
	if strings.Contains(raw, "?") && strings.Contains(linkQuery.ReplaceAllString(raw, ""), "?") || containsAny(text, "не жми", "не нажми", "не кликай", "не покупай", "не заказывай", "не скачивай") {
		return false
	}
	click := containsOfferToken(text, "жми", "нажми", "кликай", "переходи", "подключайся", "скачай")
	contact := containsAny(text, "в лс", "в личку", "в личные", "пишите", "заказывайте", "ссылка в профиле", "ссылка в био") || compactOfferContactPattern.MatchString(raw) || containsLikelyLink(raw)
	if containsOfferToken(text, "vpn", "впн") && (click || containsAny(text, "обход глушилок", "обход блокировок", "без ограничений", "ссылка в профиле", "ссылка в био")) {
		return true
	}
	gambling := containsOfferToken(text, "казино", "букмекер", "букмекеры", "беттинг", "слоты") || containsAny(text, "ставки на спорт")
	if gambling && containsAny(text, "бонус", "фриспин", "промокод", "депозит") && (click || contact || containsAny(text, "промокод", "фриспин")) {
		return true
	}
	if !contact {
		return false
	}
	price := compactOfferPricePattern.MatchString(raw)
	currency := containsOfferToken(text, "руны", "рун", "голду", "алмазы", "кристаллы", "донат") || containsAny(text, "рунные камни", "рунных камней", "игровую валюту")
	trade := containsOfferToken(text, "продам", "продаю", "продажа", "купи", "купите", "покупай", "пополню")
	service := containsOfferToken(text, "доставка", "доставлю", "доставим", "ремонт", "отремонтирую", "услуги", "репетитор", "монтаж", "настройка")
	return currency && trade && (price || containsAny(text, "скидк", "дешевле")) || service && price
}

// MediaInvitation warrants review only when an attachment failed to decode.
func MediaInvitation(caption string) bool {
	text := normalize(caption)
	return containsAny(text, "ссылка в профиле", "ссылка в био", "пиши в лс", "пишите в лс", "жми по ссылке") && !IsAdDiscussion(MessageContent{Text: caption})
}
