package detection

import (
	"regexp"
	"strings"
)

const (
	ReasonRecruitmentSpam        = "RECRUITMENT_SPAM"
	ReasonEducationDocumentOffer = "EDUCATIONAL_DOCUMENT_OFFER"

	largePayment = `(?:[1-9][0-9]{3,6}|[1-9][0-9]{0,2} [0-9]{3})`
)

var (
	driverTripPayment  = regexp.MustCompile(`(?i)рейс от ` + largePayment + `(?:[[:punct:] ₽]|$)`)
	recruitmentPayout  = regexp.MustCompile(`(?i)возможность взять [1-9][0-9]? (?:ребят|человек|людей)[,; ]+(?:и )?получите по ` + largePayment + `(?:[[:punct:] ₽]|$)`)
	apartmentPayout    = regexp.MustCompile(`(?i)каждому (?:получится|по) ` + largePayment + `(?:[[:punct:] ₽]|$)`)
	expeditedEducation = regexp.MustCompile(`(?i)за [1-3](?: *[-–—−] *[1-3])? месяц(?:а|ев)?(?:[[:punct:] ]|$)`)
)

func isRecruitmentSpam(numberText, text string, hasContact bool) bool {
	deliveryRecruitment := containsAny(text, "нужны люди для доставк", "ищем людей для доставк",
		"нужны курьеры", "набираем курьеров", "требуются курьеры") &&
		containsAny(text, "за смену", "за рейс") && jobMoneyAmountPattern.MatchString(numberText) &&
		(hasContact || containsAny(text, "интересны детали", "начать можно уже сегодня"))
	paidDriverRecruitment := containsAny(text, "ищу водителя", "ищем водителя") &&
		containsAny(text, "с личным авто", "только с правами") &&
		driverTripPayment.MatchString(numberText) && containsAny(text, "аванс", "компенсация расходов")
	paidApartmentPickup := containsAny(text, "помочь забрать вещи", "помочь вывезти вещи") &&
		containsAny(text, "со съемной квартиры", "из съемной квартиры", "из арендованной квартиры") &&
		apartmentPayout.MatchString(numberText)
	return deliveryRecruitment || paidDriverRecruitment || paidApartmentPickup || recruitmentPayout.MatchString(numberText)
}

func isEducationDocumentOffer(numberText, text string, hasLink bool) bool {
	contact := hasLink || containsAny(text, "пишите в личку", "пишите в лс", "пиши в личку", "пиши в лс", "оформить заказ")
	if !contact {
		return false
	}
	if containsAny(text, "изготовим диплом", "оформим диплом без обучения", "продаем дипломы", "закажите диплом") {
		return true
	}
	if !containsAny(text, "высшее и среднее образование", "высшее образование", "среднее специальное образование", "среднее профессиональное образование", "диплом") {
		return false
	}
	return containsAny(text, "помогаем получить", "поможем получить", "оформим", "оформляем") &&
		(containsAny(text, "без обучения", "без учебы") || expeditedEducation.MatchString(numberText))
}

// Short pitches require corroboration from a model of the same message.
// They never independently justify an account ban or a profile decision.
const ReasonShortSolicitation = "SHORT_SOLICITATION"

const rublePayment = largePayment + `\s*(?:₽|р|руб(?:лей|ля|ль)?)`
const shortPay = `(?:` + rublePayment + `|[1-9][0-9]?\s*[кk])`
const earningsPay = `(?:` + rublePayment + `|[1-9][0-9]\s*[кk])`

var (
	invisibleSeparators = strings.NewReplacer("\u200b", "", "\u200c", "", "\u200d", "", "\ufeff", "")
	shortPayPattern     = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])` + shortPay + `(?:$|[^\pL\pN])`)
	earningsPitch       = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:делаю|зарабатываю|поднимаю|получаю) (?:от )?` + earningsPay + ` (?:за|в) (?:пол ?дня|день|сутки|час|вечер)(?: на кошах)?[^\pL\pN]+(?:могу научить|научу|расскажу как|пиши в лс)[^\pL\pN]*$`)
	// A bare "8к" can be a rating. Require a payment term directly before
	// abbreviated team rates or an explicit ruble denomination.
	teamRate     = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])(?:` + rublePayment + `|(?:оплата|плачу|платим|заплачу|зарплата|ставка|выплата)[ :—-]+(?:от )?[1-9][0-9]?\s*[кk]) (?:в день|за смену|за день|за час)(?:$|[^\pL])`)
	negatedPitch = regexp.MustCompile(`(?:^| )не (?:ищем|ищу|предлагаю|плачу|набираем|набираю|ведитесь|верьте)(?:$| )`)
	negatedNeed  = regexp.MustCompile(`(?:^| )не (?:нужен|нужны|нужна)(?:$| )`)
	// Scope "не нужны" to the subject of the offer. An optional
	// requirement in another clause does not negate recruitment.
	// Only nominative job and product nouns can be the subject of
	// "не нужны". In "опыт работы курьером" the subject is "опыт".
	offerSubject = regexp.MustCompile(`(?:^| )(?:(?:курьер|сотрудник|работник|менеджер|специалист)ы?|человек|водитель|водители|люди|ребята|команда|подработка|работа|работенка|заработок|предложени[ея]|ваканси[ия]|реклама|услуг[аи]|впн|vpn)(?: |$)`)
	// Reports can put the source before or after the quoted text, with
	// intervening words. Match receipt and reported speech as whole words
	// so an invitation such as "напишите мне в ЛС" still counts as a pitch.
	reportedPitch = regexp.MustCompile(`(?:^| )(?:` +
		`пришел|пришл[аои]|(?:приходи|прилете|прилета|поступи|получи|получа)л[аои]?|` +
		`приход(?:ит|ят)|прилета(?:ет|ют)|поступа(?:ет|ют)|` +
		`(?:присла|пересла|скину|отправи|кину|написа|писа|предложи|увиде)л(?:а|и)?|` +
		`пишет|пишут|присылают|рассылают|скидывают|предлагают|сообщение от` +
		`)(?:$| )`)
	teamPitch = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:ищу|ищем|набираю|набираем) [1-9][0-9]? (?:человек|человека|людей|ребят)(?:$|[^\pL])`)
)

func negatesOffer(raw, text string) bool {
	if negatedPitch.MatchString(text) {
		return true
	}
	if !negatedNeed.MatchString(text) {
		return false
	}
	// Outside an identifiable offer keep the conservative discussion guard.
	if !offerSubject.MatchString(text) && !vpnSpelling.MatchString(text) &&
		!containsOfferToken(text, "ищу", "ищем", "набираю", "набираем", "требуются", "требуется", "набор") {
		return true
	}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return strings.ContainsRune(".,;:!?…\r\n", r)
	}) {
		clause := normalize(part)
		if !negatedNeed.MatchString(clause) {
			continue
		}
		// The preceding noun matters if the requirement comes after
		// the pitch without punctuation ("нужны курьеры опыт не нужен").
		words := strings.Fields(clause)
		for i, word := range words {
			if word != "не" || i+1 == len(words) || !negatedNeed.MatchString("не "+words[i+1]) {
				continue
			}
			// Skip pronouns and adverbs between subject and predicate.
			// "Курьеры больше не нужны" negates the job, while
			// "опыт курьера больше не нужен" only waives experience.
			left := i - 1
			for left >= 0 && containsOfferToken(words[left], "нам", "мне", "никому", "ему", "ей", "вам", "уже", "больше", "теперь", "тоже", "совсем", "более", "вообще") {
				left--
			}
			if left < 0 && i+2 == len(words) {
				return true // an omitted subject can refer back to the offer
			}
			if left >= 0 && (offerSubject.MatchString(words[left]) || vpnSpelling.MatchString(words[left])) {
				return true
			}
			// A modifier may intervene ("не нужен один человек").
			right := strings.Join(words[i+2:min(i+6, len(words))], " ")
			if offerSubject.MatchString(right) || vpnSpelling.MatchString(right) {
				return true
			}
		}
	}
	return false
}

func shortSolicitation(value string, hasLink bool) bool {
	if len([]rune(value)) > 360 {
		return false
	}
	text := normalize(WithoutSalesAssurances(value))
	// Do not enforce a quoted pitch as if the person reporting it wrote it.
	if strings.ContainsAny(value, "«“„‘\"") || strings.HasPrefix(strings.TrimSpace(value), ">") ||
		compactOfferDiscussion(text) || IsPromotionWarning(value) ||
		negatesOffer(value, text) || reportedPitch.MatchString(text) ||
		containsOfferToken(text, "скам", "развод", "спам", "обман", "скамер", "скамеры", "реклама") ||
		containsAny(text, "кому еще такое", "что делать", "что думаете", "такое сообщение", "такие сообщения",
			"мошеннич", "мошенник", "разводят", "призовой фонд") {
		return false
	}
	if hasLink && containsAny(text, "скидка", "промокод", "распродажа") && containsToken(text, "закажите") {
		return true
	}
	contact := containsAny(text, "в лс", "в личку", "в личные", "в директ") || compactOfferContactPattern.MatchString(value)
	if contact && containsAny(text, "ищет менеджера", "ищем менеджера", "ищу менеджера", "нужен менеджер") &&
		containsAny(text, "для ведения канала", "для ведение канала", "вести канал", "для ведения группы") {
		return true
	}
	// Keep the original digits: normalize() folds 0 and 3 into Cyrillic letters.
	raw := strings.Join(strings.Fields(invisibleSeparators.Replace(value)), " ")
	if !shortPayPattern.MatchString(raw) {
		return false
	}
	// In game discussions "15к" may refer to a score or in-game resources.
	if containsAny(text, "в игре", "на рейд", "полях сражений", "фарм", "урона", "рейтинг", "турнир", "до старта", "до начала", "игрового золота", "в хс", "играем") ||
		containsOfferToken(text, "бг", "bg", "ммр", "mmr", "пати", "hearthstone", "хартстоун", "хс", "hs", "дпс", "dps") {
		return false
	}
	if teamPitch.MatchString(raw) && contact && teamRate.MatchString(raw) {
		return true
	}
	// Only a standalone invitation after the claimed earnings is a pitch.
	// "Могу научить играть ..." is a common offer to help other players.
	if earningsPitch.MatchString(raw) {
		return true
	}
	if containsAny(text, "работа на районе", "работа на дому", "работа из дома") && containsAny(text, "без вложений") &&
		containsAny(text, "за день", "в день", "за смену") {
		return true
	}
	if containsAny(text, "разгрузить вагон", "разгрузить фуру", "разгрузить машину", "на разгрузку") &&
		containsAny(text, "есть желающие", "нужны люди", "нужны ребята", "кто свободен") &&
		containsAny(text, "каждому по", "плачу", "на руки", "за смену") {
		return true
	}
	delivery := containsAny(text, "на доставку", "на перевозку", "на развоз", "развоз по району", "горящий развоз", "срочный развоз")
	recruiting := containsAny(text, "осталось одно место", "есть место", "кто свободен", "нужен один человек", "нужен человек", "нужны люди", "горящий развоз", "срочный развоз")
	payout := containsAny(text, "отдам", "на руки", "плачу", "без задержек", "за пару часов", "за смену", "за рейс", "оплата")
	return delivery && recruiting && payout
}
