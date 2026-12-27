package detection

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Renderings like «V.Р.N» and «в п н» survive ordinary word splitting.
// Require a transaction or direction to the advertiser in addition to the name.
var (
	// Keep punctuation after URLs, including a real trailing question.
	linkQuery         = regexp.MustCompile(`(?i)(?:https?://|(?:[a-z0-9-]+\.)+[a-z]{2,}/?)[^\s?«»“”„‘’"]*\?[^\s?«»“”„‘’"]+`)
	scamDenial        = regexp.MustCompile(`(?i)(^|[^\pL])(?:это\s+)?не\s+(?:скам|развод|обман|спам)([^\pL\pN]|$)`)
	scamQuestion      = regexp.MustCompile(`(?i)(?:^|[^\pL])не\s+(?:скам|развод|обман|спам)[^.!…?\r\n]*\?`)
	quickPayment      = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])(?:[1-9][0-9]{0,2}[.,][0-9]{3} *(?:₽|р|руб(?:лей|ля|ль)?)|[1-9][0-9]? *тыс(?:яч[аи]?)?)(?:$|[^\pL\pN])`)
	vpnPriceHandle    = regexp.MustCompile(`(?i)(?:^|_)vpn_?[1-9][0-9]{1,4}(?:rub|rubles|r)(?:_|$)`)
	negatedActivation = regexp.MustCompile(`(?:^| )не (?:подключай|подключи|скачай|скачивай|устанавливай|установи|переходи|пользуй|используй|получай)(?:сь|ся|те|тесь)?(?: |$)`)
	vpnSpelling       = regexp.MustCompile(`(?:[vν] [pр] ?n|[vν][pр] n|[vν][pр]n|в ?п ?н)(?:$| )`)
	rublePrice        = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])[1-9][0-9]{1,5}(?: [0-9]{3})?\s*(?:₽|р|руб(?:лей|ля|ль)?)(?:$|[^\pL\pN])`)
	paidTask          = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])(?:` + largePayment + `|[1-9][0-9]? ?[кk])(?:$|[^\pL\pN])`)
)

// SplitLeadingQuote consumes one balanced quotation, including nested
// guillemets. A separate trailing sentence is never part of that quote.
func SplitLeadingQuote(raw string) (body, rest string, ok bool) {
	open, size := utf8.DecodeRuneInString(raw)
	close := map[rune]rune{'«': '»', '“': '”', '„': '“', '‘': '’', '"': '"', '\'': '\''}[open]
	if close == 0 {
		return "", raw, false
	}
	depth := 1
	for i, r := range raw[size:] {
		switch r {
		case close:
			depth--
			if depth == 0 {
				return raw[size : size+i], raw[size+i+utf8.RuneLen(r):], true
			}
		case open:
			depth++
		}
	}
	return "", raw, false
}

// A quoted price, call to action or pitch can be the subject of a
// question. Quoting only a brand in an otherwise explicit ad is different.
func containsQuotedPitch(raw string) bool {
	for {
		i := strings.IndexAny(raw, "«“„‘\"'")
		if i < 0 {
			return false
		}
		body, rest, ok := SplitLeadingQuote(raw[i:])
		if !ok {
			return true
		}
		q := normalize(body)
		if containsLikelyLink(body) || compactOfferContactPattern.MatchString(body) ||
			rublePrice.MatchString(body) || paidTask.MatchString(body) || quickPayment.MatchString(body) ||
			vpnInvitation(q) || containsAny(q, "в лс", "в лич", "нужны", "ищем", "набираем", "продам", "закажи", "пишите", "подпишись", "бесплатн", "получи", "заработ", "подработ") {
			return true
		}
		raw = rest
	}
}

// WithoutSalesAssurances omits seller assurances from discussion and
// complaint cues, while preserving questions about scams. A question in
// another sentence ("Интересны детали?") does not make a seller's
// assurance a question. Remove only the denial from the discussion check.
func WithoutSalesAssurances(raw string) string {
	if !scamDenial.MatchString(raw) || scamQuestion.MatchString(raw) {
		return raw
	}
	return scamDenial.ReplaceAllString(raw, "$1 $2")
}

var thirdPartyOffer = regexp.MustCompile(`(?i)(?:^|[^\pL])(` +
	`по (?:его|е[её]|их) словам|(?:по словам|со слов) (?:автора|пользователя)|` +
	`(?:в )?(?:его|е[её]|их) (?:объявлени[еи]|сообщени[еи]|посте?)|от (?:него|не[её]|них) пришл[оаи]|` +
	`просит|просят|(?:по)?просил[аи]?|велел[аи]?|призыва(?:ет|ют)|предлага(?:ет|ют)|предложил[аи]?|` +
	`(?:при|пере)?слал[аи]?|присыла(?:ет|ют)|отправил[аи]?|скинул[аи]?|` +
	`рекламиру(?:ет|ют)|рекламировал[аи]?|говор(?:ит|ят)|пишет|пишут|написал[аи]?|сказал[аи]?|сказано|написано` +
	`)(?:$|[^\pL])`)

// OfferAttribution returns the byte range of the first third-party speech
// marker, or (-1, -1) when absent. Callers decide where the passage ends.
func OfferAttribution(text string) (int, int) {
	match := thirdPartyOffer.FindStringSubmatchIndex(text)
	if match == nil {
		return -1, -1
	}
	return match[2], match[3]
}

// Only associate a reporting verb with its own clause. Punctuation in
// URLs and a different sentence's invitation to DM are not report cues.
var reportURL = regexp.MustCompile(`(?i)https?://[^\s«»“”„"<>]+`)
var solicitationContact = regexp.MustCompile(`(?:^| )(?:на)?пиши(?:те)? (?:мне |нам )?в (?:лс|личку|личные сообщения)(?: |$)`)
var speechEnd = regexp.MustCompile(`[,;:.!?…«“„"\r\n]`)

func isReportedSpeech(raw, text string) bool {
	if !reportedPitch.MatchString(text) {
		return false
	}
	raw = reportURL.ReplaceAllString(raw, " ")
	start := 0
	for _, end := range speechEnd.FindAllStringIndex(raw, -1) {
		clause := normalize(raw[start:end[0]])
		if reportsReceipt(clause, strings.ContainsAny(raw[end[0]:end[1]], "«“„\":?")) {
			return true
		}
		start = end[1]
	}
	return reportsReceipt(normalize(raw[start:]), false)
}

func reportsReceipt(clause string, introducesText bool) bool {
	if !reportedPitch.MatchString(clause) {
		return false
	}
	clause = solicitationContact.ReplaceAllString(clause, " ")
	if containsAny(clause, "в лич", "в лс", "в чат", "мне ", "объявлени", "сообщени", "рекламу", "рассылают", "рассылку", "такое", "спам") {
		return true
	}
	// A receipt introducing pasted speech may have a trailing adverb
	// ("получил вчера: ..."). Testimonials describe a different object.
	return introducesText && !containsAny(clause, "оплату", "выплат", "деньги", "доступ", "клиент", "пользовател", "курьер", "подписк", "бонус", "скидк", "зарплат")
}

// IsAdDiscussion protects both local and semantic message evidence. An
// independent advertising channel is assessed separately.
func IsAdDiscussion(m MessageContent) bool {
	if m.HasBlockquote {
		return true
	}
	raw := strings.Join([]string{m.Text, m.Caption, m.OCRText}, " ")
	// A referral query is not a question about a quoted product.
	if strings.Contains(raw, "?") {
		raw = linkQuery.ReplaceAllStringFunc(raw, func(link string) string {
			// Keep the address and the sentence boundary after a referral query.
			base, _, _ := strings.Cut(link, "?")
			return base + link[len(strings.TrimRight(link, ".!…")):]
		})
	}
	raw = WithoutSalesAssurances(raw)
	text := normalize(raw)
	if containsAny(text, "оформить заказ", "сделать заказ", "как заказать", "где заказать", "как оплатить заказ") &&
		(containsOfferToken(text, "как", "где", "можно", "ли", "подскажите", "помогите", "получается", "почему") || strings.Contains(raw, "?")) {
		return true
	}
	if strings.Contains(raw, "?") && containsQuotedPitch(raw) {
		return true
	}
	if IsPromotionWarning(raw) || compactOfferDiscussion(text) || negatesOffer(raw, text) ||
		containsAny(text, "как пожаловаться", "пожалуйтесь", "типичный обман", "не покупайте", "это развод",
			"это скам", "не ведитесь", "не нажимайте", "что за спам", "осторожно скам",
			"кому еще такое", "кто еще получил", "кто то еще такое получил", "разбор мошен", "пример сообщения", "сообщение от незнакомца") ||
		strings.HasPrefix(strings.TrimSpace(raw), ">") {
		return true
	}
	if isReportedSpeech(raw, text) {
		return true
	}
	if containsOfferToken(text, "скам", "развод", "обман", "спам", "мошенники", "мошенник") &&
		strings.ContainsAny(raw, "?«“„\"") {
		return true
	}
	if vpnSpelling.MatchString(text) {
		// Scope "не" to the activation verb. Unrelated assurances (e.g.
		// "мы не храним логи") do not make an invitation a warning.
		if negatedActivation.MatchString(text) {
			return true
		}
		// Personal use or a past purchase alone does not invite others to sign up.
		if containsOfferToken(text, "купил", "купила", "купили", "оплатил", "оплатила", "покупал", "покупала", "пользуюсь", "пользуемся", "пользовался", "пользовалась", "использую", "установил", "установила", "установили", "скачал", "скачала", "скачали", "подключил", "подключила", "подключили") &&
			!explicitVPNPitch(text) && !m.HasLink && !containsLikelyLink(raw) && !compactOfferContactPattern.MatchString(raw) &&
			!containsAny(text, "в лс", "в лич", "в профиле", "в био") {
			return true
		}
		// Raw OCR and other unstructured sources lack entity offsets.
		// A moderator request must end this passage. Telegram messages
		// have their attributed spans removed before scoring.
		if start, end := OfferAttribution(raw); start >= 0 && !vpnInvitation(normalize(raw[:start])) {
			if request := removalRequest.FindStringIndex(raw[end:]); request != nil &&
				strings.TrimSpace(raw[end+request[1]:]) == "" && ContinuesVPNPitch(raw[end:end+request[0]]) {
				return true
			}
		}
		// A pitch may precede or follow a support question. Check all
		// non-question sentences, after excluding warnings and quotations.
		if invitation, _ := vpnInvitationSentences(raw); invitation && !containsQuotedPitch(raw) {
			return false
		}
		if strings.Contains(raw, "?") && !explicitVPNPitch(text) &&
			(containsOfferToken(text, "что", "отзывы", "мнения", "посоветуете", "скажете", "думаете") ||
				(!m.HasLink && !containsLikelyLink(raw) && !compactOfferContactPattern.MatchString(raw) &&
					!containsAny(text, "в лич", "в лс", "в профиле", "в био", "по ссылке", "пиши", "пишите"))) {
			return true
		}
		if containsOfferToken(text, "где", "какой", "какая", "какие", "куда", "почему", "ли", "откуда", "как") &&
			(strings.Contains(raw, "?") || containsAny(text, "скачать", "подключить", "установить", "настроить", "взять", "найти")) && !explicitVPNPitch(text) {
			return true
		}
		return containsAny(text, "у кого", "кто платит", "стоит ли", "кто может помочь", "как подключ", "как установ", "как скачать", "подскажите", "посоветуйте", "кто пробовал", "кто пользуется", "кто нибудь", "какой впн", "какой vpn", "не работает", "не подключается", "перестал работать", "кто еще", "работает ли", "еще работает", "у меня перестал", "помогите настроить", "у вас работает")
	}
	return false
}

const requestBreak = `[\s\p{Z}.!?,…;:—–-]`

var removalRequest = regexp.MustCompile(`(?i)(?:^|` + requestBreak + `+)(?:пожалуйста` + requestBreak + `+)?` +
	`(?:удалите|забаньте|заблокируйте|проверьте)\s+(?:его|е[её]|их|это|сообщение)` +
	`(?:` + requestBreak + `+(?:пожалуйста|спасибо))*` + `(?:$|` + requestBreak + `+)`)

// RemovalRequests returns byte ranges of moderator requests and adjacent
// punctuation. Callers must still establish authorship of the reported text.
func RemovalRequests(text string) [][]int {
	return removalRequest.FindAllStringIndex(text, -1)
}

var invitationEnd = regexp.MustCompile(`[?!…]|\.(?:\s|$)|[\r\n]`)

var listNumber = regexp.MustCompile(`^[0-9]{1,2}(?:[.)](?:[\s\p{Z}]+|$)|\x{fe0f}?\x{20e3})`)

// TrimOfferDecoration returns a comparison view only. Emoji sequences
// can include modifiers, variation selectors and joiners. Keep the
// original string for Telegram offsets, links and evidence.
func TrimOfferDecoration(s string) string {
	s = strings.TrimFunc(s, offerMarker)
	if number := listNumber.FindString(s); number != "" {
		s = strings.TrimLeftFunc(s[len(number):], offerMarker)
	}
	return s
}

// Never strip quotation marks, '>' or '@'.
func offerMarker(r rune) bool {
	return unicode.IsSpace(r) || unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r) ||
		unicode.Is(unicode.Pd, r) || (unicode.Is(unicode.Sm, r) && r != '>' && r != '<') ||
		strings.ContainsRune("•·‧*⁕⁌⁍", r) ||
		r == '\ufe0e' || r == '\ufe0f' || r == '\u200d' || r == '\u200b' || r == '\ufeff'
}

// A short product heading may be followed by the activation and its
// destination on separate lines. Only join an adjacent, directed
// invitation. A support question, a testimonial or an unrelated object
// ("подключись к турниру") cannot provide the missing product.
// A brand or plan can follow the product name.
// Short adjective phrases can describe a plan. The heading alone
// never establishes a pitch. A separate activation and target must follow.
var vpnHeading = regexp.MustCompile(`(?i)^(?:(?:наш|премиум|free|[\pL-]{2,}(?:ый|ой|ий)(?:\s+и)?)\s+){0,4}(?:vpn|впн)(?:$|[^\pL\pN_])`)

// IsVPNHeading defines the product boundary for both explicit invitations
// and reported speech. Neither a brand nor a line break changes ownership.
func IsVPNHeading(s string) bool {
	// A slash also separates a price from its billing period. Reject
	// actual destinations instead of treating punctuation as a link.
	if !vpnHeading.MatchString(TrimOfferDecoration(s)) || strings.ContainsAny(s, "?@") || containsLikelyLink(s) || strings.Contains(s, "://") {
		return false
	}
	text := normalize(s)
	return !vpnInvitation(text) && !containsAny(text, "еще работает", "все еще", "до сих пор") &&
		!containsOfferToken(text,
			"как", "где", "кто", "когда", "куда", "какой", "что", "почему", "зачем", "ли",
			"не", "перестал", "сломался", "пропал", "помогите", "подскажите", "посоветуйте",
			"мне", "меня", "вас", "купил", "купила", "скачал", "установил", "использую", "пользуюсь")
}

// IsVPNPlanDetail joins only terms of a plan to a preceding VPN
// heading. It cannot provide a product, destination or invitation.
func IsVPNPlanDetail(value string) bool {
	// The general spam normalizer folds digits such as 0 and 3 into
	// letters. Preserve them in prices and trial periods.
	text := strings.Join(strings.Fields(strings.Trim(TrimOfferDecoration(value), " \t\r\n.,;:!—–-")), " ")
	return vpnPlanDetail.MatchString(text)
}

const vpnPeriod = `(?:сутки|день|дня|дней|недел[юияь]|нед|месяц(?:а|ев)?|мес|год|года|лет)`

var vpnPlanDetail = regexp.MustCompile(`(?i)^(?:без (?:рекламы|лимитов|ограничений|блокировок|регистрации)|` +
	`(?:(?:первые|на|всего|за|от|бесплатно|пробный период|в) )?(?:(?:\d+ )?` + vpnPeriod + `(?: бесплатно)?|` +
	`\d+(?:[.,]\d+)? *(?:[₽$€]|р|руб(?:лей|ля)?|rub)\.?(?:(?: */ *| (?:в|за) )(?:\d+ )?` + vpnPeriod + `)?))$`)

// Parse the destination before folding punctuation. A label and its
// address may be joined by a colon, an arrow or a line break. Preserve
// the original address and reject invitations with a different object.
var activationTarget = regexp.MustCompile(`(?i)(?:https?://\S+|t\.me/\S+|@[a-z][a-z0-9_]{3,31}|в (?:лс|личку|профиле|био))(?:$|[\s,;!—–-])`)

// Accept modifiers of the activation itself, in either order relative
// to the link label. An object like "к турниру" changes the destination
// of the invitation and must not inherit an earlier VPN heading.
var activationLabel = regexp.MustCompile(`^(?:(?:` +
	`(?:прямо |уже )?(?:здесь(?: и сейчас)?|сейчас|сегодня|тут)|сразу|скорее|(?:совершенно |абсолютно )?бесплатно|` +
	`(?:за|в) (?:(?:один|одну|пару|\d+) )?(?:клик\pL*|минут\pL*|секунд\pL*)|` +
	`(?:прямо )?по (?:этой |данной )?(?:ссылке|кнопке|адресу)|через (?:этого |нашего )?(?:(?:telegram|телеграм|тг) )?бота|` +
	`к нему|в боте|ниже|внизу` +
	`)(?: |$))*$`)

func activationWords(value string) string {
	// Keep digits in activation times. General spam normalization
	// replaces 3 and 0 with letters, changing "за 30 секунд".
	words := strings.FieldsFunc(strings.ToLower(invisibleSeparators.Replace(value)), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
	return strings.Join(words, " ")
}

func activationInstruction(value string) bool {
	instruction := TrimOfferDecoration(value)
	if strings.HasPrefix(instruction, ">") {
		return false
	}
	verb, label, _ := strings.Cut(activationWords(instruction), " ")
	switch verb {
	case "скачай", "скачайте", "установи", "установите":
		if object, rest, _ := strings.Cut(label, " "); object == "приложение" || object == "клиент" {
			label = rest
		}
	}
	return vpnInvitation(verb) && activationLabel.MatchString(label)
}

func directedActivation(value string) bool {
	// A modifier of the invitation can come before or after its
	// destination. Validate both sides so another object cannot
	// borrow the product heading. Keep the original URL intact.
	s := strings.Join(strings.Fields(TrimOfferDecoration(value)), " ")
	target := activationTarget.FindStringIndex(s)
	return target != nil && activationInstruction(s[:target[0]]) && activationLabel.MatchString(activationWords(s[target[1]:]))
}

// A product heading, price and directed activation may be on adjacent
// lines. Return the narrower paid match separately so a mention or
// support question cannot gain independent evidence from the price.
func vpnInvitationSentences(raw string) (invitation, paidActivation bool) {
	var heading, reported, priced bool
	var pending string
	start := 0
	ends := invitationEnd.FindAllStringIndex(raw, -1)
	for _, end := range append(ends, []int{len(raw), len(raw)}) {
		clause := strings.TrimSpace(raw[start:end[0]])
		separator := raw[end[0]:end[1]]
		// Keep an introduction with the invitation on the next line.
		if strings.ContainsAny(separator, "\r\n") && strings.HasSuffix(clause, ":") {
			continue
		}
		start = end[1]
		// The period in a numbered item can look like a sentence end.
		if clause == "" || (strings.HasPrefix(separator, ".") && TrimOfferDecoration(clause+separator) == "") {
			continue
		}
		question := separator == "?"
		if !question && vpnInvitationSentence(clause) {
			return true, false
		}
		if heading && !question {
			if pending == "" && IsVPNPlanDetail(clause) {
				priced = priced || rublePrice.MatchString(clause)
				continue
			}
			if directedActivation(pending + clause) {
				return true, priced
			}
			// A bare verb may introduce an address on the next line.
			// Consume at most one more clause, and only a destination.
			if pending == "" && activationInstruction(clause) {
				pending = clause + " "
				continue
			}
		}
		pending = ""
		// A speaker introducing a series of questions is still the
		// source of the following title and activation.
		heading = !question && !reported && IsVPNHeading(clause)
		priced = heading && rublePrice.MatchString(clause)
		at, _ := OfferAttribution(clause)
		reported = at >= 0 || (reported && question)
	}
	return false, false
}

func vpnInvitationSentence(value string) bool {
	if at, _ := OfferAttribution(value); at >= 0 {
		value = value[:at]
	}
	text := normalize(value)
	return vpnSpelling.MatchString(text) && vpnInvitation(text) &&
		!containsOfferToken(text, "как", "почему", "где", "ли")
}

// An explicit invitation can direct users to a handle, DMs or a profile.
// Keep independent performance and savings claims on the existing rule.
func vpnInvitation(text string) bool {
	return containsOfferToken(text, "подключи", "подключите", "подключись", "подключитесь", "подключайся", "подключайтесь", "скачай", "скачайте", "установи", "установите", "переходи", "переходите") ||
		containsAny(text, "получи доступ", "получите доступ")
}

// ContinuesVPNPitch matches the activation step of an already
// attributed VPN offer. A generic invitation to buy or subscribe does
// not inherit the previous speaker's identity.
func ContinuesVPNPitch(value string) bool {
	text := normalize(reportURL.ReplaceAllString(value, " "))
	if !vpnInvitation(text) || containsOfferToken(text, "я", "мы", "нас", "мой", "моему", "наш", "нашему",
		"продам", "продаю", "предлагаю", "продаем", "предлагаем") {
		return false
	}
	if vpnSpelling.MatchString(text) {
		return true
	}
	// The product may be omitted in a bare "подключись <address>".
	// In a report the destination can occupy the following line.
	return directedActivation(value) || activationInstruction(value)
}

func explicitVPNPitch(text string) bool {
	return vpnInvitation(text) || containsAny(text, "забудь про блокировки", "зачем платить", "хватит платить", "сливать деньги", "летает telegram", "только у нас", "летают все соц", "работают все соц")
}

// HasServiceSubject identifies a separate product in a possible
// continuation of a vacancy. A topic alone never authorizes action.
func HasServiceSubject(value string) bool {
	return containsAny(normalize(value), "буст до легенды", "буст рейтинга", "буст аккаунта",
		"подниму рейтинг", "тренировки по", "смонтирую", "монтаж видео", "сделаю монтаж",
		"индивидуальные занятия", "предлагаем обучение игре")
}

// Each new match is provisional. The model must independently support
// advertising in this message. Never use a price or a bare handle alone.
func offeredDeal(raw string, linked bool) string {
	raw = strings.Join(strings.Fields(invisibleSeparators.Replace(raw)), " ")
	text := normalize(raw)
	contact := linked || compactOfferContactPattern.MatchString(raw) || containsAny(text, "в лс", "в лич", "в директ", "напиши мне", "пишите мне", "связь со мной", "ссылка в профиле", "по ссылке в профиле", "в шапке профиля", "в описании профиля", "подробности в профиле", "ссылка в био")
	price := rublePrice.MatchString(raw)
	if vpnSpelling.MatchString(text) &&
		((contact && (price || containsAny(text, "подключ", "пробн", "бесплатн", "без лимит", "без огранич", "без блокиров", "установи", "без рекламы", "наш vpn", "безлимит", "мой впн", "мой vpn", "стабильный", "быстрый", "премиум", "раздаю ключи", "забирай"))) ||
			(price && containsAny(text, "месяц", "в год", "подключ", "тариф", "подписк"))) {
		return ReasonVPNPromotion
	}
	quickJob := containsAny(foldConfusables(text), "быстрая работа", "легкая работа", "несложная работа", "простая работа", "разовая работа", "быстрая подработка", "простая подработка", "легкая подработка", "срочная подработка", "работенка", "работенку", "работа на пару часов", "работа на вечер", "подработка на вечер", "быстрый заработок", "легкие деньги")
	if quickJob && !rublePrice.MatchString(raw) && !quickPayment.MatchString(raw) &&
		containsAny(text, "рейтинг", "ммр", "mmr", "турнир", "мурлок", "в бг", "полях сражений", "очков") {
		return ""
	}
	periodOrPayout := containsAny(text, "в день", "за день", "на руки", "за смену", "за вечер", "за пару часов", "за час", "в неделю", "ежедневно")
	if quickJob && (shortPayPattern.MatchString(raw) || quickPayment.MatchString(raw) || paidTask.MatchString(raw) && (contact || periodOrPayout)) {
		return ReasonInformalJobOffer
	}
	if contact && (shortPayPattern.MatchString(raw) || paidTask.MatchString(raw) || quickPayment.MatchString(raw)) &&
		(containsAny(text, "заработок от", "зарабатывай", "подработка", "заработай", "оплата от", "доход от") && periodOrPayout ||
			containsAny(text, "работа на", "работа всего", "работы на") && containsAny(text, "оплата", "платим", "выплата", "плачу")) {
		return ReasonInformalJobOffer
	}
	if (contact && paidTask.MatchString(raw) && containsAny(text, "плачу за отзывы", "оплата за отзывы", "платим за отзывы", "ищу курьера", "ищем курьера", "нужен курьер", "нужны курьеры", "плачу за лайки", "плачу за подписки")) ||
		(contact && containsAny(text, "hiring now", "work from home", "working from home") && containsAny(text, "earn", "daily pay") && compactOfferPricePattern.MatchString(raw)) {
		return ReasonInformalJobOffer
	}
	if contact && price && HasServiceSubject(raw) {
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
