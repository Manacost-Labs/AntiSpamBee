package moderation

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"antispambee/internal/detection"
	"antispambee/internal/telegramapi"
)

type messageEntity = telegramapi.MessageEntity

func unitsLen(s string) int { return len(utf16.Encode([]rune(s))) }

// A pasted sentence often loses its final punctuation when a comment
// follows. Normalize the reference only, keeping Telegram offsets intact.
func reportSource(value string) string {
	return strings.TrimRight(strings.Join(strings.Fields(value), " "), " .!?…,;:—–。！？")
}

func sameReportText(text, original string) bool {
	source := reportSource(original)
	return source != "" && strings.EqualFold(reportSource(text), source)
}

const complaintWords = `(?:(?:это|опять|снова|тут|здесь|вот|явно)\s+)*(?:спам|скам|реклама|мошенничество|мошенник(?:и)?|spam|scam)`

var (
	reportPrefix = regexp.MustCompile(`(?i)^\s*` + complaintWords + `(?:[\s.!?…:—–,-]+|$)`)
	reportLabel  = regexp.MustCompile(`(?i)^[\s.!?…:—–,-]*(?:` + complaintWords + `)?[\s.!?…:—–,-]*$`)
)

// A copy can be surrounded by free-form comments. Match the intact
// source before applying entity offsets. Neither a fragment of a word
// nor the beginning of a longer offer is a complete copied message.
// Return true for a product prefix shared with an ambiguous new offer.
func maskReportCopy(u telegramapi.TextMask, original string) bool {
	text := u.Visible()
	original = reportSource(original)
	if sameReportText(text, original) {
		clear(u)
		return false
	}
	words := strings.Fields(original)
	if len(words) == 0 {
		return false
	}
	for i, word := range words {
		words[i] = regexp.QuoteMeta(word)
	}
	pattern, err := regexp.Compile(`(?i)` + strings.Join(words, `[\s\p{Z}]+`))
	if err != nil {
		return false
	}
	fullSource := len(words) > 2 || len(extractURLs(original)) > 0
	var sharedPrefix bool
	for _, match := range pattern.FindAllStringIndex(text, -1) {
		before, after := text[:match[0]], text[match[1]:]
		prev, _ := utf8.DecodeLastRuneInString(before)
		if before != "" && (unicode.IsLetter(prev) || unicode.IsDigit(prev)) {
			continue
		}
		next, _ := utf8.DecodeRuneInString(after)
		// A symbol (including an emoji) separates a complete copy just
		// like punctuation. Never infer a sale from a price or a handle
		// somewhere else in a complaint.
		if unicode.IsLetter(next) || unicode.IsDigit(next) {
			continue
		}
		if !fullSource && (extendsInvitation(before, original, after) ||
			((len(words) == 1 || reportLabel.MatchString(before)) && continuesOffer(after))) {
			// A new destination on a direct invitation is independent.
			// A mention alone could address either the seller or a moderator.
			sharedPrefix = len(extractURLs(after)) == 0
			continue
		}
		u.Remove(unitsLen(before), unitsLen(text[match[0]:match[1]]))
		// A second use of a short product name may belong to a new ad.
		if !fullSource {
			break
		}
	}
	return sharedPrefix
}

// Distinguish a copied message from a product prefix in an invitation.
// The entire suffix must be a transaction, not just contain one word or
// amount compatible with a sale. Other text is screened without the copy.
const (
	salesPrice      = `(?:(?:за |по цене )?(?:[₽$€] *\d+|\d+(?: \d{3})? *(?:[₽$€]|руб(?:лей|ля|ль)?|р|[кk])))`
	salesHandle     = `@[a-z][a-z0-9_]{3,31}`
	salesContact    = `(?:в лс|в личку|в директ|в личные сообщения|мне|` + salesHandle + `)`
	salesInvitation = `(?:подключи(?:сь|те|тесь)?|подключай(?:ся|тесь)|скачай(?:те)?|установи(?:те)?|переходи(?:те)?|закажи(?:те)?|вступай(?:те)?|покупай(?:те)?|подпиши(?:сь|тесь)|подписывай(?:ся|тесь)|присоединяй(?:ся|тесь)|забирай(?:те)?|получи(?:те)?|обращай(?:ся|тесь)|свяжи(?:сь|тесь))`
)

var (
	invitationVerb   = regexp.MustCompile(`(?i)(?:^|[^\pL])` + salesInvitation + `(?:$|[^\pL])`)
	invitationHandle = regexp.MustCompile(`(?i)(?:^|\s)` + salesHandle + `(?:$|[^\pL\pN_])`)
	sentenceEnd      = regexp.MustCompile(`[\r\n]|[.!?…](?:\s|$)`)
)

// A short product name may occur inside a fresh invitation. Look for an
// authored activation verb plus a destination within the same sentence.
// If the verb itself was copied, require a new URL directly after it.
func extendsInvitation(before, source, after string) bool {
	before = before[strings.LastIndexAny(before, "!?…\r\n.")+1:]
	if end := sentenceEnd.FindStringIndex(after); end != nil {
		after = after[:end[0]]
	}
	after = strings.TrimLeft(after, " ,:;–—-\t")
	if invitationVerb.MatchString(source) {
		if url := messageURLPattern.FindStringIndex(after); url != nil && url[0] == 0 {
			return true
		}
	}
	return (invitationVerb.MatchString(before) || invitationVerb.MatchString(after)) &&
		(messageURLPattern.MatchString(after) || invitationHandle.MatchString(after))
}

var salesSuffix = regexp.MustCompile(`(?i)^(?:` +
	salesPrice + `|(?:` + salesPrice + `[ ,:]+)?(?:` +
	`(?:` + salesHandle + `[ ,:]+)?(?:на)?пиши(?:те)?[ ,:]+` + salesContact +
	`|в лс|в личку|в директ|(?:ссылка|подробности) в (?:профиле|био|личке|лс)|` +
	salesInvitation + `[ ,:]+(?:` + salesContact + `|(?:https?://|t\.me/)\S+)))$`)

func continuesOffer(after string) bool {
	after = strings.TrimLeft(after, " ,:;–—-\t")
	if strings.ContainsAny(after, "\n\r") {
		return false
	}
	return salesSuffix.MatchString(strings.TrimRight(after, " .!?…"))
}

func maskReportEvidence(u telegramapi.TextMask, original string) bool {
	sharedPrefix := maskReportCopy(u, original)
	text := u.Visible()
	if label := reportPrefix.FindString(text); label != "" {
		u.Remove(0, unitsLen(label))
		text = u.Visible()
		if sameReportText(text, strings.TrimSpace(original)) {
			clear(u)
			return false
		}
	}
	// The complaint label need not come first. Preserve unquoted text both
	// before and after each balanced quotation, even across multiple lines.
	offset := 0
	for {
		i := strings.IndexAny(text, "«“„‘\"'")
		if i < 0 {
			return sharedPrefix
		}
		_, rest, ok := detection.SplitLeadingQuote(text[i:])
		if !ok {
			return sharedPrefix
		}
		offset += unitsLen(text[:i])
		length := unitsLen(text[i : len(text)-len(rest)])
		u.Remove(offset, length)
		offset += length
		text = rest
	}
}

// authoredText is shared by command routing and moderation of ordinary
// messages, captions and commands addressed to other bots.
func authoredText(text, original string, entities []messageEntity) (string, []messageEntity) {
	remaining, links, _ := authoredContent(text, original, entities)
	return remaining, links
}

// The last result flags an ambiguous product prefix carried over from
// the message being reported. The command router only needs the text.
func authoredContent(text, original string, entities []messageEntity) (string, []messageEntity, bool) {
	commandEnd := 0
	report := false
	if strings.HasPrefix(strings.TrimSpace(text), "/") {
		word := strings.Fields(text)[0]
		cmd, _, _ := strings.Cut(word, "@")
		report = strings.EqualFold(cmd, "/report")
		commandEnd = unitsLen(text[:strings.Index(text, word)+len(word)])
	}
	hasQuote := slices.ContainsFunc(entities, func(e messageEntity) bool { return e.Type == "blockquote" || e.Type == "expandable_blockquote" })
	if !report && !hasQuote && !strings.Contains(text, ">") {
		return text, entities, false
	}

	u := telegramapi.NewTextMask(text)
	var sharedPrefix bool
	if report {
		u.Remove(0, commandEnd)
		sharedPrefix = maskReportEvidence(u, original)
	}
	remaining, links := u.Unquoted(commandEnd, entities)
	// A report may give a reason without quoting any of the original.
	// Screen the author's remaining evidence even after a valid copy.
	if report && len(links) == 0 && !sharedPrefix {
		authored := withoutLossNarrative(remaining)
		evidence := authored != remaining || slices.Contains(u[commandEnd:], 0)
		if reportLabel.MatchString(authored) || reportComment(authored, evidence) {
			return "", nil, false
		}
		remaining = authored
	}
	// Preserve the review-only treatment of a standalone quotation. Mixed
	// messages supply only the author's own text and links to the models.
	if !report && remaining == "" && strings.TrimSpace(text) != "" {
		return text, []messageEntity{{Type: "blockquote"}}, false
	}
	return remaining, links, sharedPrefix
}

// Distinguish the seller's own invitation from a reporter describing
// a transaction. These are routing cues only, never proof for a ban.
var (
	sellerVoice   = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:продам|прода[её]м|продаю|куплю|скупаю|покупаю|продажа|распродажа|предлагаю|предлагаем|раздаю|разда[её]м|плачу|платим|нанимаю|нанимаем|набираю|набираем|набор|ищу|ищем|приглашаю|приглашаем|требуются|заработай|зарабатывай|присылайте заявки|нужны курьеры|подработка от|подработка за|быстрая работ[её]нка|selling|hiring)(?:[^\pL]|$)`)
	lossNarrative = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:выманил|украл|забрал|обманул|кинул|разв[её]л|взял|потерял|лишил|вытянул|вымогал|потребовал|списал|похитил|отдал|перев[её]л|заплатил|отправил)(?:а|и|о)?(?:[^\pL]|$)`)
	contactCTA    = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:пиши(?:те)?|контакты|заявки|подробности|связь)(?:[^\pL]|$)`)
	reportContact = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:в (?:лс|личк[еу]|личные сообщения|директ|био|профиле)|(?:на)?пиши(?:те)?|обращай(?:ся|тесь)|переходи(?:те)?|связь|контакты|подробности|заявки)(?:[^\pL]|$)`)
	reportRequest = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:модератор|админ|забан|заблокир|бань|снеси|проверь|провери|разбер|удали|выгон|кикни|мошенни|оскорб|спам|скам|обман|наруш|жалоб|доказательств|рассыл|присыл|написал|пишет|прислал|предлагал)\pL*(?:[^\pL]|$)`)
)

// Payment, contact and job words from a loss narrative must not be joined
// into an invented offer. Keep independent sentences and explicit pitches,
// including a sale on the same line. Never drop a destination URL.
func withoutLossNarrative(text string) string {
	if !lossNarrative.MatchString(text) {
		return text
	}
	var kept strings.Builder
	retain := func(sentence string) {
		if !lossNarrative.MatchString(sentence) || messageURLPattern.MatchString(sentence) ||
			hasSalesIntent(sentence) {
			kept.WriteString(sentence)
		} else {
			kept.WriteByte(' ')
		}
	}
	start := 0
	for _, end := range sentenceEnd.FindAllStringIndex(text, -1) {
		retain(text[start:end[1]])
		start = end[1]
	}
	retain(text[start:])
	return strings.TrimSpace(kept.String())
}

var negatedInvitation = regexp.MustCompile(`(?i)(?:^|[^\pL])не\s+(?:` + salesInvitation + `|быстрая работ[её]нка|продаю|продам|куплю|предлагаю|покупаю)(?:[^\pL]|$)`)

func hasSalesIntent(text string) bool {
	authored := negatedInvitation.ReplaceAllString(text, " ")
	return sellerVoice.MatchString(authored) || invitationVerb.MatchString(authored)
}

// A zero local score says nothing about whether a seller is soliciting
// customers. Keep commercial language and unexplained contact instructions
// on the normal classifier path. A complaint need not include a copy.
func reportComment(text string, hasEvidence bool) bool {
	contact := invitationHandle.MatchString(text) || reportContact.MatchString(text)
	request := reportRequest.MatchString(text)
	if messageURLPattern.MatchString(text) || continuesOffer(text) ||
		(hasSalesIntent(text) && (contact || !request)) {
		return false
	}
	// A previous quote cannot explain a separate "пишите @seller".
	if contact && !request && (!hasEvidence || contactCTA.MatchString(text)) {
		return false
	}
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: text})
	return signal.Score == nil || *signal.Score == 0
}
