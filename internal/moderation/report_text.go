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
	if report {
		// A report may give a reason without quoting any of the original.
		// Screen the author's remaining evidence even after a valid copy.
		remaining = withoutReportedPayments(remaining)
		if len(links) == 0 && !sharedPrefix && (reportLabel.MatchString(remaining) || reportComment(remaining)) {
			return "", nil, false
		}
	}
	// Preserve the review-only treatment of a standalone quotation. Mixed
	// messages supply only the author's own text and links to the models.
	if !report && remaining == "" && strings.TrimSpace(text) != "" {
		return text, []messageEntity{{Type: "blockquote"}}, false
	}
	return remaining, links, sharedPrefix
}

// A loss is not a wage or asking price. Exclude only the amount next to
// a past-tense loss verb. Leave independent solicitations, their prices,
// contact handles and Telegram entities in the moderation input.
const lossVerb = `(?:выманил|украл|забрал|обманул|кинул|развел|развёл|взял|потерял|лишил|вытянул|вымогал|потребовал|списал|похитил|отдал|перевел|перевёл|заплатил|отправил)(?:а|и|о)?`
const lossValue = `[₽$€]?[\p{Z}\t]*[0-9]+(?:[ .\x{a0}][0-9]{3})*(?:[\p{Z}\t]*(?:рублей|рубля|рубль|руб|тысяч[аи]?|тыс|[ркk₽$€]))?`

// Allow an intervening object ("у моего друга") in either word order.
// Do not cross punctuation, another amount or the start of a new offer.
const lossGap = `(?:[\p{Z}\t]+\pL+){0,6}[\p{Z}\t]+`

var (
	reportedAmount  = regexp.MustCompile(`(?i)` + lossValue)
	lossBeforeValue = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])` + lossVerb + lossGap + lossValue + `(?:$|[^\pL\pN])`)
	lossAfterValue  = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])` + lossValue + lossGap + lossVerb + `(?:[^\pL\pN]|$)`)
	newOffer        = regexp.MustCompile(`(?i)(?:^|\s)(?:предлагаю|плачу|продам|куплю|заработай|оплата|заработок|подработка|работ[аеё]нка|ищем|нужны|пишите)(?:\s|$)`)
)

func withoutReportedPayments(text string) string {
	for _, pattern := range []*regexp.Regexp{lossBeforeValue, lossAfterValue} {
		text = pattern.ReplaceAllStringFunc(text, func(match string) string {
			if newOffer.MatchString(match) || invitationVerb.MatchString(match) {
				return match
			}
			return reportedAmount.ReplaceAllString(match, " ")
		})
	}
	return text
}

// Assess a separate offer on its own merits. After removing the source,
// a reported loss or a moderator mention is not a transaction by itself.
func reportComment(text string) bool {
	if messageURLPattern.MatchString(text) || continuesOffer(text) ||
		(invitationVerb.MatchString(text) && invitationHandle.MatchString(text)) {
		return false
	}
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: text})
	return signal.Score == nil || *signal.Score == 0
}
