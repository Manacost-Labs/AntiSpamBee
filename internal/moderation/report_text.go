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

func sameReportText(text, original string) bool {
	normalized := func(value string) string {
		return strings.TrimRight(strings.Join(strings.Fields(value), " "), " .!?…")
	}
	return original != "" && strings.EqualFold(normalized(text), normalized(original))
}

const complaintWords = `(?:(?:это|опять|снова|тут|здесь|вот|явно)\s+)*(?:спам|скам|реклама|мошенничество|мошенники|spam|scam)`

var (
	reportPrefix = regexp.MustCompile(`(?i)^\s*` + complaintWords + `(?:[\s.!?…:—–,-]+|$)`)
	reportLabel  = regexp.MustCompile(`(?i)^[\s.!?…:—–,-]*(?:` + complaintWords + `)?[\s.!?…:—–,-]*$`)
)

// A copy can be surrounded by free-form comments. Match the intact
// source before applying entity offsets. Neither a fragment of a word
// nor the beginning of a longer offer is a complete copied message.
func maskReportCopy(u telegramapi.TextMask, original string) bool {
	text := u.Visible()
	original = strings.TrimSpace(original)
	if sameReportText(text, original) {
		clear(u)
		return true
	}
	words := strings.Fields(original)
	if len(words) < 2 {
		return false
	}
	for i, word := range words {
		words[i] = regexp.QuoteMeta(word)
	}
	pattern, err := regexp.Compile(`(?i)` + strings.Join(words, `[\s\p{Z}]+`))
	if err != nil {
		return false
	}
	copied := false
	for _, match := range pattern.FindAllStringIndex(text, -1) {
		before, after := text[:match[0]], text[match[1]:]
		prev, _ := utf8.DecodeLastRuneInString(before)
		if before != "" && (unicode.IsLetter(prev) || unicode.IsDigit(prev)) {
			continue
		}
		next, _ := utf8.DecodeRuneInString(after)
		// A short name can be the beginning of the author's offer.
		// Look at the adjoining clause, not a label elsewhere in the reply.
		// A separate sentence still gets screened on its own.
		separate := unicode.IsSpace(next) || unicode.IsPunct(next)
		boundary := after == "" || strings.ContainsRune("\r\n.!?…»”’\"')]", next) ||
			(separate && (len(words) > 2 || !continuesOffer(after))) ||
			strings.HasPrefix(strings.TrimSpace(after), "(")
		if !boundary && !reportLabel.MatchString(after) {
			continue
		}
		u.Remove(unitsLen(before), unitsLen(text[match[0]:match[1]]))
		copied = true
	}
	return copied
}

func continuesOffer(after string) bool {
	clause := strings.TrimLeft(after, " ,:;–—-\t")
	if end := strings.IndexAny(clause, "\r\n!?…"); end >= 0 {
		clause = clause[:end]
	}
	if request := moderationRequest.FindStringIndex(clause); request != nil {
		return offerContinuation.MatchString(clause[:request[0]])
	}
	return strings.ContainsAny(clause, "@₽$€") || strings.IndexFunc(clause, unicode.IsDigit) >= 0 ||
		len(extractURLs(clause)) > 0 || offerContinuation.MatchString(clause)
}

func maskReportEvidence(u telegramapi.TextMask, original string) bool {
	copied := maskReportCopy(u, original)
	text := u.Visible()
	if label := reportPrefix.FindString(text); label != "" {
		u.Remove(0, unitsLen(label))
		text = u.Visible()
		if sameReportText(text, strings.TrimSpace(original)) {
			clear(u)
			return true
		}
	}
	// The complaint label need not come first. Preserve unquoted text both
	// before and after each balanced quotation, even across multiple lines.
	offset := 0
	for {
		i := strings.IndexAny(text, "«“„‘\"'")
		if i < 0 {
			return copied
		}
		_, rest, ok := detection.SplitLeadingQuote(text[i:])
		if !ok {
			return copied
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
		return text, entities
	}

	u := telegramapi.NewTextMask(text)
	copied := false
	if report {
		u.Remove(0, commandEnd)
		copied = maskReportEvidence(u, original)
	}
	remaining, links := u.Unquoted(commandEnd, entities)
	if report && len(links) == 0 && (reportLabel.MatchString(remaining) || (copied && reportComment(remaining))) {
		return "", nil
	}
	// Preserve the review-only treatment of a standalone quotation. Mixed
	// messages supply only the author's own text and links to the models.
	if !report && remaining == "" && strings.TrimSpace(text) != "" {
		return text, []messageEntity{{Type: "blockquote"}}
	}
	return remaining, links
}

// A copied message with a request for moderator intervention is still a
// complaint. Extra offers, prices and contact destinations go through the
// normal processor independently, without using the copied source.
func reportComment(text string) bool {
	if len(extractURLs(text)) != 0 {
		return false
	}
	// A brief plain-language comment on a copied report need not use
	// a prescribed moderation verb. Screen longer or multi-line tails.
	if !moderationRequest.MatchString(text) && (strings.ContainsAny(text, "@\r\n") || len(strings.Fields(text)) > 8 || offerContinuation.MatchString(text)) {
		return false
	}
	// A single addressed moderator may have digits in the username.
	// Keep the original text for the offer check so a seller handle
	// still completes a separate trade offer.
	plain := text
	if loc := reportAddressee.FindStringIndex(text); loc != nil {
		plain = text[:loc[0]] + " " + text[loc[1]:]
	}
	if strings.ContainsAny(plain, "@₽$€") || strings.IndexFunc(plain, unicode.IsDigit) >= 0 {
		return false
	}
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: text})
	return signal.Score == nil || *signal.Score == 0
}

var (
	offerContinuation = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:подключ|скача|установ|пиши|напиш|переход|закаж|вступ|покуп|подпис|забира|получи|ссылк|тариф|подробност|в (?:лс|лич|профил|био|директ)|по цен)`)
	reportAddressee   = regexp.MustCompile(`(?:^|[\s,.:;!?()—–-])@[a-zA-Z][a-zA-Z0-9_]{3,31}\b`)
	moderationRequest = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:спам|спамер[аы]?|реклама|скам|кикните|снесите|(?:за)?баньте|(?:за)?банить|бан|удалите|удалить|проверьте|проверить|блокируйте|заблокируйте|мошенники?|жалоба|модераторы?|админы?)(?:[^\pL]|$)`)
)
