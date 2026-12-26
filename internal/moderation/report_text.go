package moderation

import (
	"strings"
	"unicode"
	"unicode/utf16"

	"antispambee/internal/detection"
)

type messageEntity struct {
	Type   string `json:"type"`
	URL    string `json:"url"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
}

// Check a copy before parsing labels or nested quotes. Straight quotes
// inside a product name otherwise look like the end of the quotation.
func reportCopy(tail, original string) bool {
	if original == "" {
		return false
	}
	tail = strings.TrimRight(strings.Join(strings.Fields(tail), " "), " .!?…")
	if tail == strings.TrimRight(original, " .!?…") {
		return true
	}
	for _, mark := range []string{`"`, "'"} {
		if tail == mark+original+mark {
			return true
		}
	}
	return false
}

// reportRemainder separates a complaint from text authored outside the quote.
// The router and the fallback moderator must agree on which words are evidence.
func reportRemainder(text, original string, entities []messageEntity) (string, []messageEntity) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return text, entities
	}
	cmd, _, _ := strings.Cut(fields[0], "@")
	if !strings.EqualFold(cmd, "/report") {
		return text, entities
	}
	original = strings.Join(strings.Fields(original), " ")
	commandEnd := strings.Index(text, fields[0]) + len(fields[0])
	if reportCopy(text[commandEnd:], original) {
		return "", nil
	}

	// Use Telegram's UTF-16 offsets, retaining offsets for links outside quotes.
	units := utf16.Encode([]rune(text))
	start := len(utf16.Encode([]rune(text[:commandEnd])))
	for _, e := range entities {
		if e.Type != "blockquote" && e.Type != "expandable_blockquote" {
			continue
		}
		if e.Offset < 0 || e.Length <= 0 || e.Offset > len(units)-e.Length {
			continue
		}
		for i := e.Offset; i < e.Offset+e.Length; i++ {
			units[i] = ' '
		}
	}
	tail := strings.TrimSpace(string(utf16.Decode(units[start:])))
	label, _, _ := strings.Cut(tail, ":")
	if i := strings.IndexFunc(label, unicode.IsSpace); i >= 0 {
		label = label[:i]
	}
	switch strings.ToLower(label) {
	case "спам", "скам", "реклама", "мошенничество", "spam", "scam":
		tail = strings.TrimSpace(strings.TrimPrefix(tail[len(label):], ":"))
	}
	if reportCopy(tail, original) {
		return "", nil
	}
	// Only lines explicitly marked with > belong to a Markdown quotation.
	for strings.HasPrefix(tail, "> ") {
		_, tail, _ = strings.Cut(tail, "\n")
		tail = strings.TrimSpace(tail)
	}
	if body, rest, ok := detection.SplitLeadingQuote(tail); ok && body != "" {
		tail = strings.TrimLeft(rest, " \t\r\n.!?…")
	}
	if tail == "" {
		return "", nil
	}
	// A link in the complaint's quotation must not complete a deal in the rest.
	end := len(units)
	for end > start && unicode.IsSpace(rune(units[end-1])) {
		end--
	}
	start = end - len(utf16.Encode([]rune(tail)))
	var kept []messageEntity
	for _, e := range entities {
		if (e.Type != "url" && e.Type != "text_link") || e.Offset < start || e.Length <= 0 || e.Offset > end-e.Length {
			continue
		}
		if strings.TrimSpace(string(utf16.Decode(units[e.Offset:e.Offset+e.Length]))) != "" {
			kept = append(kept, e)
		}
	}
	return tail, kept
}
