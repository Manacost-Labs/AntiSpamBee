package moderation

import (
	"regexp"
	"slices"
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

// Work in Telegram's UTF-16 coordinates until both the text and the
// hidden link ranges have been filtered. A removed span cannot lend its
// destination to a different sentence.
type authoredUnits []uint16

func (u authoredUnits) remove(start, length int) {
	if start >= 0 && length > 0 && start <= len(u)-length {
		clear(u[start : start+length])
	}
}

func (u authoredUnits) visible() string {
	return strings.ReplaceAll(string(utf16.Decode(u)), "\x00", " ")
}

func (u authoredUnits) links(entities []messageEntity) []messageEntity {
	var kept []messageEntity
	for _, e := range entities {
		if (e.Type != "url" && e.Type != "text_link") || e.Offset < 0 || e.Length <= 0 || e.Offset > len(u)-e.Length {
			continue
		}
		span := u[e.Offset : e.Offset+e.Length]
		if !slices.Contains(span, uint16(0)) {
			kept = append(kept, e)
		}
	}
	return kept
}

// Markdown quotes end at the newline, with or without a space after >.
// A command at the start of the first line is outside the quote.
func (u authoredUnits) removeQuotedLines(start int) {
	for i := start; i < len(u); {
		end := i
		for end < len(u) && u[end] != '\n' {
			end++
		}
		for i < end && (u[i] == 0 || unicode.IsSpace(rune(u[i]))) {
			i++
		}
		if i < end && u[i] == '>' {
			u.remove(i, end-i)
		}
		i = end + 1
	}
}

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

// A report can include a copy and a comment in either order. Match the
// actual reply before parsing quotes (a brand can itself be quoted).
func (u authoredUnits) removeReportEvidence(original string) {
	original = strings.TrimSpace(original)
	text := u.visible()
	if sameReportText(text, original) {
		clear(u)
		return
	}
	if label := reportPrefix.FindString(text); label != "" {
		u.remove(0, unitsLen(label))
		u.removeQuotedLines(0)
		text = u.visible()
		if sameReportText(text, original) {
			clear(u)
			return
		}
	}
	// Omit a pasted message in a longer explanation, but don't strip a
	// product name from an unrelated invitation with the same opening.
	if len(strings.Fields(original)) > 1 {
		if i := strings.Index(text, original); i >= 0 {
			after := text[i+len(original):]
			if reportLabel.MatchString(after) || strings.HasPrefix(after, "\n") ||
				strings.HasPrefix(after, " — ") || strings.HasPrefix(after, "»") || strings.HasPrefix(after, "\"") || strings.HasPrefix(after, "”") {
				u.remove(unitsLen(text[:i]), unitsLen(original))
				text = u.visible()
			}
		}
	}
	// The complaint label need not come first. Preserve unquoted text both
	// before and after each balanced quotation, even across multiple lines.
	offset := 0
	for {
		i := strings.IndexAny(text, "«“„‘\"'")
		if i < 0 {
			return
		}
		_, rest, ok := detection.SplitLeadingQuote(text[i:])
		if !ok {
			return
		}
		offset += unitsLen(text[:i])
		length := unitsLen(text[i : len(text)-len(rest)])
		u.remove(offset, length)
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

	u := authoredUnits(utf16.Encode([]rune(text)))
	for _, e := range entities {
		if e.Type == "blockquote" || e.Type == "expandable_blockquote" {
			u.remove(e.Offset, e.Length)
		}
	}
	u.removeQuotedLines(commandEnd)
	if report {
		u.remove(0, commandEnd)
		u.removeReportEvidence(original)
	}
	remaining := strings.TrimSpace(u.visible())
	links := u.links(entities)
	if report && reportLabel.MatchString(remaining) && len(links) == 0 {
		return "", nil
	}
	// Preserve the review-only treatment of a standalone quotation. Mixed
	// messages supply only the author's own text and links to the models.
	if !report && remaining == "" && strings.TrimSpace(text) != "" {
		return text, []messageEntity{{Type: "blockquote"}}
	}
	return remaining, links
}
