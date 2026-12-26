package telegramapi

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
)

// MessageEntity describes a formatted span in Telegram text or a caption.
type MessageEntity struct {
	Type   string `json:"type"`
	URL    string `json:"url"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
}

// Work in Telegram's UTF-16 coordinates until both the text and the
// hidden link ranges have been filtered. A removed span cannot lend its
// destination to a different sentence.
type TextMask []uint16

func (u TextMask) Remove(start, length int) {
	if start >= 0 && length > 0 && start <= len(u)-length {
		clear(u[start : start+length])
	}
}

func (u TextMask) Visible() string {
	return strings.ReplaceAll(string(utf16.Decode(u)), "\x00", " ")
}

func (u TextMask) links(entities []MessageEntity) []MessageEntity {
	var kept []MessageEntity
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
func (u TextMask) removeQuotedLines(start int) {
	for i := start; i < len(u); {
		end := i
		for end < len(u) && u[end] != '\n' {
			end++
		}
		for i < end && (u[i] == 0 || unicode.IsSpace(rune(u[i]))) {
			i++
		}
		if i < end && u[i] == '>' {
			u.Remove(i, end-i)
		}
		i = end + 1
	}
}

// Unquoted returns the remaining text and only links wholly outside all
// omitted ranges. The caller decides how to present a standalone quotation.
func (u TextMask) Unquoted(start int, entities []MessageEntity) (string, []MessageEntity) {
	for _, e := range entities {
		if e.Type == "blockquote" || e.Type == "expandable_blockquote" {
			if e.Offset < 0 || e.Length <= 0 || e.Offset > len(u)-e.Length {
				return "", nil
			}
			u.Remove(e.Offset, e.Length)
		}
	}
	u.removeQuotedLines(start)
	return u.Remaining(entities)
}

// Remaining applies the current mask to both text and link ranges. This can
// also be called after removing additional spans in Telegram coordinates.
func (u TextMask) Remaining(entities []MessageEntity) (string, []MessageEntity) {
	if !slices.Contains(u, uint16(0)) {
		return u.Visible(), entities
	}
	return strings.TrimSpace(u.Visible()), u.links(entities)
}

// NewTextMask keeps offsets stable across emoji and other two-unit characters.
func NewTextMask(text string) TextMask { return TextMask(utf16.Encode([]rune(text))) }
