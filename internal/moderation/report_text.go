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

// Keep the quoted message's destinations alongside its visible text.
// A text_link can change without altering a single displayed character.
type reportOrigin struct {
	Text            string          `json:"text"`
	Caption         string          `json:"caption"`
	Entities        []messageEntity `json:"entities"`
	CaptionEntities []messageEntity `json:"caption_entities"`
}

func (src reportOrigin) content() string {
	return strings.TrimSpace(src.Text + " " + src.Caption)
}

func (src reportOrigin) newLinks(entities []messageEntity) []messageEntity {
	var added []messageEntity
	for _, e := range entities {
		if e.Type != "text_link" || e.URL == "" {
			continue
		}
		matches := func(old messageEntity) bool { return old.Type == e.Type && old.URL == e.URL }
		if !slices.ContainsFunc(src.Entities, matches) && !slices.ContainsFunc(src.CaptionEntities, matches) {
			added = append(added, e)
		}
	}
	return added
}

func overlapsLink(entities []messageEntity, start, end int) bool {
	return slices.ContainsFunc(entities, func(e messageEntity) bool {
		return e.Offset >= 0 && e.Length > 0 && e.Offset < end && e.Length > start-e.Offset
	})
}

const complaintWords = `(?:(?:это|опять|снова|тут|здесь|вот|явно)\s+)*(?:спам|скам|реклама|мошенничество|мошенник(?:и)?|spam|scam)`

var (
	reportPrefix = regexp.MustCompile(`(?i)^\s*` + complaintWords + `(?:[\s.!?…:—–,-]+|$)`)
	reportLabel  = regexp.MustCompile(`(?i)^[\s.!?…:—–,-]*(?:` + complaintWords + `)?[\s.!?…:—–,-]*$`)
)

// Telegram may present an emoji immediately after the URL. Compare
// both ends of a quotation without trailing decoration. Keep punctuation
// in paths, fragments, and referral codes intact.
func reportAddress(s string) string {
	return strings.TrimRightFunc(s, func(r rune) bool {
		return unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r) ||
			unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) ||
			strings.ContainsRune(".,;:!?)]}…«»“”", r)
	})
}

// Scheme and host are case insensitive. Paths and referral codes are not.
func sameDestinations(a, b []string) bool {
	return slices.EqualFunc(a, b, func(x, y string) bool {
		suffix := func(s string) int {
			start := 0
			if scheme, _, ok := strings.Cut(s, "://"); ok {
				start = len(scheme) + 3
			}
			if i := strings.IndexAny(s[start:], "/?#"); i >= 0 {
				return start + i
			}
			return len(s)
		}
		x, y = reportAddress(x), reportAddress(y)
		i, j := suffix(x), suffix(y)
		return strings.EqualFold(x[:i], y[:j]) && x[i:] == y[j:]
	})
}

var thousandsGroup = regexp.MustCompile(`^[0-9]{3}(?:[^0-9]|$)`)

// Fold the unit just like the surrounding words. Return its original
// byte length so the comparison view can skip it without moving links.
func rubleUnitLen(s string) int {
	if strings.HasPrefix(s, "₽") {
		return len("₽")
	}
	var word strings.Builder
	end := 0
scan:
	for i, r := range s {
		switch {
		case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Mn, r):
			continue
		case r == 'ё' || r == 'Ё':
			word.WriteRune('е')
		case unicode.IsLetter(r):
			word.WriteRune(unicode.ToLower(r))
		case unicode.IsDigit(r) || r == '_':
			return 0
		default:
			break scan
		}
		end = i + utf8.RuneLen(r)
	}
	switch word.String() {
	case "р", "руб", "рублей", "рубля", "рубль":
		return end
	}
	return 0
}

func groupingSeparator(value string, i int, r rune) bool {
	return i > 0 && value[i-1] >= '0' && value[i-1] <= '9' &&
		(unicode.IsSpace(r) || strings.ContainsRune(".,'’", r)) && thousandsGroup.MatchString(value[i+utf8.RuneLen(r):])
}

// Compare spelling and layout without rewriting the text used by the
// detector. URL paths, referral codes and handles remain significant.
// Regex offsets in the comparison string map back to the original bytes,
// then to Telegram UTF-16 offsets when removing the matching span.
func reportCopyText(value string) (string, []int) {
	var b strings.Builder
	b.Grow(len(value))
	offsets := make([]int, 0, len(value)+1)
	urls := messageURLPattern.FindAllStringIndex(value, -1)
	for _, span := range urls {
		span[1] = span[0] + len(reportAddress(value[span[0]:span[1]]))
	}
	afterDigit, skip := false, 0
	for i, r := range value {
		if i < skip {
			continue
		}
		if len(urls) > 0 && i >= urls[0][1] {
			urls = urls[1:]
		}
		if len(urls) == 0 || i < urls[0][0] {
			switch {
			case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Mn, r):
				continue
			case r == 'ё', r == 'Ё':
				r = 'е'
			case groupingSeparator(value, i, r):
				continue
			case afterDigit && (r == 'р' || r == 'Р' || r == '₽'):
				// Ruble abbreviations are equivalent only after an amount.
				if n := rubleUnitLen(value[i:]); n > 0 {
					skip = i + n
					b.WriteByte(' ')
					r = '₽'
				}
			case unicode.Is(unicode.So, r), unicode.Is(unicode.Sk, r), unicode.IsPunct(r) && r != '@' && r != '_', r == '|', r == '−':
				r = ' '
			}
		}
		if !unicode.IsSpace(r) {
			afterDigit = r >= '0' && r <= '9'
		}
		b.WriteRune(r)
		for len(offsets) < b.Len() {
			offsets = append(offsets, i)
		}
	}
	return b.String(), append(offsets, len(value))
}

type prefixSpan struct {
	start, end, offerEnd int
	independent          bool
}

// Each offer is bounded by the neighbouring contacts. Match the text
// beside a destination instead of assuming it ends a sentence. This also
// bounds the work on messages containing many repeated addresses.
type offerContact struct{ first, index, stop int }

func offerContacts(words []string) []offerContact {
	var result []offerContact
	first := 0
	for i, word := range words {
		if !singleDestination.MatchString(word) {
			continue
		}
		if len(result) > 0 {
			result[len(result)-1].stop = i
		}
		result = append(result, offerContact{first, i, len(words)})
		first = i + 1
	}
	return result
}

// A cropped quotation can omit introductory text, but cannot begin
// in the middle of another offer. Compare the lead in the same view as
// the quoted words. Keep the original text for all UTF-16 offsets.
func startsReportExcerpt(before, excerpt string) bool {
	lead := before[strings.LastIndexAny(before, ".!?…:\r\n")+1:]
	if requests := detection.RemovalRequests(lead); len(requests) > 0 {
		lead = lead[requests[len(requests)-1][1]:]
	}
	normalized, _ := reportCopyText(lead)
	normalized = detection.TrimOfferDecoration(normalized)
	if reportLabel.MatchString(addressed.ReplaceAllString(normalized, "")) {
		return true
	}
	// A bystander can address the group before citing a pitch. Allow
	// neutral introductions only for a copied subject, never a shared
	// rate or instructions, or a switch to an offer by "я" or "мы".
	if hiringSubject.MatchString(before) || sellerVoice.MatchString(lead) || detection.HasServiceVerb(lead) ||
		reportJob.MatchString(lead) || reportVPN.MatchString(lead) || reportAccount.MatchString(lead) {
		return false
	}
	return (reportVPN.MatchString(excerpt) || reportJob.MatchString(excerpt) ||
		reportAccount.MatchString(excerpt) || detection.HasServiceVerb(excerpt)) && reportComment(lead, true)
}

// A contact can occupy a whole sentence in both messages. Preserve it
// when the preceding text supplies the product or service in the reply.
func contactOfNewOffer(before, part string) bool {
	if !(sellerVoice.MatchString(before) || saleLabel.MatchString(before) || hiringVoice.MatchString(before) ||
		detection.HasServiceVerb(before) || reportVPN.MatchString(before)) {
		return false
	}
	// The contact instructions themselves need not use any particular
	// wording. A destination without its own product belongs to the
	// preceding offer, even when the source has the same contact line.
	label := invitationHandle.ReplaceAllString(messageURLPattern.ReplaceAllString(part, ""), "")
	instruction := reportContact.FindStringIndex(label)
	// An inbox instruction can be the entire destination, without a
	// Telegram handle or external address.
	if (label != part || instruction != nil) && (instruction != nil && instruction[0] == 0 || !reportJob.MatchString(label)) &&
		!reportVPN.MatchString(label) && !reportAccount.MatchString(label) &&
		!detection.HasServiceSubject(label) && !hiringVoice.MatchString(label) {
		return true
	}
	label = strings.TrimSpace(label)
	return reportedDestination.MatchString(label) || recruiterCaption.MatchString(label)
}

// A copied destination can have a shortened or reworded instruction.
// Compare the substantive words separately. Neither the address nor
// prices, products or invitations are disposable contact wording.
const inboxWording = `(?:в личке|` + inbox + `)`
const contactTerm = `(?:по (?:этой |нашей |данной )?ссылке|для связи|за подробностями|подробности|контакты?|` +
	`(?:на)?пиши(?:те)?|(?:на)?писать|обращай(?:ся|тесь)|переходи(?:те)?|` +
	`(?:(?:к |у )(?:нашему |нашего )?|нашему |нашего )` + contactPosition + `|ко мне|к нам|мне|нам|сюда|` + inboxWording + `)`

var contactWording = regexp.MustCompile(`(?i)(?:^| )` + contactTerm + `(?: ` + contactTerm + `)*(?: |$)`)
var inboxAddress = regexp.MustCompile(`(?i)(?:^| )` + inboxWording + `(?: |$)`)
var contactLabel = regexp.MustCompile(`(?i)^ *(?:для связи|контакты?) *$`)

// Compare the instruction independently of a qualifier between it
// and the address ("ниже", "для записи", etc.). The qualifier itself
// must match, so a change in price or product is still significant.
type contactNote struct {
	body, wording, qualifier string
}

func splitContactNote(text string) contactNote {
	spans := contactWording.FindAllStringIndex(text, -1)
	if len(spans) == 0 {
		return contactNote{body: text}
	}
	// The instruction itself can surround a qualifier, as in
	// "пишите мне для записи в ЛС". Compare every non-contact word
	// in order, even when there are several contact terms.
	var wording, qualifiers []string
	end := spans[0][0]
	for _, span := range spans {
		qualifiers = append(qualifiers, strings.Fields(text[end:span[0]])...)
		wording = append(wording, strings.TrimSpace(text[span[0]:span[1]]))
		end = span[1]
	}
	qualifiers = append(qualifiers, strings.Fields(text[end:])...)
	return contactNote{text[:spans[0][0]], strings.Join(wording, " "), strings.Join(qualifiers, " ")}
}

// An inbox or a label can be all that remains of the contact line.
// Match like with like, requiring the same product and terms. Explicit
// addresses and changes to the price remain outside this comparison.
func copiedContactLen(original, excerpt, after string, firstEnd int) int {
	old := splitContactNote(original)
	// First compare the complete contact line, including an inbox
	// placed after a qualifier. A later matching payment clause can
	// extend the copy across line and sentence boundaries.
	if n := old.matchContact(excerpt, after[:firstEnd]); n > 0 {
		return n
	}
	if old.qualifier == "" || firstEnd >= len(after) {
		return 0
	}
	return old.matchContact(excerpt, after)
}

func (old contactNote) matchContact(excerpt, tail string) int {
	rest, offsets := reportCopyText(tail)
	words := strings.Fields(rest)
	quote := splitContactNote(excerpt + " " + strings.Join(words, " "))
	if len(quote.body) > len(excerpt) || len(strings.Fields(quote.body)) < 2 ||
		!strings.HasSuffix(" "+strings.ToLower(old.body), " "+strings.ToLower(quote.body)) {
		return 0
	}

	// A contact can precede the terms. Compare the full set of terms
	// before deciding whether a trailing comment is part of the quote.
	// Keep every word after that match available for separate screening.
	end := len(tail)
	if !strings.EqualFold(old.qualifier, quote.qualifier) {
		n := len(strings.Fields(old.qualifier))
		terms := contactTerms(words, offerContact{index: len(words)})
		if n >= len(terms) {
			return 0
		}
		// Stop at the first new substantive word. In particular a
		// moderator request after an inbox is not part of the inbox.
		stop := terms[n]
		if stop == 0 {
			return 0
		}
		quote = splitContactNote(excerpt + " " + strings.Join(words[:stop], " "))
		if !strings.EqualFold(old.qualifier, quote.qualifier) {
			return 0
		}
		pos := 0
		for _, word := range words[:stop] {
			pos += strings.Index(rest[pos:], word) + len(word)
		}
		end = offsets[pos]
	}
	a, b := old.wording, quote.wording
	if inboxAddress.MatchString(a) && inboxAddress.MatchString(b) ||
		contactLabel.MatchString(a) && contactLabel.MatchString(b) ||
		quote.qualifier != "" && reportContact.MatchString(a) && reportContact.MatchString(b) {
		return end
	}
	return 0
}

// Compare each pair of destinations from right to left. A bystander's
// introduction can itself contain contact words ("Что мне делать?").
// Keep the original indexes of all substantive words, so an unmatched
// introduction never becomes part of the quoted offer or its offsets.
func contactTerms(words []string, c offerContact) []int {
	body := strings.Join(words[c.first:c.index], " ")
	spans := contactWording.FindAllStringIndex(body, -1)
	var terms []int
	for i, pos := c.first, 0; i < c.index; i++ {
		for len(spans) > 0 && spans[0][1] <= pos {
			spans = spans[1:]
		}
		if len(spans) == 0 || pos < spans[0][0] {
			terms = append(terms, i)
		}
		pos += len(words[i]) + 1
	}
	return terms
}

// A report can replace "работа" with "подработка" without changing
// any of the advertised terms. Compare the complete intervening text,
// including the original amount, before accepting an equivalent subject.
var jobNoun = regexp.MustCompile(`(?i)^(?:подработка|работа|работенка)$`)

// A destination can sit between the heading and the payment terms.
// Keep the matching words on both sides together. Compare addresses
// separately because a replacement handle may address a moderator.
func alignReportContacts(original, text, view string, offsets []int, add func(string)) (keep [][2]int, shared []prefixSpan) {
	source, reply := strings.Fields(original), strings.Fields(view)
	old := offerContacts(source)
	if len(old) == 0 {
		return nil, nil
	}
	terms := make([][]int, len(old))
	for i, c := range old {
		terms[i] = contactTerms(source, c)
	}
	positions := make([]int, len(reply))
	pos := 0
	for i, w := range reply {
		pos += strings.Index(view[pos:], w)
		positions[i] = pos
		pos += len(w)
	}
	for _, contact := range offerContacts(reply) {
		j := contact.index
		var best offerContact
		size, stop, first := 0, 0, j
		body := contactTerms(reply, contact)
		start := 0
		for k, candidate := range old {
			// Prefer a complete literal match, including unchanged
			// qualifiers on either side of the instruction.
			for i := candidate.index; i >= candidate.first+max(2, j-first); i-- {
				n := 0
				for i-n > candidate.first && j-n > contact.first && strings.EqualFold(source[i-n-1], reply[j-n-1]) {
					n++
				}
				if n < 2 || j-n > first {
					continue
				}
				if j-n < first || n > size || (n == size && i == candidate.index && source[i] == reply[j]) {
					best, size, start, stop, first = candidate, n, i-n, i, j-n
				}
			}
			// Only contact language can differ within this suffix.
			// Terms, including the price and product, must still match.
			a, b := terms[k], body
			n := 0
			for n < len(a) && n < len(b) && strings.EqualFold(source[a[len(a)-1-n]], reply[b[len(b)-1-n]]) {
				n++
			}
			if n >= 2 && n < len(a) && n < len(b) &&
				jobNoun.MatchString(source[a[len(a)-n-1]]) && jobNoun.MatchString(reply[b[len(b)-n-1]]) &&
				slices.ContainsFunc(reply[b[len(b)-n]:j], wageAmount.MatchString) {
				n++
			}
			if n >= 2 && b[len(b)-n] < first {
				best, size, start, stop, first = candidate, n, a[len(a)-n], candidate.index, b[len(b)-n]
			}
		}
		if size < 2 {
			continue
		}
		lo := offsets[positions[first]]
		// A shared contact instruction such as "по ссылке" or "пишите
		// в ЛС" does not make an unrelated pitch a quotation.
		passage := strings.Join(reply[first:j+1], " ")
		if ((start > best.first || stop < best.index) && !startsReportExcerpt(text[:lo], passage)) ||
			contactOfNewOffer(text[:lo], passage) {
			continue
		}
		end, last := best.index+1, j
		for end < best.stop && last+1 < contact.stop && strings.EqualFold(source[end], reply[last+1]) {
			end++
			last++
		}
		if sameDestinations([]string{source[best.index]}, []string{reply[j]}) {
			add(strings.Join(reply[first:last+1], " "))
			continue
		}
		address := offsets[positions[j]]
		// A request addressed to staff after a redacted offer is a
		// separate comment. A bare replacement mention is ambiguous.
		afterContact := text[offsets[positions[j]+len(reply[j])]:]
		if end := sentenceEnd.FindStringIndex(afterContact); end != nil {
			afterContact = afterContact[:end[0]]
		}
		gap := text[offsets[positions[j-1]+len(reply[j-1])]:address]
		if evidenceDestination(text[address:], true) ||
			(strings.HasPrefix(reply[j], "@") && moderatorAddressee(gap, afterContact) && !sellerVoice.MatchString(afterContact)) {
			add(strings.Join(reply[first:j], " "))
			continue
		}
		hi := offsets[positions[last]+len(reply[last])]
		keep = append(keep, [2]int{lo, hi})
		isURL := !strings.HasPrefix(reply[j], "@")
		if isURL || !hiringSubject.MatchString(text[:lo]) {
			shared = append(shared, prefixSpan{unitsLen(text[:lo]), unitsLen(text[:address]), unitsLen(text[:hi]), isURL})
		}
	}
	return keep, shared
}

// A reporter may omit just an address or the entire contact instruction.
// Compare contiguous runs of complete words. Keep the longest excerpt
// ending at a contact sentence or the end of the post, and separately
// a longer cut before the contact. Only the latter needs an additional
// end-boundary check in the reply. One row of match lengths is enough.
func reportExcerpts(source, reply []string, contacts map[int]bool, lastContact int) (complete, cut []string) {
	lengths := make([]int, len(reply)+1)
	for i, word := range source {
		boundary := contacts[i+1] || (i+1 == len(source) && i+1 >= lastContact)
		for j := len(reply); j > 0; j-- {
			if !strings.EqualFold(word, reply[j-1]) {
				lengths[j] = 0
				continue
			}
			n := lengths[j-1] + 1
			lengths[j] = n
			if boundary && n > len(complete) {
				complete = source[i+1-n : i+1]
			} else if !boundary && i+1 < lastContact && n > len(cut) {
				cut = source[i+1-n : i+1]
			}
		}
	}
	return complete, cut
}

// A copy can be surrounded by free-form comments. Match the intact
// source before applying entity offsets. Neither a fragment of a word
// nor the beginning of a longer offer is a complete copied message.
// Return the UTF-16 ranges of ambiguous product prefixes. A prefix
// that is later masked as evidence must not weaken a separate offer.
func maskReportCopy(u telegramapi.TextMask, raw string, added []messageEntity) []prefixSpan {
	text := u.Visible()
	copySource := func(s string) string {
		folded, _ := reportCopyText(s)
		return reportSource(folded)
	}
	original := copySource(raw)
	if original == "" {
		return nil
	}
	view, offsets := reportCopyText(text)
	if len(added) == 0 && strings.EqualFold(reportSource(view), original) && sameDestinations(extractURLs(text), extractURLs(original)) {
		clear(u)
		return nil
	}
	// Match the entire post first, then any intact sentence. A report
	// may omit a greeting or signature, or add a request after a comma.
	copies := make(map[string]string)
	var alternatives []string
	add := func(part string) {
		key := strings.ToLower(part)
		words := strings.Fields(part)
		if part == "" || copies[key] != "" || (part != original && len(words) < 2 && !messageURLPattern.MatchString(part)) {
			return
		}
		copies[key] = part
		for i, word := range words {
			words[i] = regexp.QuoteMeta(word)
		}
		alternatives = append(alternatives, strings.Join(words, `[\s\p{Z}]+`))
	}
	add(original)
	// Compare an excerpt with the address omitted, whether the
	// complaint surrounds it or follows it. A new destination stays
	// attached to its own passage during the comparison below.
	// Consider a complete redacted post and the passage through each
	// contact sentence. The reporter may leave out both a greeting
	// and a signature. Avoid treating an arbitrary middle phrase as
	// a copy, especially a price shared by different offers.
	var redacted []string
	var contactTail string
	contacts := make(map[int]bool)
	lastContact := 0
	keep, shared := alignReportContacts(original, text, view, offsets, add)
	paired := make(map[string]bool)
	var previous string
	for _, part := range sentenceEnd.Split(raw, -1) {
		dest := copySource(part)
		if dest == "" {
			continue
		}
		words := strings.Fields(dest)
		terms := slices.DeleteFunc(words, singleDestination.MatchString)
		redacted = append(redacted, terms...)
		if len(terms) < len(words) {
			lastContact = len(redacted)
			contacts[lastContact] = true
		} else if reportContact.MatchString(dest) || contactLabel.MatchString(splitContactNote(dest).wording) {
			lastContact = len(redacted)
		}
		if previous != "" && singleDestination.MatchString(dest) {
			paired[previous] = true
			add(previous + " " + dest)
			continue
		}
		add(previous)
		previous = dest
	}
	add(previous)
	// Do not let a long shared qualifier at the end of an inbox
	// instruction win over the actual offer. Keep the unabridged
	// source in the alternatives above for exact copies.
	if lastContact > 0 && len(contacts) == 0 {
		note := splitContactNote(original)
		if words := strings.Fields(note.body); len(words) >= 2 && note.qualifier != "" &&
			(reportContact.MatchString(note.wording) || contactLabel.MatchString(note.wording)) {
			contactTail = original[len(note.body):]
			redacted = words
		}
	}
	longest, cut := reportExcerpts(redacted, strings.Fields(view), contacts, lastContact)
	var cropped string
	// Matching just the contact instruction in a separate comment
	// must not crowd out the copied subject of the complaint.
	if len(cut) >= 2 && (len(cut) > len(longest) || reportedDestination.MatchString(strings.Join(longest, " "))) {
		cropped = strings.Join(cut, " ")
		add(cropped)
		// If only the greeting was omitted, match the entire listing
		// before considering any single sentence as an excerpt.
		if contactTail != "" && hiringVoice.MatchString(cropped) {
			add(cropped + contactTail)
		}
	}
	var excerpt string
	if len(longest) >= 2 {
		part := strings.Join(longest, " ")
		if len(longest) < len(redacted) {
			excerpt = part
		}
		add(part)
	}
	// Require a complete token while choosing the alternative. If
	// @store was extended to @store_bot, fall back to the invitation
	// before the handle just as for a completely different contact.
	pattern, err := regexp.Compile(`(?i)(` + strings.Join(alternatives, "|") + `)(?:$|[^\pL\pN_])`)
	if err != nil {
		return nil
	}
	pattern.Longest()
	var copied bool
	keepUntil := 0
	for _, match := range pattern.FindAllStringSubmatchIndex(view, -1) {
		lo, hi := offsets[match[2]], offsets[match[3]]
		if lo < keepUntil || slices.ContainsFunc(keep, func(span [2]int) bool { return lo < span[1] && hi > span[0] }) {
			continue
		}
		before, after := text[:lo], text[hi:]
		prev, _ := utf8.DecodeLastRuneInString(before)
		if before != "" && (unicode.IsLetter(prev) || unicode.IsDigit(prev) || prev == '_') {
			continue
		}
		fragment := text[lo:hi]
		source := copies[strings.ToLower(reportSource(view[match[2]:match[3]]))]
		if source == "" {
			continue
		}
		// Dropping an introduction only makes sense at the start of
		// a reported passage. Two different offers can end with the
		// same price, hours or contact instruction.
		if (source == excerpt || source == cropped) && !startsReportExcerpt(before, source) {
			continue
		}
		urls := extractURLs(source)
		wordCount := len(strings.Fields(source))
		fullSource := wordCount > 2 || len(urls) > 0
		start, length := unitsLen(before), unitsLen(fragment)
		// Reusing a rate or a generic contact line is not a quotation
		// when it is part of a new vacancy. Stripping "пишите в ЛС" would
		// turn a recruiter into the addressee of a moderator request.
		// Consult the still-visible text. Earlier copied sentences
		// cannot establish that the reporter is the one hiring.
		lead := u[:start].Visible()
		if contactOfNewOffer(lead, source) ||
			((reportedTerms.MatchString(source) || reportedPrice.MatchString(source)) && hiringVoice.MatchString(lead)) {
			continue
		}
		if source == cropped {
			// A continuation may start across a sentence break. Evaluate
			// inbox language in its own context before treating it as the
			// destination of the preceding pitch.
			tail, next := nextReportTerm(after)
			adjacent := tail == ""
			if adjacent {
				tail, next = nextReportTerm(next)
			}
			if n := copiedContactLen(original, source, after, len(after)-len(next)); n > 0 {
				fragment += after[:n]
				length = unitsLen(fragment)
				after = after[n:]
				// The match may have spanned several literal sentences.
				// If there is a new destination, retain the whole listing,
				// including matching conditions between its title and URL.
				keepUntil = hi + n
				rest, next := nextReportTerm(after)
				if continuesCroppedOffer(rest, next) {
					continue
				}
			} else if (!adjacent || contactOfNewOffer(fragment, tail)) && continuesCroppedOffer(tail, next) {
				continue
			}
		}
		if hiringVoice.MatchString(source) && (!paired[source] || hiringSubject.MatchString(before)) {
			switch hiringContact(before, fragment, after, u, start+length, added) {
			case adoptedVacancy:
				// Protect all adopted terms from the later wage comparison,
				// including a second contact after a line break.
				shared = append(shared, prefixSpan{start, start + length, start + length, true})
				continue
			case ambiguousMention:
				// The mention can address a moderator. Neither an existing
				// recruiter nor a preceding removal request resolves it.
				at := strings.IndexByte(after, '@')
				_, rest := nextReportTerm(after[at:])
				end := len(after) - len(rest)
				shared = append(shared, prefixSpan{start, start + length, start + length + unitsLen(after[:end]), false})
				continue
			case recruitingDestination:
				continue
			}
		}
		if overlapsLink(added, start, start+length) {
			continue
		}
		// A referral query, path, port or longer domain changes the
		// destination even when the visible copy is an exact prefix.
		if len(urls) > 0 {
			rest := after
			if i := strings.IndexFunc(rest, func(r rune) bool {
				return unicode.IsSpace(r) || unicode.Is(unicode.So, r) || strings.ContainsRune("…«»“”", r)
			}); i >= 0 {
				rest = rest[:i]
			}
			if !sameDestinations(urls, extractURLs(fragment+rest)) {
				// The match may have stopped mid-URL. Apply the same
				// evidence check as for a completely different host.
				// Leave the entire link with its label for attribution.
				addresses := messageURLPattern.FindAllStringIndex(fragment, -1)
				if len(addresses) == 0 {
					continue
				}
				last := addresses[len(addresses)-1]
				if last[1] != len(fragment) || !evidenceDestination(text[lo+last[0]:], true) {
					continue
				}
				length = unitsLen(fragment[:last[0]])
			}
		}
		// Use the very same span for retaining a pitch and deciding
		// whether its own destination supplies independent evidence.
		end := 0
		if len(urls) == 0 {
			if detection.IsVPNHeading(fragment) {
				end = wrappedInvitationLen(raw, fragment, after, start+length, added)
				if end > 0 {
					// Keep any matching plan and price lines with the new pitch.
					keepUntil = hi + end
				}
			}
			if end == 0 {
				end = invitationExtensionLen(before, source, after, paired[source])
			}
		}
		if end == 0 && !fullSource && (wordCount == 1 || reportLabel.MatchString(before)) && continuesOffer(after) {
			end = len(after)
		}
		if end > 0 {
			// A mention alone could address either the seller or a moderator.
			if len(extractURLs(after[:end])) == 0 {
				shared = append(shared, prefixSpan{start, start + length, start + length + unitsLen(after[:end]), false})
			}
			continue
		}
		u.Remove(start, length)
		copied = true
		// A second use of a short product name may belong to a new ad.
		if !fullSource && source == original {
			break
		}
	}
	if copied {
		maskCopiedPassages(u, text)
	}
	return shared
}

// A request for help or an offer of evidence can mention an inbox.
// Keep actual changes to the terms, a bare contact instruction or an
// unexplained destination with the offer. Other prose is still screened
// separately, without the quoted product, price or contact.
func continuesCroppedOffer(term, rest string) bool {
	if term == "" || proofLabel.MatchString(term) {
		return false
	}
	if recruitingStaff.MatchString(term) {
		return true
	}
	if reportNarrative(term) || reportPrefix.MatchString(term) {
		return false
	}
	if reportedDestination.MatchString(term) && !callbackRequest.MatchString(term) {
		// The purpose of a callback may be in the next sentence.
		next, _ := nextReportTerm(rest)
		return !asksForAdvice(next) || invitationHandle.MatchString(term) || messageURLPattern.MatchString(term)
	}
	return productPrice.MatchString(term) || reportedTerms.MatchString(term) ||
		invitationHandle.MatchString(term) || !reportComment(term, true)
}

// Distinguish a copied message from a product prefix in an invitation.
// The entire suffix must be a transaction, not just contain one word or
// amount compatible with a sale. Other text is screened without the copy.
const (
	salesPrice        = `(?:(?:за |по цене )?(?:[₽$€] *\d+|\d+(?: \d{3})? *(?:[₽$€]|руб(?:лей|ля|ль)?|р|[кk])))`
	salesHandle       = `@[a-z][a-z0-9_]{3,31}`
	salesContact      = `(?:в лс|в личку|в директ|в личные сообщения|мне|` + salesHandle + `)`
	productInvitation = `(?:подключи(?:сь|те|тесь)?|подключай(?:ся|тесь)|скачай(?:те)?|установи(?:те)?|переходи(?:те)?|закажи(?:те)?|вступай(?:те)?|покупай(?:те)?|подпиши(?:сь|тесь)|подписывай(?:ся|тесь)|присоединяй(?:ся|тесь)|забирай(?:те)?|получи(?:те)?)`
	contactInvitation = `(?:обращай(?:ся|тесь)|свяжи(?:сь|тесь))`
	salesInvitation   = `(?:` + productInvitation + `|` + contactInvitation + `)`
)

var (
	invitationVerb   = regexp.MustCompile(`(?i)(?:^|[^\pL])` + salesInvitation + `(?:$|[^\pL])`)
	invitationHandle = regexp.MustCompile(`(?i)(?:^|\s)` + salesHandle + `(?:$|[^\pL\pN_])`)
	sentenceEnd      = regexp.MustCompile(`[\r\n][\s\p{Z}]*|[.!?…](?:[\s\p{Z}]+|$)`)
)

// Keep the source span until the adjacent activation has been checked.
// A matching product heading is not a copy of a new destination. Stop
// at the first unrelated clause and never borrow a later evidence link.
func wrappedInvitationLen(original, fragment, after string, offset int, added []messageEntity) int {
	// A brand or plan can extend the copied title on its own line.
	// Authorize only a contiguous heading, never a support question
	// or a comment followed by unrelated text.
	end := strings.IndexAny(after, "\r\n")
	if end < 0 || sentenceEnd.MatchString(strings.TrimRight(after[:end], " .!…\t")) {
		return 0
	}
	if !detection.IsVPNHeading(fragment + after[:end]) {
		return 0
	}
	rest := strings.TrimLeftFunc(after[end:], unicode.IsSpace)
	pending := false
	for rest != "" {
		line, next := nextReportTerm(rest)
		if !pending && detection.IsVPNPlanDetail(line) {
			rest = next
			continue
		}
		// A repeated product starts a separate invitation. A bare
		// activation can attach only its own destination on the next line.
		if pending {
			if !reportedDestination.MatchString(line) {
				break
			}
		} else if reportVPN.MatchString(invitationHandle.ReplaceAllString(messageURLPattern.ReplaceAllString(line, " "), " ")) || !detection.ContinuesVPNPitch(line) {
			break
		}
		n := len(after) - len(next)
		if len(added) > 0 && overlapsLink(added, offset+unitsLen(after[:len(after)-len(rest)]), offset+unitsLen(after[:n])) {
			return n
		}
		if urls := extractURLs(rest[:len(rest)-len(next)]); len(urls) > 0 {
			if !postReference.MatchString(line) && !slices.ContainsFunc(extractURLs(original), func(old string) bool {
				return sameDestinations([]string{old}, urls)
			}) {
				return n
			}
			break
		}
		if handle := reportSource(invitationHandle.FindString(line)); handle != "" {
			if !slices.ContainsFunc(invitationHandle.FindAllString(original, -1), func(old string) bool {
				return strings.EqualFold(reportSource(old), handle)
			}) {
				return n
			}
			break
		}
		if pending {
			break
		}
		pending = true
		rest = next
	}
	return 0
}

func nextReportTerm(text string) (term, rest string) {
	end := len(text)
	if sep := sentenceEnd.FindStringIndex(text); sep != nil {
		end = sep[1]
	}
	return detection.TrimOfferDecoration(reportSource(text[:end])), text[end:]
}

// Return the byte length of the continuation in after. A copied
// invitation can put its destination on an adjacent line. A new
// invitation must bind the product and contact within one sentence.
func invitationExtensionLen(before, source, after string, paired bool) int {
	if invitationVerb.MatchString(source) || (paired && hiringVoice.MatchString(source)) {
		next := strings.TrimLeftFunc(after, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r) ||
				unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Cf, r) || (unicode.IsPunct(r) && r != '@' && r != '_')
		})
		gap := len(after) - len(next)
		if url := messageURLPattern.FindStringIndex(next); url != nil && url[0] == 0 {
			if evidenceDestination(next, paired) {
				return 0
			}
			return gap + url[1]
		}
		if addressed.MatchString(next) {
			// Contact-only lines may also occur after a partial quote.
			contact := next
			if sep := sentenceEnd.FindStringIndex(next); sep != nil {
				contact = next[:sep[0]]
			}
			addresses := next
			if paired {
				addresses = contact
			}
			if classifyAddresses(addresses) != noHiringContact {
				return gap + len(contact)
			}
			return 0
		}
	}
	before = before[strings.LastIndexAny(before, "!?…\r\n.")+1:]
	if end := sentenceEnd.FindStringIndex(after); end != nil {
		after = after[:end[0]]
	}
	if req := detection.RemovalRequests(after); len(req) > 0 {
		after = after[:req[0][0]]
	}
	tail := strings.TrimLeft(after, " ,:;–—-\t")
	if (invitationVerb.MatchString(before) || invitationVerb.MatchString(tail)) &&
		(messageURLPattern.MatchString(tail) || invitationHandle.MatchString(tail)) {
		return len(after)
	}
	return 0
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

func maskReportEvidence(u telegramapi.TextMask, original string, added []messageEntity) []prefixSpan {
	sharedPrefix := maskReportCopy(u, original, added)
	sharedPrefix = append(sharedPrefix, maskJobContacts(u, original, added, sharedPrefix)...)
	// An introductory request may precede the complaint label. Keep
	// both out of a matched offer whose address actually changed.
	for _, span := range sharedPrefix {
		lead := u[:span.start].Visible()
		if at, _ := detection.OfferAttribution(lead); at < 0 && (reportLabel.MatchString(lead) || asksForAdvice(lead) && reportComment(lead, true)) {
			u.Remove(0, span.start)
		}
	}
	text := u.Visible()
	if label := reportPrefix.FindString(text); label != "" {
		u.Remove(0, unitsLen(label))
	}
	text = u.Visible()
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

// A shared product and its contact require corroboration only for
// that pitch. Check the other text on its own, without borrowing the
// title, destination or links from any ambiguous passage. Keep the
// original for classification if there is no separate actionable offer.
func separateReportOffer(u telegramapi.TextMask, prefixes []prefixSpan, original string, links []messageEntity) (string, []messageEntity, bool) {
	other := slices.Clone(u)
	for _, span := range prefixes {
		if !span.independent {
			other.Remove(span.start, span.offerEnd-span.start)
		}
	}
	maskReportNarrative(other, original, links, prefixes)
	text, kept := other.Remaining(links)
	if text == "" {
		return "", nil, false
	}
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: text, HasLink: len(kept) > 0})
	return text, kept, signal.EvidenceCoverage >= .5 && signalScore(signal) >= .9
}

// The last result flags an ambiguous product prefix carried over from
// the message being reported. The command router only needs the text.
func authoredContent(text string, source reportOrigin, entities []messageEntity) (string, []messageEntity, bool) {
	commandEnd := 0
	report := false
	if strings.HasPrefix(strings.TrimSpace(text), "/") {
		word := strings.Fields(text)[0]
		cmd, _, _ := strings.Cut(word, "@")
		report = strings.EqualFold(cmd, "/report")
		commandEnd = unitsLen(text[:strings.Index(text, word)+len(word)])
	}
	hasQuote := slices.ContainsFunc(entities, func(e messageEntity) bool { return e.Type == "blockquote" || e.Type == "expandable_blockquote" })
	requests := detection.RemovalRequests(text)
	if !report && len(requests) == 0 && !hasQuote && !strings.Contains(text, ">") {
		return text, entities, false
	}

	u := telegramapi.NewTextMask(text)
	original := source.content()
	var prefixes []prefixSpan
	if report {
		u.Remove(0, commandEnd)
		prefixes = maskReportEvidence(u, original, source.newLinks(entities))
	}
	remaining, links := u.Unquoted(commandEnd, entities)
	if len(requests) > 0 && remaining != "" && maskCitedOffers(u, text, requests) {
		remaining, links = u.Remaining(links)
		// Treat residual complaint commentary as review-only, just like
		// a quotation. A fresh pitch or destination is screened as usual.
		if !report && remaining != "" && len(links) == 0 && reportNarrative(remaining) && reportComment(remaining, true) {
			return remaining, []messageEntity{{Type: "blockquote"}}, false
		}
	}
	// A reporter can introduce a quotation without asking for removal.
	// Attribute that passage before deciding whether a shared product
	// prefix still belongs to the text being screened.
	if len(prefixes) > 0 && remaining != "" {
		if at, _ := detection.OfferAttribution(remaining); at >= 0 {
			visitReportClauses(u, u.Visible(), func(sentence string, offset, prefix int) {
				u.Remove(offset, unitsLen(sentence[:prefix]))
			})
			remaining, links = u.Remaining(links)
		}
	}
	sharedPrefix := slices.ContainsFunc(prefixes, func(span prefixSpan) bool {
		// Quoting a brand or one line does not make the rest of the
		// copied offer the reporter's own. Ignore only fully masked
		// prefixes and leftover separators around a quotation.
		return !span.independent && strings.ContainsFunc(u[span.start:span.end].Visible(), func(r rune) bool {
			return unicode.IsLetter(r) || unicode.IsNumber(r)
		})
	})
	if sharedPrefix {
		if independent, kept, ok := separateReportOffer(u, prefixes, original, links); ok {
			return independent, kept, false
		}
	}
	if report && remaining != "" && !sharedPrefix {
		// Remove evidence and moderator-directed comments with their links
		// before any price, handle or destination can count toward a sale.
		if maskReportNarrative(u, original, links, prefixes) {
			remaining, links = u.Remaining(links)
		}
		if len(links) == 0 && (reportLabel.MatchString(remaining) ||
			reportComment(remaining, slices.Contains(u[commandEnd:], 0))) {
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

// Distinguish the seller's own invitation from a reporter describing
// a transaction. These are routing cues only, never proof for a ban.
const (
	callbackText = `[\s,.:;—–-]*(?:` + salesHandle + `[\s,.:;—–-]+)?(?:пожалуйста[\s,]+)?(?:на)?пиши(?:те)?\s+(?:мне|нам|ему|ей|им)(?:[^\pL]|$)`
	tradeVerbs   = `(?:продам|прода[её]м|продаю|куплю|скупаю|покупаю|присылайте заявки)`
	sellerVerbs  = `(?:` + tradeVerbs + `|предлагаю|предлагаем|раздаю|разда[её]м|плачу|платим|нанимаю|нанимаем|набираю|набираем|ищу|ищем|приглашаю|приглашаем|требуются|заработай|зарабатывай|нужны курьеры|selling|hiring)`
	offerLabels  = `(?:продажа|распродажа|набор|подработка от|подработка за|быстрая работ[её]нка)`
)

var (
	ownTrade          = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:` + tradeVerbs + `|` + productInvitation + `)(?:[^\pL]|$)`)
	sellerVoice       = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:` + sellerVerbs + `|` + salesInvitation + `)(?:[^\pL]|$)`)
	saleLabel         = regexp.MustCompile(`(?i)(?:^|[^\pL])` + offerLabels + `(?:[^\pL]|$)`)
	contactWarning    = regexp.MustCompile(`(?i)(?:^|[^\pL])не (?:надо |нужно |стоит |следует )?(?:на)?писать(?:[^\pL]|$)`)
	negatedInvitation = regexp.MustCompile(`(?i)(?:^|[^\pL])не\s+(?:(?:на)?пиши(?:те)?|` + salesInvitation + `|` + sellerVerbs + `|` + offerLabels + `)(?:[^\pL]|$)`)
	proofLabel        = regexp.MustCompile(`(?i)(?:^|[^\pL])((?:скрин(?:шот)?|пруф|доказательств|переписк|(?:(?:вот |ссылка на )(?:его |е[её] |их )?|его |е[её] |их )(?:сообщени|объявлени)[ея])\pL*)`)
	directContact     = regexp.MustCompile(`(?i)(?:(?:^|[^\pL])(?:(?:на)?пиши(?:те)?|` + contactInvitation + `)\s+(?:мне|нам|в лс|в личку|в личные сообщения|в директ)|(?:^|[,.!?:;—\r\n])\s*(?:подробности|контакты|заявки|связь)\s*[:—-]?\s*(?:` + salesHandle + `|в лс|в личк[еу]))(?:[^\pL]|$)`)
	sellerContact     = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:(?:на)?пиши(?:те)?|` + contactInvitation + `(?: с)?|контакты?|заявки|подробности|связь)(?: в (?:лс|личку|личные сообщения|директ))?[\s:—-]+` + salesHandle + `(?:[^\pL\pN_]|$)`)
	// Tie "у меня" to the listing itself. A reported loss such as
	// "у меня выманили деньги" does not make the reporter the seller.
	ownListing         = regexp.MustCompile(`(?i)(?:^|[^\pL])у (?:меня|нас) (?:есть )?` + offerLabels + `(?:[^\pL]|$)`)
	callbackRequest    = regexp.MustCompile(`(?i)^` + callbackText)
	postscriptCallback = regexp.MustCompile(`(?i)[,.!?:;—–\r\n]` + callbackText)
	addressed          = regexp.MustCompile(`(?i)^[\s,.:;—–-]*` + salesHandle + `(?:[^\pL\pN_]|$)`)
	sourceOwner        = regexp.MustCompile(`(?i)(?:^|[^\pL])у (?:него|не[её]|них)(?:[^\pL]|$)`)
	lossNarrative      = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:выманил|украл|забрал|обманул|кинул|разв[её]л|взял|потерял|лишил|вытянул|вымогал|потребовал|списал|похитил|отдал|перев[её]л|заплатил|отправил)(?:а|и|о)?(?:[^\pL]|$)`)
	contactCTA         = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:пиши(?:те)?|контакты|заявки|подробности|связь)(?:[^\pL]|$)`)
	reportContact      = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:в (?:лс|личк[еу]|личные сообщения|директ|био|профиле)|(?:на)?пиши(?:те)?|обращай(?:ся|тесь)|переходи(?:те)?|связь|контакты|подробности|заявки)(?:[^\pL]|$)`)
	reportRequest      = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:модератор|админ|забан|заблокир|бань|снеси|проверь|провери|разбер|удали|выгон|кикни|предупред|предупрежд|мошенни|оскорб|спам|скам|развод|обман|наруш|жалоб|доказательств|рассыл|присыл|написал|пишет|прислал|предлагал)\pL*(?:[^\pL]|$)`)
)

// A compact listing can be a solicitation without a verb. Require the
// product and destination to form a complete listing. A free-standing
// handle or "в ЛС" anywhere in a description does not establish a sale.
const jobTerms = `(?i)^` + jobPhrase

// These units belong to the rate, irrespective of how a reporter
// separates it from the following contact instruction.
const payPeriod = `(?:(?:в|за) (?:час|день|сутки|смену|вечер|неделю|месяц|год|рейс|заказ|доставку|проект|пару часов)|на руки|ежедневно|еженедельно|ежемесячно)`
const jobPhrase = `(?:(?:быстрая|легкая|лёгкая|разовая) )?(?:подработка|работа|работ[её]нка) (?:от )?` +
	salesPrice + `(?: ` + payPeriod + `)?`
const inbox = `(?:в лс|в личку|в директ|в личные сообщения)`

var (
	jobListing = regexp.MustCompile(jobTerms + `(?:[, ]+(?:(?:на)?писать )?` + salesContact + `)?$`)
	// The contact must directly follow the rate in the very same listing.
	jobDestination = regexp.MustCompile(jobTerms + `[,; ]+(?:(?:на)?пиши(?:те)? (?:мне |нам )?` + inbox +
		`(?:[ ,:]+` + saleAddress + `)?|` + inbox + ` ` + salesHandle + `)$`)
	postReference  = regexp.MustCompile(`(?i)(?:t|telegram)\.me/(?:c/\d+|[a-z][a-z0-9_]+)/\d+(?:$|[^\pL\pN_])`)
	productListing = regexp.MustCompile(`(?i)^(?:продажа|распродажа) [\pL\pN_-]+(?: ` + salesPrice + `)? (?:` +
		salesHandle + `|(?:https?://|t\.me/)\S+)$`)
)

// A paraphrase often keeps the topic but changes the wording and amount.
// If the reply and source concern the same product, require first-person
// selling or a new call to action, even for an otherwise complete listing.
var (
	reportAccount = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:аккаунт\pL*|акк(?:а|и|ов)?|уч[её]тк\pL*)(?:[^\pL]|$)`)
	reportJob     = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:подработ\pL*|работ(?:[аыеу]|ой|[её]нк\pL*)|курьер\pL*|сотрудник\pL*|менеджер\pL*|водител\pL*|траффер\pL*|ваканси\pL*|заработ\pL*|найм\pL*|за смену|за рейс)(?:[^\pL]|$)`)
	reportVPN     = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:vpn|впн)(?:[^\pL]|$)`)
)

const contactPosition = `(?:(?:менеджер|сотрудник|курьер)(?:у|ам|ом|ами|а|ов)?|водител(?:ь|ю|ям|ем|ями|я|ей))`

// A manager, employee or driver may simply be the contact on a
// tournament announcement. Look for an affirmative hiring request,
// a job subject, or evidence that the role is paid. A pay period
// is not required for attributing a vacancy to its original author.
// Unlike reportJob, this pattern alone establishes a topic. Leave past
// tense "заработала" (also "started working") to the paid role check.
var jobSubject = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:подработ\pL*|работ(?:[аыеу]|ой|[её]нк\pL*)|ваканси\pL*|заработ(?:ок|к\pL*|н\pL*|ать|ай\pL*|аешь|аете|а[её]м)|зарабатыва\pL*|найм\pL*|за смену|за рейс)(?:[^\pL]|$)`)
var laborRequest = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:нужн[ыоа]?|нужен|требу(?:ется|ются)|ищу|ищем|набираем|набираю|нанимаю|нанимаем|набор)(?:$|[^\pL])`)
var rolePay = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:зарплат\pL*|з/п|зп|(?:за)?плачу|(?:за)?платим|(?:за)?платить|платят|оклад\pL*|ставк[аиу]|получа\pL*|доход\pL*|оплат\pL*|выплат\pL*)(?:[^\pL]|$)`)

// A call for participants plus a registration fee is not an offer
// to pay an employee. Keep actual roles at the same event eligible.
const contest = `(?:турнир|чемпионат|соревновани|кубок|матч|лиг[ау]|игр[ау])\pL*`

var participantRequest = regexp.MustCompile(`(?i)^\s*(?:\d+\s+)?(?:в команду\s+)?(?:(?:игрок|участник|команд)\pL*\s+(?:(?:на|в)\s+)?|(?:на|в)\s+)` + contest + `(?:$|[^\pL])`)

func jobSource(text string) bool {
	if jobSubject.MatchString(text) {
		return true
	}
	// The rate can follow several conditions, but an event fee cannot
	// make the event's contact person a paid position. Establish the
	// role in its own clause before combining it with a later payment.
	var position, pay, participant, compensation bool
	for _, part := range sentenceEnd.Split(text, -1) {
		if prizeTerms.MatchString(part) {
			continue
		}
		wages := rolePay.MatchString(part)
		pay = pay || wages || offeredPay.MatchString(part)
		// A later "пишите в ЛС" does not make the worker receiving
		// the advertised amount a contact person.
		role := part
		if to := staffEnquiry.FindStringIndex(part); to != nil {
			// In "оплата 500 рублей у менеджера" the manager collects
			// the fee. Preserve a role when it is the subject of a
			// wage statement such as "у курьера зарплата ...".
			if !rolePreposition.MatchString(part[to[0]:to[1]]) || !wageStatement.MatchString(part) {
				role = part[:to[0]]
			}
		}
		// Check the object of the request. An event can also be the
		// workplace (e.g. "ищем судью на турнир").
		ask := laborRequest.FindStringIndex(role)
		if ask != nil && participantRequest.MatchString(role[ask[1]:]) {
			participant = true
		} else if hiringVoice.MatchString(part) {
			return true
		} else {
			position = position || ask != nil
		}
		position = position || reportJob.MatchString(role)
		// Participants can be paid too. Explicit wages or a promise to
		// pay distinguish that case from a price to enter the event.
		compensation = compensation || wageStatement.MatchString(part) || employerPays.MatchString(part)
	}
	return position && pay || participant && compensation
}

var employerPays = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:за)?(?:плачу|платим|платят|платить)(?:[^\pL]|$)`)

var wageStatement = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:зарплат\pL*|з/п|зп|оклад\pL*|ставк[аиу]|получа\pL*|доход\pL*)(?:[^\pL]|$)`)
var rolePreposition = regexp.MustCompile(`(?i)^[^\pL]*[ку][^\pL]*$`)
var staffEnquiry = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:вопрос\pL*|подробност\pL*|уточн\pL*|поможет|ответит|связ\pL*|контакт\pL*|обращай\pL*|(?:на)?пиш\pL*|запис\pL*|узна\pL*|к|у)(?:$|[^\pL])`)

var prizeTerms = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:приз\pL*|выигрыш\pL*|победител\pL*|наград\pL*)(?:[^\pL]|$)`)

type reportTopics struct {
	account, job, vpn bool
}

// Classify the original once, including pitches without a literal job
// noun (e.g. delivery for a fixed payment). A bare topic still matters
// when only part of the advertised message is available in the reply.
func topicsOf(original, reply string) reportTopics {
	topics := reportTopics{
		account: reportAccount.MatchString(original),
		job:     jobSource(original),
		vpn:     reportVPN.MatchString(original),
	}
	// Only run the full detector if it could identify a topic in the
	// reply not already covered by the original's wording.
	if (topics.job || !reportJob.MatchString(reply)) &&
		(topics.account || !reportAccount.MatchString(reply)) &&
		(topics.vpn || !reportVPN.MatchString(reply)) {
		return topics
	}
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: original})
	has := func(reason string) bool { return slices.Contains(signal.ReasonCodes, reason) }
	topics.account = topics.account || has(detection.ReasonAccountTrade)
	topics.job = topics.job || jobSignal(signal)
	topics.vpn = topics.vpn || has(detection.ReasonVPNPromotion)
	return topics
}

func jobSignal(signal detection.Signal) bool {
	return slices.Contains(signal.ReasonCodes, detection.ReasonMassJobOffer) ||
		slices.Contains(signal.ReasonCodes, detection.ReasonRecruitmentSpam) ||
		slices.Contains(signal.ReasonCodes, detection.ReasonInformalJobOffer) ||
		slices.Contains(signal.MatchedRules, "MESSAGE_AD_SHORT_SOLICITATION")
}

// Bind the pay and contact in one span. A salutation outside the span
// and punctuation or line breaks inside it cannot change ownership.
// Use the comparison view only for matching, preserving Telegram offsets.
var jobSpacing = strings.NewReplacer(" *", `[\s\p{Z}]*`, " ", `[\s\p{Z}]+`)

// Allow the same contact instructions as for a verbatim copy. A
// qualification such as "для записи" may occur on either side of the
// inbox, but cannot include another product, amount or destination.
const jobCall = `(?:` + contactTerm + `|для записи)`

var jobContactSpan = regexp.MustCompile(`(?i)(?:^|[\s\p{Z}])(` +
	jobSpacing.Replace(jobPhrase) + `)` +
	`((?:[\s\p{Z}]+` + jobSpacing.Replace(jobCall) + `)*)` +
	`(?:[\s\p{Z}]+(` + saleAddress + `))?(?:$|[\s\p{Z}])`)
var wageAmount = regexp.MustCompile(`[0-9]+`)

func moderatorAddressee(gap, rest string) bool {
	if directContact.MatchString(rest) || callbackRequest.MatchString(rest) || asksForAdvice(rest) {
		return true
	}
	return moderatorRequest(rest) && (sentenceEnd.MatchString(gap) || len(detection.RemovalRequests(rest)) == 0)
}

func maskJobContacts(u telegramapi.TextMask, original string, added []messageEntity, paired []prefixSpan) []prefixSpan {
	text := u.Visible()
	view, offsets := reportCopyText(text)
	matches := jobContactSpan.FindAllStringSubmatchIndex(view, -1)
	if len(matches) == 0 || !topicsOf(original, text).job {
		return nil
	}
	source, _ := reportCopyText(original)
	words := strings.Fields(source)
	var spans []prefixSpan
	for _, m := range matches {
		terms := view[m[2]:m[3]]
		if m[4] == m[5] && m[6] < 0 {
			continue
		}
		before := text[:offsets[m[2]]]
		if !startsReportExcerpt(before, terms) || ownListing.MatchString(before+terms) || sourceOwner.MatchString(before) {
			continue
		}
		stop := offsets[max(m[5], m[7])]
		start, end := unitsLen(before), unitsLen(text[:stop])
		if slices.ContainsFunc(paired, func(span prefixSpan) bool { return span.start < end && span.offerEnd > start }) {
			continue
		}
		if m[6] < 0 && !directContact.MatchString(reportSource(view[m[4]:m[5]])) && !overlapsLink(added, start, end) {
			continue
		}
		rest, _ := nextReportTerm(text[stop:])
		sameWage := slices.Contains(words, wageAmount.FindString(terms))
		if m[6] >= 0 {
			addr := view[m[6]:m[7]]
			mention := strings.HasPrefix(addr, "@")
			if postReference.MatchString(addr) {
				continue
			}
			sameAddress := slices.ContainsFunc(words, func(word string) bool {
				return sameDestinations([]string{addr}, []string{word})
			})
			// Compare the contact before interpreting the request. A
			// comma before "удалите" does not detach a listing's address.
			// A separate addressee or callback belongs to the complaint.
			if mention && !sameAddress && moderatorAddressee(text[offsets[m[5]]:offsets[m[6]]], rest) {
				if sameWage && !overlapsLink(added, start, end) &&
					(sentenceEnd.MatchString(text[offsets[m[5]]:offsets[m[6]]]) ||
						directContact.MatchString(reportSource(view[m[4]:m[5]]))) {
					u.Remove(start, unitsLen(text[:offsets[m[5]]])-start)
				}
				continue
			}
			if !sameWage || !sameAddress {
				// A new wage with its own destination is a separate
				// listing. With the same wage a new mention might be
				// addressed to a moderator, requiring corroboration.
				spans = append(spans, prefixSpan{start, unitsLen(text[:offsets[m[6]]]), end, !sameWage || !mention})
				continue
			}
		}
		if overlapsLink(added, start, end) {
			spans = append(spans, prefixSpan{start, end, end, true})
			continue
		}
		// A repeated wage and inbox alone do not establish authorship.
		// Preserve the full pitch if the instruction continues to a new
		// destination, payment term or other commercial condition.
		if sameWage && !continuesCroppedOffer(rest, "") {
			u.Remove(start, end-start)
		}
	}
	return spans
}

func (topics reportTopics) standaloneListing(listing string) bool {
	if jobDestination.MatchString(listing) && !postReference.MatchString(listing) {
		return true
	}
	if !topics.shared(listing) {
		return jobListing.MatchString(listing) || productListing.MatchString(listing)
	}
	// A link to a Telegram post can be evidence for the moderator.
	if !messageURLPattern.MatchString(listing) || postReference.MatchString(listing) {
		return false
	}
	if productListing.MatchString(listing) {
		return true
	}
	// A VPN performance claim needs its own advertising destination.
	// An unrelated link in another sentence cannot corroborate it.
	if topics.vpn && reportVPN.MatchString(listing) {
		signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: listing, HasLink: true})
		return signal.EvidenceCoverage >= .5 && signalScore(signal) >= .9 &&
			slices.Contains(signal.ReasonCodes, detection.ReasonVPNPromotion) &&
			!slices.Contains(signal.ReasonCodes, detection.ReasonShortSolicitation)
	}
	return false
}

func (topics reportTopics) shared(text string) bool {
	return topics.account && reportAccount.MatchString(text) ||
		topics.job && reportJob.MatchString(text) || topics.vpn && reportVPN.MatchString(text)
}

// A complete seller instruction may follow a period or a line break.
// A handle in "напишите @user, что делать" is not such an instruction.
func directsToSeller(sentence string) bool {
	s := reportSource(sentence)
	span := sellerContact.FindStringIndex(s)
	if span == nil || span[1] != len(s) || invitationHandle.MatchString(s[:span[0]]) {
		return false
	}
	before := reportSource(s[:span[0]])
	return before == "" || saleLabel.MatchString(before)
}

// Distinguish an addressee from a recruiter named in the contact
// instructions. Ignore only the latter when looking for moderator cues.
// The original words and the destination stay available for screening.
const staffRole = `(?:админ(?:истратор)?|модератор)`
const staffInbox = `(?:\s+` + inbox + `)?`

// Capture the instruction separately from its leading delimiter. Only
// separators inside the instruction belong to its layout.
var staffContact = regexp.MustCompile(`(?i)(?:^|[^\pL])((?:` +
	`(?:(?:на)?пиши(?:те)?|(?:на)?писать|обращай(?:ся|тесь) к|(?:связь|связи|связаться) с|подробности у)` +
	staffInbox + `\s+(?:наш(?:ему|им|его)\s+)?` + staffRole + `(?:у|ом|а)|` +
	`(?:наш\s+|контакты?[\s:—-]+)` + staffRole + `)` + staffInbox + `[\s,:!—–-]+` + saleAddress + `)`)

// A copied vacancy extended with a new recruiter destination must
// stay intact, just like an invitation with a changed URL. The contact
// must overlap or directly follow the vacancy, not a later comment.
const recruiterLabel = `(?:контакты?|ссылка|менеджеру|рекрутеру|менеджер|рекрутер|писать|пишите|здесь|сюда|по ссылке|для связи|связь)`

var recruitingStaff = regexp.MustCompile(`(?i)(?:^|[^\pL])наш(?:ему|им|его)?\s+` + staffRole + `(?:у|ом|а)?(?:[^\pL]|$)`)

var saleAddress = `(?:` + salesHandle + `|` + messageURLPattern.String() + `)`

var (
	singleDestination    = regexp.MustCompile(`(?i)^` + saleAddress + `$`)
	recruiterCaption     = regexp.MustCompile(`(?i)^` + recruiterLabel + `(?: в лс)?$`)
	recruiterDestination = regexp.MustCompile(`(?i)^(?:` + recruiterLabel + `(?: в лс)?[\s:—-]+)?` + saleAddress + `(?:$|[^\pL\pN_])`)
	// A second explicitly labelled recruitment contact may follow the
	// first address. Require the complete suffix to be contact details.
	alternateRecruiter = regexp.MustCompile(`(?i)^` + salesHandle + `[\s,;:.!?…—–-]+` +
		`(?:(?:также|для связи)\s+)?(?:(?:на)?пишите\s+|контакты?[\s:—-]+)` +
		`(?:наш(?:ему)?\s+` + staffRole + `у?|(?:нашему\s+)?(?:менеджеру|рекрутеру))\s+` + salesHandle + `$`)
	// A handle followed by free-form commentary may address a moderator.
	// Require the rest to continue the contact list or the invitation.
	recruiterChoice = regexp.MustCompile(`(?i)(?:^|[ ,;/|])(?:или|либо) ` + salesHandle + `(?:$|[^\pL\pN_])`)
	addressList     = regexp.MustCompile(`(?i)^` + salesHandle + `(?:[\s,;/|]+(?:(?:или|и|либо)\s+)?` + saleAddress + `)*(?:[\s,]+(?:прямо )?(?:сейчас|сегодня|срочно))?$`)
)

// Bind only a complete list of contacts to a copied solicitation.
// Further prose is a separate comment unless it explicitly continues
// the invitation. In particular a request to reply is ambiguous.
func classifyAddresses(next string) hiringContactKind {
	if postReference.MatchString(next) || reportNarrative(next) {
		return noHiringContact
	}
	list := reportSource(next)
	if addressList.MatchString(list) {
		if messageURLPattern.MatchString(list) {
			return recruitingDestination
		}
		// Several handles may address several moderators. Urgency and
		// the number of unlabelled mentions do not establish authorship.
		return ambiguousMention
	}
	first := sentenceEnd.FindStringIndex(next)
	if first == nil || !addressList.MatchString(reportSource(next[:first[0]])) {
		return noHiringContact
	}
	rest := next[first[1]:]
	second := sentenceEnd.FindStringIndex(rest)
	if second != nil && supportQuestion.MatchString(reportSource(rest[:second[0]])) &&
		directContact.MatchString(rest[second[1]:]) {
		return recruitingDestination
	}
	return noHiringContact
}

// An explicit change of speaker before the vacancy establishes who
// is hiring even when the new address includes hours or other prose.
var hiringSubject = regexp.MustCompile(`(?i)(?:^|[.!?…\r\n,;—–])\s*(?:(?:а|но|зато)\s+)?(?:мы|я|нам|мне|у нас|у меня)\s+$`)

// Evidence can be the anchor itself or a caption following a link.
// A request to intervene can explain an appended address. It cannot
// explain replacing an original destination or switching to "а мы".
// Only decide whether to reuse the copy here. Independent content in
// the rest of the report is always screened separately.
func evidenceDestination(next string, independent bool) bool {
	contact, rest := next, ""
	if i := sentenceEnd.FindStringIndex(next); i != nil {
		contact, rest = next[:i[0]], next[i[1]:]
	}
	if postReference.MatchString(contact) {
		return true
	}
	if !independent && reportNarrative(messageURLPattern.ReplaceAllString(next, " ")) {
		return true
	}
	if i := sentenceEnd.FindStringIndex(rest); i != nil {
		rest = rest[:i[0]]
	}
	return proofLabel.MatchString(contact) || proofLabel.MatchString(rest)
}

type hiringContactKind uint8

const (
	noHiringContact hiringContactKind = iota
	ambiguousMention
	recruitingDestination
	adoptedVacancy
)

func hiringContact(before, fragment, after string, u telegramapi.TextMask, end int, added []messageEntity) hiringContactKind {
	// A speaker change introduces an independent listing. Its contact
	// details may start a new sentence. A separate address otherwise
	// belongs to the comment, not to the vacancy.
	own := hiringSubject.MatchString(before)
	kind := recruitingDestination
	if own {
		kind = adoptedVacancy
	}
	next := strings.TrimLeftFunc(after, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(",:;–—-", r) || own && strings.ContainsRune(".!?…", r)
	})
	// Without a change of speaker, a new instruction to contact staff
	// cannot turn a copied "пишите в ЛС" into the reporter's offer.
	if !own && !reportPrefix.MatchString(before) && !reportNarrative(fragment+after) {
		requests := detection.RemovalRequests(before)
		separate := len(requests) > 0 && strings.TrimSpace(before[requests[len(requests)-1][1]:]) == ""
		if separate && alternateRecruiter.MatchString(reportSource(next)) {
			return kind
		}
		for _, span := range staffContact.FindAllStringSubmatchIndex(fragment+after, -1) {
			start, stop := span[2]-len(fragment), span[3]-len(fragment)
			if stop <= 0 || !recruitingStaff.MatchString(after[:stop]) || (start >= 0 && (!separate || reportContact.MatchString(fragment))) {
				continue
			}
			gap := after[:max(0, start)]
			if !sentenceEnd.MatchString(gap) && reportSource(gap) == "" && reportSource(after[stop:]) == "" {
				return kind
			}
		}
	}
	// A bare URL attached to the advertised rate is part of the
	// vacancy even when the inbox instruction precedes the rate.
	// An evidence caption or Telegram post still identifies a report.
	if url := messageURLPattern.FindStringIndex(next); url != nil && url[0] == 0 &&
		!sentenceEnd.MatchString(after[:len(after)-len(next)]) {
		contact, rate := reportContact.FindStringIndex(fragment), offeredPay.FindStringIndex(fragment)
		if contact != nil && rate != nil && contact[0] < rate[0] {
			if evidenceDestination(next, true) {
				return noHiringContact
			}
			return kind
		}
	}
	if evidenceDestination(next, own) {
		return noHiringContact
	}
	// The speaker has expressly adopted the listing. The location
	// of a new contact within its instructions is purely formatting.
	if own && (invitationHandle.MatchString(next) || messageURLPattern.MatchString(next)) {
		return adoptedVacancy
	}
	if recruiterDestination.MatchString(next) {
		// Classify the exact same suffix that matched the contact.
		// Its original whitespace still counts toward Telegram offsets.
		if !addressed.MatchString(next) {
			return kind
		}
		addresses := classifyAddresses(next)
		// A choice of recruiters can complete an open contact instruction.
		// It cannot revive a copied rate or a completed destination.
		if addresses == ambiguousMention && recruiterChoice.MatchString(reportSource(next)) &&
			!reportPrefix.MatchString(before) && directContact.MatchString(fragment) &&
			!strings.Contains(fragment, "@") && !messageURLPattern.MatchString(fragment) {
			return recruitingDestination
		}
		return addresses
	}
	for _, link := range added {
		if link.Offset < end || link.Length <= 0 || link.Offset > len(u)-link.Length || postReference.MatchString(link.URL) {
			continue
		}
		anchor := u[link.Offset : link.Offset+link.Length].Visible()
		prefix := reportSource(strings.TrimLeft(u[end:link.Offset].Visible(), " .,!?:;–—-…\t\r\n"))
		if !reportNarrative(anchor) && (own || (recruiterCaption.MatchString(anchor) && prefix == "") || recruiterCaption.MatchString(prefix)) {
			return kind
		}
	}

	return noHiringContact
}

var adviceQuestion = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:что (?:мне |нам |теперь |дальше )?делать|как (?:мне |нам )?(?:быть|поступить|пожаловаться)|помогите|подскажите)(?:[^\pL]|$)`)

func asksForAdvice(text string) bool {
	return adviceQuestion.MatchString(text) && !sellerVoice.MatchString(text) &&
		!saleLabel.MatchString(text) && !messageURLPattern.MatchString(text)
}

func moderatorRequest(text string) bool {
	return asksForAdvice(text) || reportRequest.MatchString(staffContact.ReplaceAllString(detection.WithoutSalesAssurances(text), " "))
}

func reportNarrative(text string) bool {
	return moderatorRequest(text) || contactWarning.MatchString(text) || lossNarrative.MatchString(text) ||
		proofLabel.MatchString(text) || negatedInvitation.MatchString(text) || sourceOwner.MatchString(text) ||
		(addressed.MatchString(text) && saleLabel.MatchString(text))
}

// A classifier can confirm the subject of a complaint, not who made
// the offer. Require the hiring statement to open a sentence of its own.
// In particular, "нужны курьеры" embedded in a paraphrase is not enough.
var hiringVoice = regexp.MustCompile(`(?i)(?:^|[.!?…\r\n])[\s\p{So}]*` +
	`(?:(?:всем привет|приветствую|добрый день|срочно|сейчас|мы|я|а я|а мы|нам|мне|в нашу команду)[,!\s]+)*` +
	`(?:(?:ищу|ищем|набираю|набираем|требуются|требуется|нужны|нужен|нанимаю|нанимаем|набор)\s+(?:\d+\s+)?(?:люди|людей|человек|сотрудник|команд|работник|курьер|ребят|водител|менеджер|траффер)|` +
	`(?:у (?:меня|нас) (?:есть )?|есть |предлага(?:ю|ем) )(?:(?:быстрая|легкая|лёгкая|разовая) )?(?:подработк|работ)|` +
	`(?:даю|даем|даём|дам|предлагаю) ворк` +
	`)\pL*(?:[^\pL]|$)`)

var speakerChange = regexp.MustCompile(`(?i)[,;—–]\s*(?:а|но)\s+(?:я|мы|у меня|у нас)\s+`)

var speechInbox = regexp.MustCompile(`(?i)^\s+(?:мне\s+)?` + inbox + `$`)

// A speech break belongs between the attribution and the product.
// Exclude URL schemes and hyphens within a word.
var speechBreak = regexp.MustCompile(`[\r\n]|[:,;](?:[^/]|$)|(?:^|[\s\p{Z}])[–—-]|[–—-](?:[\s\p{Z}]|$)`)

// Short recruiting headlines also occur as exclamations or on
// their own line. A descriptive reference ("пишет о работе") is not
// an introduction to the next offer.
var directQuestion = regexp.MustCompile(`(?i)(?:^|[:;,—–\r\n-])[\s\p{So}]*(?:ищешь|ищете|хочешь|хотите|интересует|нужна|нужен)\s+`)

func questionLead(sentence string) bool {
	end := strings.TrimRightFunc(sentence, func(r rune) bool {
		return r != '?' && (unicode.IsSpace(r) || unicode.IsPunct(r) || unicode.IsSymbol(r))
	})
	return strings.HasSuffix(end, "?") || directQuestion.MatchString(sentence)
}

func introducedTopic(sentence string) reportTopics {
	_, end := detection.OfferAttribution(sentence)
	if end < 0 {
		return reportTopics{}
	}
	tail := strings.TrimRightFunc(sentence[end:], unicode.IsSpace)
	// An attributed question can introduce an answer in the same
	// subject, even when the reporting verb has no punctuation.
	if questionLead(tail) {
		if reportJob.MatchString(tail) || earningsQuestion.MatchString(tail) {
			return reportTopics{job: true}
		}
		if reportAccount.MatchString(tail) {
			return reportTopics{account: true}
		}
	}
	topic := reportVPN.FindStringIndex(tail)
	sep := speechBreak.FindStringIndex(tail)
	return reportTopics{vpn: activationLead(tail) || (topic != nil && sep != nil && sep[0] <= topic[0])}
}

// A line break can separate a speech introduction from its object.
// Join only the next statement. A copied or quoted span, already masked
// in Telegram coordinates, fills that role even if it is now invisible.
func introducesNextLine(line string, mask telegramapi.TextMask) bool {
	header := strings.TrimRightFunc(line, unicode.IsSpace)
	if header == "" || strings.ContainsAny(header, "\r\n") {
		return false
	}
	_, end := detection.OfferAttribution(header)
	if end < 0 || (end < len(header) && strings.TrimRight(header, ":;,–—-") == header && !speechInbox.MatchString(header[end:])) {
		return false
	}
	return !slices.Contains(mask[unitsLen(header):unitsLen(line)], 0)
}

// An imperative introduced as another person's words is still evidence
// for the report. Stop at an explicit switch back to the speaker. A
// reference after a hiring pitch cannot retroactively attribute it.
func attributedPrefix(sentence string) int {
	at, _ := detection.OfferAttribution(sentence)
	if at < 0 || hiringVoice.MatchString(sentence[:at]) || ownTrade.MatchString(sentence[:at]) {
		return 0
	}
	if next := speakerChange.FindStringIndex(sentence[at:]); next != nil {
		rest := strings.TrimLeft(sentence[at+next[0]:], ",;—– \t")
		return len(sentence) - len(rest)
	}
	return len(sentence)
}

// A paid hiring request with its own address still needs screening
// when its wording is outside the automatic recruitment rules. This
// is a routing decision only, with no change to the evidence score.
var offeredPay = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])` + salesPrice + `(?:$|[^\pL\pN])`)

func paidHiringContact(text string) bool {
	return hiringVoice.MatchString(text) && offeredPay.MatchString(text) &&
		(invitationHandle.MatchString(text) || messageURLPattern.MatchString(text)) &&
		!reportNarrative(text)
}

// Evaluate a whole passage: a position, rate and call to action may
// occupy different sentences. A service verb such as "сделаю" only
// counts with a commercial object recognized by the normal detector.
// Never use a generic price/contact match to override a complaint.
func (topics reportTopics) independentOffer(passage string, hasLink bool) bool {
	if strings.TrimSpace(passage) == "" {
		return false
	}
	hasLink = hasLink || messageURLPattern.MatchString(passage)
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: passage, HasLink: hasLink})
	if signal.EvidenceCoverage < .5 || signalScore(signal) < .9 {
		return paidHiringContact(passage)
	}
	// Recruitment rules describe the pitch, even when it is repeated
	// by a victim. Apply the same ownership test to every job detector
	// before considering the strength of the rule or any links.
	if topics.job && jobSignal(signal) {
		return hiringVoice.MatchString(passage)
	}
	// A provisional offer still needs the classifier. Its destination
	// may be a Telegram handle or DM instruction rather than a URL.
	if !topics.shared(passage) && (hasLink || slices.Contains(signal.ReasonCodes, detection.ReasonShortSolicitation)) {
		return true
	}
	for _, reason := range signal.ReasonCodes {
		switch reason {
		case detection.ReasonMassJobOffer:
			if hiringVoice.MatchString(passage) || slices.Contains(signal.MatchedRules, "MESSAGE_AD_JOB_01") {
				return true
			}
		case detection.ReasonRecruitmentSpam, detection.ReasonInformalJobOffer, detection.ReasonServiceOffer,
			detection.ReasonEducationDocumentOffer,
			detection.ReasonOpaqueTradeOffer, detection.ReasonAdultContent:
			return true
		}
	}
	return false
}

// Evidence sharing can itself have a contact instruction. Only separate
// it from a neighbouring clause if that clause contains a complete offer
// in the author's own voice. Keep all offsets in Telegram coordinates.
var proofSeparator = regexp.MustCompile(`[,;—–]\s*|:\s+`)

func (topics reportTopics) separateProof(u telegramapi.TextMask, offset int, sentence string) bool {
	// Only the word belongs to the proof marker. Punctuation next to
	// either edge may delimit an independent invitation.
	proof := proofLabel.FindStringSubmatchIndex(sentence)
	if proof == nil {
		return false
	}
	offer := func(s string) bool {
		if reportNarrative(s) || attributedPrefix(s) > 0 {
			return false
		}
		// "Обращайтесь ко мне, скрины дам" invites evidence requests.
		// A contact phrase cannot by itself turn a description into a sale.
		if !ownTrade.MatchString(s) {
			return topics.independentOffer(s, false)
		}
		signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: s})
		return signalScore(signal) >= .9 && signal.EvidenceCoverage >= .5
	}
	// Consider the longest clause first on each side, so that the
	// product, payment and invitation stay together.
	left, right := 0, len(sentence)
	for _, cut := range proofSeparator.FindAllStringIndex(sentence, -1) {
		if cut[1] <= proof[2] {
			left = cut[0]
		}
		if cut[0] >= proof[3] {
			right = cut[1]
			break
		}
	}
	if left > 0 && !offer(sentence[:left]) {
		left = 0
	}
	if right < len(sentence) && !offer(sentence[right:]) {
		right = len(sentence)
	}
	u.Remove(offset+unitsLen(sentence[:left]), unitsLen(sentence[left:right]))
	return left > 0 || right < len(sentence)
}

// A quoted job or VPN pitch can be split into a heading, terms and
// contact lines. Only dependent fragments carry the previous attribution
// forward. A new product, plea to a moderator or hiring statement ends it.
var (
	reportedTerms       = regexp.MustCompile(`(?i)^[\s.]*(?:оплата|выплаты?|зарплата|ставка|вознаграждение)(?:\s|:|$)`)
	reportedPrice       = regexp.MustCompile(`(?i)^` + salesPrice + `(?: (?:за смену|в день|за час))?(?:[, ]+` + inbox + `)?$`)
	reportedDestination = regexp.MustCompile(`(?i)^(?:(?:на)?пиши(?:те)?(?: мне| нам)?|(?:на)?писать|контакты?|связь|подробности|ссылка)?[\s:—-]*(?:` + inbox + `\s*)?(?:` + salesHandle + `|(?:https?://|t\.me/)\S+)?$`)
	reportedActivation  = regexp.MustCompile(`(?i)^(?:подключи(?:сь|те|тесь)?|подключай(?:ся|тесь)|попробуй(?:те)?)(?: к)?(?: нему| этому)?(?: бесплатный| бесплатному)?(?: vpn| впн)?(?: по ссылке)?(?: (?:https?://|t\.me/)\S+| ` + salesHandle + `)?$`)
	connectivityLead    = regexp.MustCompile(`(?i)(?:не (?:работа|открыва|подключа|груз|загружа|звон|ловит)|перестал\pL* работать|заблокирован|тормоз|пропада\pL* (?:связь|сигнал|интернет))`)
	// A blocked connection is not a request to block a user.
	networkBlocked  = regexp.MustCompile(`(?i)заблокирован(?:а|ы|о)?(?:$|[^\pL])`)
	supportQuestion = regexp.MustCompile(`(?i)^(?:(?:есть |остались )?вопросы|интересны детали|интересуют подробности)$`)
)

// Match dependent parts of a vacancy, not arbitrary text following
// one. In particular a commercial offer in another category can start
// on a new line and put its destination on a later one.
// Apply the condition to the subject of the clause. An unrelated ad
// can also mention a daily rate or experience later in the sentence.
var jobCondition = regexp.MustCompile(`(?i)^[\p{So}\s]*(?:` +
	`(?:(?:свободн|гибк|удобн|сменн|индивидуальн)\pL* )?(?:график\pL*|смен[аыу])|(?:частичн\pL* |полн\pL* )?занятост\pL*|` +
	`(?:выгодные |отличные )?условия|удал[её]н\pL*|работать|(?:можно |работа )?(?:совмещать|из дома|с телефона)|` +
	`(?:(?:можно |работа )?без |никаких )?(?:опыт\pL*|вложени\pL*|обучени\pL*|регистрации|предоплаты|собеседовани\pL*)|` +
	`(?:нужен|необходим|понадобится|достаточно) (?:только )?(?:телефон|смартфон|компьютер|ноутбук)|` +
	`(?:(?:всего|от|до|по|только) )?(?:(?:\d+(?:[-–—]\d+)?|[\pL]+) (?:час\pL*|дней|смен\pL*|лет)|18\+)|` +
	`(?:в|за) (?:смену|день|час|неделю|месяц)|ежедневно|(?:ежедневн\pL* |еженедельн\pL* )?(?:плата|оплата|доход|выплаты?|расч[её]т|зарплата|зп|з/п)` +
	`)(?:$|[^\pL])`)

var jobRate = regexp.MustCompile(`(?i)^(?:(?:платим|плачу|выплаты?|ставка|оплата|аванс|доход|зарплата|заработок|зп|з/п)[: —–-]+)?(?:от |до |по )?` + salesPrice + `(?:$|[^\pL\pN])`)
var jobContact = regexp.MustCompile(`(?i)^(?:(?:на)?пиши(?:те)?|(?:на)?писать|` + contactInvitation +
	`) (?:к нам |ко мне |мне |нам )?(?:` + inbox + `|` + salesHandle + `)(?:$|[, ]+)`)

// A service named as a duty or qualification describes the position.
// Do not use the shared service noun to infer a new seller. An explicit
// sale, invitation or separate contact is still screened on its own.
const dutyPattern = `(?:(?:ваш[аи]|тво[ия]|основные|должностные|рабочие|наши|необходимые) )?(?:` +
	`обязанност[ьи]|задач[аи]|требовани[ея]|навыки|функции|опыт|умение|знание|` +
	`(?:что )?(?:нужно|надо|необходимо|предстоит|прид[её]тся|нужно будет) (?:делать|уметь|знать)|` +
	`(?:нужен|требуется|необходим|желателен|приветствуется) (?:опыт|навык)|` +
	`(?:от вас|от тебя) (?:нужно|требуется|требуются)|в (?:обязанности|задачи) вход[ия]т|работа (?:заключается в|[-–—:])` +
	`)(?:$|[^\pL])`

var dutyLabel = regexp.MustCompile(`(?i)^` + dutyPattern)
var dutySection = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_])(` + dutyPattern + `)`)

// An attributed vacancy may introduce its duties on the same line as
// the hiring statement. Check the duty clause on its own, without the
// preceding employer verb, payment terms or reporting introduction.
func beginsDutySection(line string) bool {
	if !strings.ContainsAny(line, "\r\n") {
		return false
	}
	text := reportSource(line)
	for _, match := range dutySection.FindAllStringSubmatchIndex(text, -1) {
		if dutyDescription(text[match[2]:]) {
			return true
		}
	}
	return false
}

func vacancyDuty(s string) bool {
	return dutyLabel.MatchString(s) && dutyDescription(s)
}

// Once a heading introduces a list, a service noun can be one of
// several duties. A first-person offer, rate or contact is a separate
// clause. Do not lend that offer the vacancy's attribution or links.
func dutyDescription(s string) bool {
	// "Ответы в ЛС" describes a task. An instruction to write,
	// a service with a contact or a seller's address is different.
	if strings.Contains(s, "@") || messageURLPattern.MatchString(s) ||
		newSpeaker.MatchString(s) || speakerChange.MatchString(s) ||
		dutyOffer.MatchString(s) || detection.HasServiceVerb(s) ||
		(reportContact.MatchString(s) && detection.HasServiceSubject(s)) {
		return false
	}
	// A noun such as "продажа" or "набор" names a task just as
	// "монтаж" does. Check its terms before assigning it to a seller.
	return !sellerVoice.MatchString(requiredEquipment.ReplaceAllString(s, ""))
}

var requiredEquipment = regexp.MustCompile(`(?i)^требуются (?:только )?(?:телефон|ноутбук|смартфон|компьютер|интернет)(?:$|[^\pL])`)

const commercialAction = `оформлю|смонтирую|пополняю|пополню|подниму|закажи\pL*|регистрируй\pL*|играй\pL*`

var dutyOffer = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:` + salesPrice + `|(?:на)?пиши(?:те)?|` + commercialAction + `)(?:$|[^\pL])`)

func jobDetail(s string) bool {
	if vacancyDuty(s) {
		return true
	}
	if detection.HasServiceSubject(s) || ownTrade.MatchString(s) || saleLabel.MatchString(s) || reportAccount.MatchString(s) || reportVPN.MatchString(s) {
		return false
	}
	term := !sellerVoice.MatchString(s) && (reportJob.MatchString(s) || jobCondition.MatchString(s))
	if !term && !jobContact.MatchString(s) && !jobRate.MatchString(s) {
		return false
	}
	// A shared phrase such as "пишите в ЛС" cannot attribute another
	// independently recognized commercial offer to the quoted employer.
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: s})
	return signalScore(signal) < .9 || jobSignal(signal)
}

var earningsQuestion = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:зарабат\pL*|доход\pL*|деньги|денег|свободное время)(?:[^\pL]|$)`)
var newSpeaker = regexp.MustCompile(`(?i)^[\s\p{So}]*(?:(?:но|а|зато|теперь|кстати)[,\s]+)*(?:я|мы|мне|нам|мой|наш|у меня|у нас)(?:[^\pL]|$)`)

type reportedPassage struct {
	active bool
	lead   reportTopics
	// A vacancy can give the role, working conditions, pay and contact
	// in separate sentences. Remember the speaker across those details.
	jobDetails bool
	// A heading applies to all of its lines, until the next section.
	duties, markedDuties bool
}

// A vacancy can include arbitrary qualifications between its role,
// work description and pay. Defer attribution for these sentences until
// the next employment term. Do not span a speaker, product or contact.
var otherPitch = regexp.MustCompile(`(?i)(?:^|[^\pL])(?:` +
	commercialAction + `|курс(?:ы|а|ов)?|казино|депозит\pL*|крипт\pL*|инвест\pL*|займ\pL*|кредит\pL*|розыгрыш\pL*` +
	`)(?:$|[^\pL])`)

// A requirement for equipment and an employer-provided benefit can
// both use words found in fresh offers. Check the hiring subject before
// treating the verb on its own as a speaker change.
var employerTerm = regexp.MustCompile(`(?i)^(?:предлагаем|требуются|требуется)\s+`)

func possibleQualification(sentence string) bool {
	s := detection.TrimOfferDecoration(reportSource(sentence))
	if newSpeaker.MatchString(s) || speakerChange.MatchString(s) || reportNarrative(s) ||
		reportContact.MatchString(s) || strings.Contains(s, "@") || messageURLPattern.MatchString(s) ||
		otherPitch.MatchString(s) || detection.HasServiceVerb(s) || detection.HasServiceSubject(s) || reportAccount.MatchString(s) || reportVPN.MatchString(s) ||
		sellerVoice.MatchString(employerTerm.ReplaceAllString(s, "")) || saleLabel.MatchString(s) || hiringVoice.MatchString(s) {
		return false
	}
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: s})
	return signalScore(signal) == 0
}

// Decide on the entire prospective continuation. A service name
// with its own price and destination is a separate pitch even when
// none of its sentences would trigger a detector in isolation.
func resumesVacancy(gap, next string) bool {
	s := detection.TrimOfferDecoration(reportSource(next))
	if vacancyDuty(s) {
		return true
	}
	if detection.HasServiceSubject(gap) {
		return (jobCondition.MatchString(s) || reportJob.MatchString(s)) && !jobRate.MatchString(s)
	}
	if attributedPrefix(next) != 0 || !(hiringVoice.MatchString(s) || reportJob.MatchString(s) ||
		jobCondition.MatchString(s) || jobRate.MatchString(s)) {
		return false
	}
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: gap + next})
	return signalScore(signal) < .9 || jobSignal(signal)
}

func markedDuty(sentence string) bool {
	raw := reportSource(sentence)
	plain := detection.TrimOfferDecoration(raw)
	return plain != "" && !strings.HasPrefix(raw, plain)
}

func (p reportedPassage) dutyItem(sentence, s string) bool {
	if !p.duties || !dutyDescription(s) {
		return false
	}
	// A separate service followed by a rate is not a list item. A
	// marked list ends at its first unmarked line. A plain list uses
	// line breaks rather than sentence separators.
	return markedDuty(sentence) || (!p.markedDuties && strings.ContainsAny(sentence, "\r\n"))
}

// Bind order instructions to the start of the clause, after a price
// if present. "Принимать заказы в магазине" describes a job, whereas
// "Заказы в личку" directs customers to the seller.
var customerOrder = regexp.MustCompile(`(?i)^(?:закажи(?:те)?|заказывай(?:те)?|заказать|купить|покупай(?:те)?|` +
	`принима(?:ю|ем) заказы|(?:для|по поводу|для оформления) заказ(?:а|ов)|по заказам|заказы?)(?:$|[^\pL])`)
var customerPrice = regexp.MustCompile(`(?i)^(?:цена|стоимость|прайс|тариф)[: —–-]+` + salesPrice + `(?:$|[^\pL\pN])`)
var productPrice = regexp.MustCompile(`(?i)^` + salesPrice + `(?:$|[ ,:;—–-]+)`)

// Check the terms attached to a prospective product heading before
// masking it. Only follow adjacent plan or price lines. Another duty,
// hiring condition or speaker ends the lookahead. An employer's wage
// and request for replies do not on their own establish customer orders.
func startsDutyOffer(sentence, following string) bool {
	heading := detection.TrimOfferDecoration(reportSource(sentence))
	if !dutyDescription(heading) || dutyLabel.MatchString(heading) {
		return false
	}
	// Reuse the commercial rules on a complete item, including a
	// destination placed on the following line. Never attach a second
	// duty or an employer's wage to a potential product heading.
	term, _ := nextReportTerm(following)
	address := messageURLPattern.MatchString(term) || invitationHandle.MatchString(term)
	if otherPitch.MatchString(heading) || invitationVerb.MatchString(heading) || address {
		candidate := heading
		if address && reportedDestination.MatchString(term) {
			candidate += " " + term
		}
		signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: candidate})
		if signalScore(signal) >= .9 && signal.EvidenceCoverage >= .5 && !jobSignal(signal) &&
			!slices.Contains(signal.ReasonCodes, detection.ReasonShortSolicitation) {
			return true
		}
	}
	vpn := detection.IsVPNHeading(heading)
	service := detection.HasServiceSubject(heading)
	sale := saleLabel.MatchString(heading)
	if !vpn && !service && !sale {
		return false
	}
	terms := following
	priced := false
	for following != "" {
		term, next := nextReportTerm(following)
		following = next
		if vpn {
			if detection.IsVPNPlanDetail(term) {
				continue
			}
			return detection.ContinuesVPNPitch(term)
		}
		if customerPrice.MatchString(term) {
			return true
		}
		// Do not turn a wage such as "5000 рублей в день" into
		// a product price and borrow a later recruiter contact.
		if price := productPrice.FindStringIndex(term); price != nil {
			priced = true
			term = term[price[1]:]
			if term == "" {
				continue
			}
		}
		// A second duty like "Заказы по телефону" has no
		// transaction of its own. Require price or destination.
		address := invitationHandle.MatchString(term) || messageURLPattern.MatchString(term)
		if customerOrder.MatchString(term) && (priced || address) {
			return true
		}
		// A seller's own price and address can complete a named
		// service. With a generic sales or staffing duty, require
		// independent evidence of an actual trade in that product.
		contact := sellerContact.FindStringIndex(term)
		if !reportedDestination.MatchString(term) && (contact == nil || contact[0] != 0) {
			return false
		}
		if service && priced && address {
			return true
		}
		if !sale {
			return false
		}
		offer := sentence + terms[:len(terms)-len(following)]
		signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: offer})
		return slices.Contains(signal.ReasonCodes, detection.ReasonAccountTrade) || slices.Contains(signal.ReasonCodes, detection.ReasonSubscriptionSale)
	}
	return false
}

func (p reportedPassage) continues(sentence string) bool {
	s := detection.TrimOfferDecoration(reportSource(sentence))
	if newSpeaker.MatchString(s) {
		return false
	}
	// Do not infer a new seller from a schedule, a daily rate or a DM
	// instruction. A new hiring statement, product or first-person sale
	// is screened separately. Moderator requests delimit passages.
	if p.jobDetails || p.lead.job {
		if p.dutyItem(sentence, s) {
			return true
		}
		if hiringVoice.MatchString(s) {
			return p.lead.job
		}
		if jobDetail(s) {
			return true
		}
	}
	if p.lead.account && reportAccount.MatchString(s) {
		return true
	}
	if p.lead.vpn && (detection.ContinuesVPNPitch(s) || reportedActivation.MatchString(s)) {
		return true
	}
	if reportedDestination.MatchString(s) || reportedPrice.MatchString(s) || supportQuestion.MatchString(s) {
		return true
	}
	return reportedTerms.MatchString(s) && !sellerVoice.MatchString(s) && !saleLabel.MatchString(s)
}

// Do not treat questions about work or trading as connectivity problems.
func activationLead(sentence string) bool {
	return (connectivityLead.MatchString(sentence) || strings.Contains(sentence, "?")) &&
		!reportJob.MatchString(sentence) && !reportAccount.MatchString(sentence)
}

// A reference such as "он пишет о работе" does not begin a quote.
func introducedListing(tail string) string {
	sep := speechBreak.FindStringIndex(tail)
	if sep == nil {
		return ""
	}
	return detection.TrimOfferDecoration(strings.TrimLeft(tail[sep[0]:], ":;,—–- \t\r\n"))
}

func introducesJob(tail string) bool {
	listing := introducedListing(tail)
	return hiringVoice.MatchString(listing) ||
		(!reportVPN.MatchString(listing) && !reportAccount.MatchString(listing) &&
			(reportJob.MatchString(listing) || jobCondition.MatchString(listing)))
}

func (p *reportedPassage) prefix(sentence string) int {
	wasJob := p.jobDetails
	prefix := attributedPrefix(sentence)
	if prefix == 0 && p.lead != (reportTopics{}) && !newSpeaker.MatchString(sentence) &&
		!sellerVoice.MatchString(sentence) && !saleLabel.MatchString(sentence) &&
		!speakerChange.MatchString(sentence) && !reportNarrative(networkBlocked.ReplaceAllString(sentence, " ")) {
		question := questionLead(sentence)
		if (p.lead.vpn && (detection.TrimOfferDecoration(sentence) == "" || activationLead(sentence) || detection.IsVPNHeading(reportSource(sentence)) ||
			detection.IsVPNPlanDetail(sentence))) ||
			(question && !reportVPN.MatchString(sentence) &&
				(p.lead.job && !reportAccount.MatchString(sentence) || p.lead.account && !reportJob.MatchString(sentence))) {
			return len(sentence)
		}
	}
	if prefix == 0 && p.active {
		// In "Нужны курьеры, а я продаю ..." only the first
		// clause belongs to the quoted answer.
		end := len(sentence)
		if change := speakerChange.FindStringIndex(sentence); change != nil {
			end = change[0]
		}
		if p.continues(sentence[:end]) {
			prefix = end
		}
	}
	p.active = prefix > 0 && prefix == len(sentence)
	if !p.active {
		*p = reportedPassage{}
		return prefix
	}
	// A heading can describe the job before the hiring sentence. Keep
	// that opening until the first recruitment or contact instruction.
	if _, end := detection.OfferAttribution(sentence); end >= 0 {
		p.lead = introducedTopic(sentence)
		p.jobDetails = introducesJob(sentence[end:])
		if p.jobDetails {
			listing := introducedListing(sentence[end:])
			p.lead.job = !hiringVoice.MatchString(listing) && !reportContact.MatchString(listing)
		}
	} else if p.lead.job && (reportJob.MatchString(sentence) || hiringVoice.MatchString(sentence) || jobCondition.MatchString(sentence)) {
		p.jobDetails = true
		p.lead.job = !hiringVoice.MatchString(sentence) && !reportContact.MatchString(sentence)
	} else {
		p.lead = reportTopics{}
	}
	// Track the section instead of concatenating lines. That preserves
	// UTF-16 offsets when only some list items belong to the citation.
	if p.jobDetails {
		s := detection.TrimOfferDecoration(reportSource(sentence))
		// An initial vacancy line can introduce an unmarked list of
		// responsibilities. The same independent-offer check applies
		// whether or not a duties label is present.
		if (!wasJob && strings.ContainsAny(sentence, "\r\n")) || beginsDutySection(sentence) {
			p.duties = true
			p.markedDuties = false
		} else {
			// Items like "Работа с клиентами" are still part of the list.
			// Section boundaries come from layout or a new solicitation.
			p.duties = p.dutyItem(sentence, s)
			p.markedDuties = p.duties && (p.markedDuties || markedDuty(sentence))
		}
	}
	if invitationVerb.MatchString(sentence) {
		p.lead = reportTopics{}
	}
	return prefix
}

// Removing part of a citation before parsing it can lose the subject
// of a question or disconnect a job title from the rest of the terms.
// Only extend a masked copy over explicitly attributed speech.
func maskCopiedPassages(u telegramapi.TextMask, intact string) {
	if at, _ := detection.OfferAttribution(intact); at < 0 {
		return
	}
	// A complete copied statement fills its own line. Only a question
	// with an answer or a vacancy with dependent details can span a copy.
	var extend, copied bool
	visitReportClauses(telegramapi.NewTextMask(intact), intact, func(sentence string, offset, prefix int) {
		if prefix == 0 {
			extend, copied = false, false
			return
		}
		part := sentence[:prefix]
		n := unitsLen(part)
		if _, end := detection.OfferAttribution(part); end >= 0 {
			extend = questionLead(part) || introducesJob(part[end:])
			copied = false
		}
		if extend && (copied || slices.Contains(u[offset:offset+n], 0)) {
			u.Remove(offset, n)
			copied = true
		}
		extend = extend && prefix == len(sentence)
	})
}

// Both explicit reports and moderator requests use the same boundaries.
// Keep byte offsets in the source and UTF-16 offsets in the mask.
func visitReportSentences(u telegramapi.TextMask, text string, visit func(sentence string, offset, prefix int)) {
	var passage reportedPassage
	start, offset := 0, 0
	pending, pendingOffset := -1, 0
	emit := func(end int) {
		sentence := text[start:end]
		// A bullet can start an independent offer. Keep the entire
		// heading and its original link offsets with the invitation.
		// An attributed job can start listing tasks without an explicit
		// heading. Check even the first item for an independent sale.
		if passage.jobDetails && markedDuty(sentence) {
			passage.duties = true
		}
		if passage.duties && startsDutyOffer(sentence, text[end:]) {
			passage = reportedPassage{}
		}
		before := passage
		prefix := passage.prefix(sentence)
		// At a change in list formatting, keep a bare service noun
		// pending. A return to employment terms attributes the task to
		// the job. A new rate or seller contact belongs to the service.
		unmarkedDuty := prefix == 0 && before.duties && detection.HasServiceSubject(sentence) &&
			dutyDescription(detection.TrimOfferDecoration(reportSource(sentence)))
		if prefix == 0 && before.jobDetails && end < len(text) && (unmarkedDuty || possibleQualification(sentence)) {
			if pending < 0 {
				pending, pendingOffset = start, offset
			}
			passage = before
			start, offset = end, offset+unitsLen(sentence)
			return
		}
		if pending >= 0 {
			// A bare address cannot close the gap. If the next sentence
			// does not resume the vacancy, preserve the intervening text
			// and evaluate the new passage with its own destination.
			gap := text[pending:start]
			if prefix > 0 && resumesVacancy(gap, sentence[:prefix]) {
				visit(gap, pendingOffset, len(gap))
			} else {
				visit(gap, pendingOffset, 0)
				passage = reportedPassage{}
				prefix = passage.prefix(sentence)
			}
			pending = -1
		}
		visit(sentence, offset, prefix)
		start, offset = end, offset+unitsLen(sentence)
	}
	// A line wrap between a staff role and its handle is not a new
	// sentence. Use the original ranges to preserve Telegram entities.
	contacts := staffContact.FindAllStringSubmatchIndex(text, -1)
	for _, end := range sentenceEnd.FindAllStringIndex(text, -1) {
		for len(contacts) > 0 && contacts[0][3] <= end[0] {
			contacts = contacts[1:]
		}
		if len(contacts) > 0 && contacts[0][2] < end[0] {
			continue
		}
		if (text[end[0]] == '\n' || text[end[0]] == '\r') && introducesNextLine(text[start:end[1]], u[offset:]) {
			continue
		}
		// In a numbered list the dot belongs to the item marker.
		if passage.jobDetails && text[end[0]] == '.' && detection.TrimOfferDecoration(text[start:end[1]]) == "" {
			continue
		}
		emit(end[1])
	}
	if start < len(text) {
		emit(len(text))
	}
}

// A request to a moderator ends a citation, even when it follows
// a comma instead of a period. Apply the same boundary with or without
// /report. Attribution comes from the speaker, not the type of offer.
// Keep unrelated text and its own links on either side of the request.
func maskCitedOffers(u telegramapi.TextMask, text string, requests [][]int) bool {
	masked := false
	prev, offset := 0, 0
	for _, req := range requests {
		end := offset + unitsLen(text[prev:req[0]])
		next := end + unitsLen(text[req[0]:req[1]])
		// A request inside an already masked quotation cannot delimit
		// another passage.
		if !slices.Contains(u[end:next], 0) {
			body := u[offset:end]
			visitReportSentences(body, body.Visible(), func(sentence string, at, prefix int) {
				if prefix > 0 {
					body.Remove(at, unitsLen(sentence[:prefix]))
					u.Remove(end, next-end)
					masked = true
				}
			})
		}
		prev, offset = req[1], next
	}
	return masked
}

// A request is its own clause on either side of an offer, even when
// the two share a sentence. Visit it as excluded text so the caller
// evaluates each adjacent passage with its own contacts and prices.
func visitReportClauses(u telegramapi.TextMask, text string, visit func(string, int, int)) {
	start, offset := 0, 0
	emit := func(end int) {
		visitReportSentences(u[offset:], text[start:end], func(sentence string, at, prefix int) {
			visit(sentence, offset+at, prefix)
		})
		offset += unitsLen(text[start:end])
	}
	for _, req := range detection.RemovalRequests(text) {
		emit(req[0])
		plea := text[req[0]:req[1]]
		visit(plea, offset, len(plea))
		offset += unitsLen(plea)
		start = req[1]
	}
	emit(len(text))
}

// A linked label can wrap onto the following line. Do not borrow a
// link from a separate sentence or an attachment offered as evidence.
func linkedRecruiter(u telegramapi.TextMask, links []messageEntity, start, end int) bool {
	for _, link := range links {
		if link.Type != "text_link" || link.Offset < start || link.Length <= 0 ||
			link.Offset > len(u)-link.Length || postReference.MatchString(link.URL) {
			continue
		}
		if link.Offset >= end && strings.TrimSpace(u[end:link.Offset].Visible()) != "" {
			continue
		}
		if !proofLabel.MatchString(u[link.Offset : link.Offset+link.Length].Visible()) {
			return true
		}
	}
	return false
}

// Within a complaint the default attribution is to the reported user.
// Keep each independent solicitation and its supporting sentences. A
// moderator request separates two passages: a new ad after that request
// must not turn a description before it into the reporter's own pitch.
func maskReportNarrative(u telegramapi.TextMask, original string, links []messageEntity, prefixes []prefixSpan) bool {
	text := u.Visible()
	topics := topicsOf(original, text)
	if at, _ := detection.OfferAttribution(text); at < 0 && !reportNarrative(text) && !reportRequest.MatchString(text) && !topics.shared(text) {
		return false
	}
	offset, passageStart := 0, 0
	soliciting, hasContact := false, false
	finish := func() {
		if !soliciting && passageStart < offset {
			passage := u[passageStart:offset].Visible()
			// An independent offer belongs to this passage only if the
			// entire matching span survived citation filtering.
			replaced := slices.ContainsFunc(prefixes, func(span prefixSpan) bool {
				return span.independent && span.start >= passageStart && span.offerEnd <= offset &&
					!slices.Contains(u[span.start:span.offerEnd], 0)
			})
			if !replaced && (!hasContact || topics.shared(passage)) &&
				!topics.independentOffer(passage, overlapsLink(links, passageStart, offset)) {
				u.Remove(passageStart, offset-passageStart)
			}
		}
		soliciting, hasContact = false, false
		passageStart = offset
	}
	visitReportClauses(u, text, func(sentence string, at, prefix int) {
		offset = at
		if prefix > 0 {
			finish()
			n := unitsLen(sentence[:prefix])
			u.Remove(offset, n)
			offset += n
			passageStart = offset
			sentence = sentence[prefix:]
		}
		n := unitsLen(sentence)
		narrative := reportNarrative(sentence)
		// After a copied vacancy has been removed a staff address is a
		// moderator request. Only an intact hiring passage can own that
		// instruction, including when the recruiter uses a text_link.
		if reportRequest.MatchString(sentence) && (staffContact.MatchString(sentence) || recruitingStaff.MatchString(sentence)) {
			if !hiringVoice.MatchString(u[passageStart : offset+n].Visible()) {
				narrative = true
			} else if recruitingStaff.MatchString(sentence) && linkedRecruiter(u, links, offset, offset+n) {
				narrative = reportNarrative(recruitingStaff.ReplaceAllString(sentence, " "))
			}
		}
		affirmative := negatedInvitation.ReplaceAllString(sentence, " ")
		// A seller destination must be bound to the listing itself.
		// The position of an @mention relative to "напишите" cannot
		// distinguish an addressee from a recruiter's handle.
		destination := sellerContact.MatchString(affirmative)
		contact := destination || directContact.MatchString(affirmative)
		outreach := ownTrade.MatchString(affirmative) || (contact && ownListing.MatchString(affirmative)) ||
			(!narrative && destination && directsToSeller(affirmative))
		if proofLabel.MatchString(sentence) {
			outreach = topics.separateProof(u, offset, sentence)
		}
		if narrative && !outreach {
			// A bare inbox request immediately before a help question
			// has no product or seller destination of its own.
			if hasContact && asksForAdvice(sentence) && !overlapsLink(links, passageStart, offset) {
				previous := detection.TrimOfferDecoration(reportSource(u[passageStart:offset].Visible()))
				if reportedDestination.MatchString(previous) && !invitationHandle.MatchString(previous) &&
					!messageURLPattern.MatchString(previous) {
					hasContact = false
				}
			}
			finish()
			u.Remove(offset, n)
			passageStart = offset + n
		} else {
			soliciting = soliciting || outreach || topics.standaloneListing(reportSource(sentence))
			hasContact = hasContact || contact
		}
		offset += n
	})
	finish()
	return true
}

// A zero local score says nothing about whether a seller is soliciting
// customers. Keep commercial language and unexplained contact instructions
// on the normal classifier path. A complaint need not include a copy.
func reportComment(text string, hasEvidence bool) bool {
	contact := invitationHandle.MatchString(text) || reportContact.MatchString(text)
	affirmative := negatedInvitation.ReplaceAllString(text, " ")
	hasSalesIntent := sellerVoice.MatchString(affirmative) || saleLabel.MatchString(affirmative)
	// Once the vacancy has been attributed to its original author,
	// addressing a moderator alone does not advertise a new job.
	request := moderatorRequest(text) || (hasEvidence && !hasSalesIntent && reportRequest.MatchString(text))
	if messageURLPattern.MatchString(text) || continuesOffer(text) || paidHiringContact(text) ||
		(hasSalesIntent && (contact || !request)) {
		return false
	}
	// A previous quote cannot explain a separate "пишите @seller".
	// Removing a quotation can leave a salutation before the request.
	// Keep any separate seller handle or URL on the screening path.
	callback := callbackRequest.MatchString(text) ||
		(hasEvidence && !invitationHandle.MatchString(text) && postscriptCallback.MatchString(text))
	if contact && !request && !callback && (!hasEvidence || contactCTA.MatchString(text)) {
		return false
	}
	signal := detection.NewMessageAdDetector().Analyze(detection.MessageContent{Text: text})
	return signal.Score == nil || *signal.Score == 0
}
