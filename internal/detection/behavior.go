package detection

import (
	"regexp"
	"strings"
	"time"
)

const (
	ReasonDuplicateSpam            = "DUPLICATE_SPAM"
	ReasonCoordinatedDuplicateSpam = "COORDINATED_DUPLICATE_SPAM"
	ReasonFlood                    = "MESSAGE_FLOOD"
	ReasonPriorViolation           = "PRIOR_MODERATION_VIOLATIONS"
	ReasonBehaviorStoreFailed      = "BEHAVIOR_STORE_FAILED"
)

var deckCodePattern = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/=])AAE[A-Za-z0-9+/=]{20,}`)

// BehaviorStats is a bounded activity snapshot computed by durable storage.
type BehaviorStats struct {
	DuplicateCount        int
	CrossAuthorDuplicates int
	MessagesInWindow      int
	PreviousViolations    int
}

// IsCoordinatedDuplicateCandidate filters out short greetings, commands, deck
// codes, and ad discussions so cross-author duplicate triage targets real blasts.
func IsCoordinatedDuplicateCandidate(m MessageContent) bool {
	if m.HasBlockquote || m.SharedReportPrefix || IsAdDiscussion(m) {
		return false
	}
	raw := strings.TrimSpace(strings.Join([]string{m.Text, m.Caption, m.OCRText}, " "))
	if raw == "" || strings.HasPrefix(raw, "/") || strings.Contains(raw, "###") || deckCodePattern.MatchString(raw) {
		return false
	}
	if m.HasLink || containsLikelyLink(raw) || compactOfferContactPattern.MatchString(raw) || offerPhonePattern.MatchString(raw) {
		return true
	}
	text := normalize(raw)
	words := strings.Fields(text)
	runes := len([]rune(text))
	if runes >= 30 && len(words) >= 5 {
		return true
	}
	return runes >= 16 && len(words) >= 3 && (compactOfferPricePattern.MatchString(raw) || rublePrice.MatchString(raw) ||
		containsAny(text, "в лс", "в лич", "пишите", "пиши", "скидк", "подписк", "бонус", "продам", "куплю", "продажа", "услуг", "доставка", "промокод", "vpn", "впн"))
}

// BehaviorDetector converts message history into an explainable signal.
type BehaviorDetector struct {
	now func() time.Time
}

func NewBehaviorDetector() *BehaviorDetector {
	return &BehaviorDetector{now: time.Now}
}

func (d *BehaviorDetector) Analyze(stats BehaviorStats) Signal {
	score := 0.0
	reasons := []string{}
	rules := []string{}
	if stats.PreviousViolations >= 2 {
		// Historical machine decisions are unconfirmed; they cannot escalate to a ban.
		score = 0.5
		reasons = append(reasons, ReasonPriorViolation)
		rules = append(rules, "BEHAVIOR_REPUTATION_01")
	}
	if stats.DuplicateCount >= 3 {
		if score < 0.95 {
			score = 0.95
		}
		reasons = appendUnique(reasons, ReasonDuplicateSpam)
		rules = append(rules, "BEHAVIOR_DUPLICATE_01")
	}
	if stats.CrossAuthorDuplicates >= 3 {
		if score < 0.95 {
			score = 0.95
		}
		reasons = appendUnique(reasons, ReasonCoordinatedDuplicateSpam)
		rules = append(rules, "BEHAVIOR_COORDINATED_DUPLICATE_01")
	}
	if stats.MessagesInWindow >= 5 {
		if score < 0.5 {
			score = 0.5
		}
		reasons = appendUnique(reasons, ReasonFlood)
		rules = append(rules, "BEHAVIOR_FLOOD_01")
	}
	confidence := 0.95
	return Signal{
		SchemaVersion:    "1",
		Detector:         "behavior.spam",
		DetectorVersion:  "behavior-v2",
		Category:         "spam.behavior",
		Status:           StatusAvailable,
		Score:            &score,
		Confidence:       &confidence,
		Severity:         severityFor(score),
		EvidenceCoverage: 1,
		ReasonCodes:      reasons,
		MatchedRules:     rules,
		CreatedAt:        d.now().UTC(),
		Activity:         &stats,
	}
}
