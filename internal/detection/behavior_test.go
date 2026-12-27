package detection

import "testing"

func TestBehaviorDetectorFlagsDuplicateSpam(t *testing.T) {
	detector := NewBehaviorDetector()
	signal := detector.Analyze(BehaviorStats{DuplicateCount: 3, MessagesInWindow: 3})
	if signal.Score == nil || *signal.Score < 0.9 || !containsString(signal.ReasonCodes, ReasonDuplicateSpam) {
		t.Fatalf("signal = %#v", signal)
	}
}

func TestBehaviorDetectorFlagsFlood(t *testing.T) {
	detector := NewBehaviorDetector()
	signal := detector.Analyze(BehaviorStats{MessagesInWindow: 5})
	if signal.Score == nil || *signal.Score != 0.5 || !containsString(signal.ReasonCodes, ReasonFlood) {
		t.Fatalf("signal = %#v", signal)
	}
}

func TestBehaviorDetectorDoesNotEscalateUnconfirmedHistory(t *testing.T) {
	detector := NewBehaviorDetector()
	signal := detector.Analyze(BehaviorStats{PreviousViolations: 2})
	if signal.Score == nil || *signal.Score >= .90 {
		t.Fatalf("signal = %#v", signal)
	}
}

func TestBehaviorDetectorFlagsCoordinatedDuplicateSpam(t *testing.T) {
	detector := NewBehaviorDetector()
	signal := detector.Analyze(BehaviorStats{DuplicateCount: 1, CrossAuthorDuplicates: 3})
	if signal.Score == nil || *signal.Score < 0.9 || !containsString(signal.ReasonCodes, ReasonCoordinatedDuplicateSpam) {
		t.Fatalf("signal = %#v", signal)
	}
}

func TestCoordinatedDuplicateCandidateFiltering(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  MessageContent
		want bool
	}{
		{"short greeting", MessageContent{Text: "Всем привет"}, false},
		{"command", MessageContent{Text: "/status -100123456"}, false},
		{"deck code", MessageContent{Text: "### Control Warrior\nAAECAQcG1234567890abcdefghij"}, false},
		{"ad warning", MessageContent{Text: "Не ведитесь, это скам, рассылают всем одно и то же"}, false},
		{"substantive blast", MessageContent{Text: "Заходите в наш закрытый клуб, открыт набор участников"}, true},
		{"short promo cue", MessageContent{Text: "Скидка на подписку, пишите в ЛС"}, true},
		{"link", MessageContent{Text: "Смотри тут https://example.com/offer", HasLink: true}, true},
	} {
		if got := IsCoordinatedDuplicateCandidate(tc.msg); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
