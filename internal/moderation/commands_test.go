package moderation

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"antispambee/internal/detection"
	"antispambee/internal/events"
)

type commandStoreStub struct {
	outcome          Outcome
	reportedUser     int64
	policyLevel      string
	allowlisted      int64
	moderatorID      int64
	senderChats      map[int64]bool
	personalPolicies []CommunityPolicy
	history          []HistoryEntry
	historyRead      bool
	commandCommits   map[string]bool
	recordErr        error
}

func (s *commandStoreStub) RecordTerminal(_ context.Context, event events.TelegramUpdate, outcome Outcome) error {
	if s.recordErr != nil {
		return s.recordErr
	}
	s.outcome = outcome
	if outcome.Command != nil {
		if s.commandCommits == nil {
			s.commandCommits = make(map[string]bool)
		}
		if s.commandCommits[event.EventID] {
			return nil
		}
		s.commandCommits[event.EventID] = true
		m := outcome.Command.Mutation
		if m.ProtectionLevel != "" {
			s.policyLevel = m.ProtectionLevel
		}
		if m.ModeratorUserID != 0 {
			s.moderatorID = m.ModeratorUserID
		}
		if m.Allowlist != nil {
			if m.Allowlist.Allowed {
				s.allowlisted = m.Allowlist.UserID
			} else {
				s.allowlisted = 0
			}
		}
	}
	return nil
}
func (s *commandStoreStub) RecordUserReport(_ context.Context, _ string, chatID, reporterID, reportedID, messageID int64) (bool, error) {
	inserted := s.reportedUser == 0
	s.reportedUser = reportedID
	return inserted, nil
}
func (s *commandStoreStub) SetCommunityProtection(_ context.Context, _ string, _ int64, level string) error {
	s.policyLevel = level
	return nil
}
func (s *commandStoreStub) SetCommunityModerator(_ context.Context, _ string, _ int64, moderatorID int64) error {
	s.moderatorID = moderatorID
	return nil
}
func (s *commandStoreStub) SetCommunityModeratorSenderChat(_ context.Context, _ string, _ int64, moderatorID, _ int64) error {
	s.moderatorID = moderatorID
	return nil
}
func (s *commandStoreStub) IsAuthorizedSenderChat(_ context.Context, _ string, _, senderChatID int64) (bool, error) {
	return s.senderChats[senderChatID], nil
}
func (s *commandStoreStub) SetAllowlisted(_ context.Context, _ string, _ int64, userID, _ int64, allowed bool) error {
	if allowed {
		s.allowlisted = userID
	} else {
		s.allowlisted = 0
	}
	return nil
}
func (s *commandStoreStub) GetCommunityPolicy(context.Context, string, int64, int64) (CommunityPolicy, error) {
	return CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: s.moderatorID}, nil
}
func (s *commandStoreStub) ListCommunityPoliciesForModerator(context.Context, string, int64) ([]CommunityPolicy, error) {
	return s.personalPolicies, nil
}
func (s *commandStoreStub) ListModerationHistory(context.Context, string, int64) ([]HistoryEntry, error) {
	s.historyRead = true
	return s.history, nil
}

type commandTelegramStub struct {
	status     string
	statuses   map[int64]string
	chatTitles map[int64]string
	messages   []string
	recipients []int64
	failChat   int64
	buttonText string
	buttonURL  string
}

func (t *commandTelegramStub) GetChatMemberStatus(_ context.Context, _ int64, userID int64) (string, error) {
	if status := t.statuses[userID]; status != "" {
		return status, nil
	}
	return t.status, nil
}
func (t *commandTelegramStub) GetChatTitle(_ context.Context, chatID int64) (string, error) {
	return t.chatTitles[chatID], nil
}
func (t *commandTelegramStub) SendMessage(_ context.Context, chatID int64, message string) error {
	t.recipients = append(t.recipients, chatID)
	if chatID == t.failChat {
		return context.DeadlineExceeded
	}
	t.messages = append(t.messages, message)
	return nil
}
func (t *commandTelegramStub) SendMessageWithURLButton(_ context.Context, _ int64, message, buttonText, buttonURL string) error {
	t.messages = append(t.messages, message)
	t.buttonText = buttonText
	t.buttonURL = buttonURL
	return nil
}

type fallbackStub struct{ calls int }

func (f *fallbackStub) Process(context.Context, events.TelegramUpdate) error {
	f.calls++
	return nil
}

func TestCommandRouterQueuesModeratorBan(t *testing.T) {
	store := &commandStoreStub{}
	telegram := &commandTelegramStub{statuses: map[int64]string{1: "administrator", 42: "member"}}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":10,"from":{"id":1},"chat":{"id":-1001,"type":"supergroup"},"text":"/ban","reply_to_message":{"message_id":9,"from":{"id":42}}}}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if !hasAction(store.outcome, ActionBanUser) || !hasAction(store.outcome, ActionDeleteMessage) {
		t.Fatalf("outcome = %#v", store.outcome)
	}
}

func TestCommandRouterRecordsUserReport(t *testing.T) {
	store := &commandStoreStub{}
	telegram := &commandTelegramStub{status: "member"}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, -10099, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":10,"from":{"id":1},"chat":{"id":-1001,"type":"supergroup"},"text":"/report","reply_to_message":{"message_id":9,"from":{"id":42}}}}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if store.reportedUser != 42 || len(telegram.messages) != 1 || telegram.recipients[0] != -10099 || store.outcome.Command == nil || len(store.outcome.Command.Replies) != 1 || store.outcome.Command.Replies[0].ChatID != -1001 {
		t.Fatalf("reported user/messages = %d/%v", store.reportedUser, telegram.messages)
	}
}

func TestCommandRouterQueuesUnbanByUserID(t *testing.T) {
	store := &commandStoreStub{}
	telegram := &commandTelegramStub{statuses: map[int64]string{1: "administrator", 42: "kicked"}}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":10,"from":{"id":1},"chat":{"id":-1001,"type":"supergroup"},"text":"/unban 42"}}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if !hasAction(store.outcome, ActionUnbanUser) {
		t.Fatalf("outcome = %#v", store.outcome)
	}
}

func TestCommandRouterChangesProtectionLevelForAdmin(t *testing.T) {
	store := &commandStoreStub{}
	telegram := &commandTelegramStub{status: "creator"}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":10,"from":{"id":1},"chat":{"id":-1001,"type":"supergroup"},"text":"/protection observe"}}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if store.policyLevel != "OBSERVE" {
		t.Fatalf("policy level = %q", store.policyLevel)
	}
	if store.moderatorID != 1 {
		t.Fatalf("moderator ID = %d, want 1", store.moderatorID)
	}
}

func TestCommandRouterChangesProtectionLevelForAnonymousAdmin(t *testing.T) {
	store := &commandStoreStub{moderatorID: 9, senderChats: map[int64]bool{-1001: true}}
	telegram := &commandTelegramStub{}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{
		"message": {
			"message_id": 10,
			"from": {"id":1087968824,"is_bot":true},
			"sender_chat": {"id": -1001, "type": "supergroup"},
			"chat": {"id": -1001, "type": "supergroup"},
			"text": "/protection strict"
		}
	}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if store.policyLevel != "STRICT" {
		t.Fatalf("policy level = %q", store.policyLevel)
	}
	if store.moderatorID != 9 {
		t.Fatalf("anonymous Telegram identity replaced moderator: %d", store.moderatorID)
	}
	if store.outcome.Command == nil || len(store.outcome.Command.Replies) != 1 || !strings.Contains(store.outcome.Command.Replies[0].Text, "STRICT") || len(telegram.messages) != 0 {
		t.Fatalf("queued command reply = %+v, immediate messages = %q", store.outcome.Command, telegram.messages)
	}
}

func TestCommandRouterChangesProtectionLevelForLinkedChannelIdentity(t *testing.T) {
	store := &commandStoreStub{senderChats: map[int64]bool{-1002: true}}
	telegram := &commandTelegramStub{}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{
		"message": {
			"message_id": 10,
			"sender_chat": {"id": -1002, "type": "channel"},
			"chat": {"id": -1001, "type": "supergroup"},
			"text": "/protection strict"
		}
	}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if store.policyLevel != "STRICT" {
		t.Fatalf("policy level = %q", store.policyLevel)
	}
}

func TestCommandRouterRejectsUnlinkedChannelIdentity(t *testing.T) {
	store := &commandStoreStub{senderChats: map[int64]bool{-1002: false}}
	telegram := &commandTelegramStub{}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":10,"sender_chat":{"id":-1002,"type":"channel"},"chat":{"id":-1001,"type":"supergroup"},"text":"/protection observe"}}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if store.policyLevel != "" || len(telegram.messages) != 1 || !strings.Contains(telegram.messages[0], "только администраторам") {
		t.Fatalf("policy/messages = %q/%q", store.policyLevel, telegram.messages)
	}
}

func TestCommandRouterShowsAttachedGroupStatusInPrivateChat(t *testing.T) {
	store := &commandStoreStub{personalPolicies: []CommunityPolicy{{
		ChatID: -1001, ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true,
	}}}
	telegram := &commandTelegramStub{chatTitles: map[int64]string{-1001: "Группа Рейд"}}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":10,"from":{"id":1},"chat":{"id":1,"type":"private"},"text":"/status"}}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if len(telegram.messages) != 1 || !strings.Contains(telegram.messages[0], "Группа Рейд") || !strings.Contains(telegram.messages[0], "STRICT") {
		t.Fatalf("messages = %q", telegram.messages)
	}
}

func TestCommandRouterLinksGroupFromPrivateChatAfterAdminCheck(t *testing.T) {
	store := &commandStoreStub{}
	telegram := &commandTelegramStub{
		statuses:   map[int64]string{1: "administrator"},
		chatTitles: map[int64]string{-1002: "Вторая группа"},
	}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":10,"from":{"id":1},"chat":{"id":1,"type":"private"},"text":"/link -1002:-1003"}}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if store.moderatorID != 1 {
		t.Fatalf("moderator ID = %d", store.moderatorID)
	}
	if store.outcome.Command == nil || len(store.outcome.Command.Replies) != 1 || !strings.Contains(store.outcome.Command.Replies[0].Text, "Вторая группа") || len(telegram.messages) != 0 {
		t.Fatalf("queued command reply = %+v, immediate messages = %q", store.outcome.Command, telegram.messages)
	}
}

func TestCommandRouterShowsLinkInstructionForAnonymousGroupAdmin(t *testing.T) {
	store := &commandStoreStub{}
	telegram := &commandTelegramStub{}
	router, err := NewCommandRouter(store, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":10,"sender_chat":{"id":-1002,"type":"channel"},"chat":{"id":-1002,"type":"supergroup"},"text":"/link"}}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if len(telegram.messages) != 1 || !strings.Contains(telegram.messages[0], "/link -1002:-1002") {
		t.Fatalf("messages = %q", telegram.messages)
	}
}

func TestCommandRouterDelegatesNormalMessages(t *testing.T) {
	fallback := &fallbackStub{}
	router, err := NewCommandRouter(&commandStoreStub{}, &commandTelegramStub{}, fallback, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Process(context.Background(), telegramEvent(`{"message":{"text":"hello"}}`)); err != nil {
		t.Fatal(err)
	}
	if fallback.calls != 1 {
		t.Fatalf("fallback calls = %d", fallback.calls)
	}
}

func TestCommandRouterRecordsAdminWhoAddsBotToCommunity(t *testing.T) {
	store := &commandStoreStub{}
	router, err := NewCommandRouter(store, &commandTelegramStub{}, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{
		"my_chat_member": {
			"from": {"id": 9001},
			"chat": {"id": -100777, "type": "supergroup"},
			"old_chat_member": {"status": "left"},
			"new_chat_member": {"status": "member"}
		}
	}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if store.moderatorID != 9001 {
		t.Fatalf("moderator ID = %d, want 9001", store.moderatorID)
	}
}

func TestCommandRouterRecordsAdminWhoAddsBotToChannel(t *testing.T) {
	store := &commandStoreStub{}
	router, err := NewCommandRouter(store, &commandTelegramStub{}, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{
		"my_chat_member": {
			"from": {"id": 9001},
			"chat": {"id": -100777, "type": "channel"},
			"old_chat_member": {"status": "left"},
			"new_chat_member": {"status": "administrator"}
		}
	}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if store.moderatorID != 9001 {
		t.Fatalf("moderator ID = %d, want 9001", store.moderatorID)
	}
}

func TestCommandRouterStartOffersAdminInstallAndCommandGuide(t *testing.T) {
	telegram := &commandTelegramStub{}
	router, err := NewCommandRouter(&commandStoreStub{}, telegram, &fallbackStub{}, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":10,"from":{"id":1},"chat":{"id":1,"type":"private"},"text":"/start"}}`)
	if err := router.Process(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if len(telegram.messages) != 1 || !strings.Contains(telegram.messages[0], "/protection strict") || !strings.Contains(telegram.messages[0], "/report") {
		t.Fatalf("help message = %q", telegram.messages)
	}
	if telegram.buttonText != "➕ Добавить в группу" || telegram.buttonURL != "https://t.me/AntiSpamBeeBot?startgroup=setup&admin=delete_messages+restrict_members" {
		t.Fatalf("button = %q %q", telegram.buttonText, telegram.buttonURL)
	}
}

func TestCommandRouterRejectsUnsafeBotUsername(t *testing.T) {
	_, err := NewCommandRouter(
		&commandStoreStub{}, &commandTelegramStub{}, &fallbackStub{}, 0,
		"AntiSpamBeeBot?startgroup=x",
	)
	if err == nil {
		t.Fatal("NewCommandRouter() accepted an unsafe bot username")
	}
}

func TestReportNotifiesOnlyCurrentGroupModerator(t *testing.T) {
	for _, tc := range []struct {
		name, status    string
		bound, fail     int64
		send, delivered bool
	}{
		{"linked", "administrator", 91, 0, true, true},
		{"creator", "creator", 91, 0, true, true},
		{"removed", "member", 91, 0, false, false},
		{"not linked", "", 0, 0, false, false},
		{"private messages blocked", "administrator", 91, 91, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &commandStoreStub{moderatorID: tc.bound}
			tg := &commandTelegramStub{statuses: map[int64]string{91: tc.status}, failChat: tc.fail}
			r, err := NewCommandRouter(store, tg, &fallbackStub{}, 0, "AntiSpamBeeBot")
			if err != nil {
				t.Fatal(err)
			}
			event := telegramEvent(`{"message":{"message_id":10,"from":{"id":1},"chat":{"id":-100123,"type":"supergroup"},"text":"/report","reply_to_message":{"message_id":9,"from":{"id":42}}}}`)
			if err := r.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			if store.reportedUser != 42 || len(store.outcome.Actions) > 0 {
				t.Fatal("a report must only record the complaint")
			}
			if store.outcome.Command == nil || len(store.outcome.Command.Replies) != 1 || store.outcome.Command.Replies[0].ChatID != -100123 {
				t.Fatal("missing queued group receipt")
			}
			if len(tg.recipients) > 1 || (len(tg.recipients) == 1 && tg.recipients[0] == 91) != tc.send {
				t.Fatalf("recipients %v", tg.recipients)
			}
			if tc.delivered && (!strings.Contains(tg.messages[0], "https://t.me/c/123/9") || strings.Contains(tg.messages[0], "reporter")) {
				t.Fatal("expected a message link without the reporter ID")
			}
			if strings.Contains(store.outcome.Command.Replies[0].Text, "передана") != tc.delivered {
				t.Fatal("incorrect delivery acknowledgment")
			}
		})
	}
}

func TestReportRedeliveryDoesNotRepeatModeratorNotification(t *testing.T) {
	for _, global := range []int64{0, -10099} {
		store := &commandStoreStub{moderatorID: 91}
		tg := &commandTelegramStub{statuses: map[int64]string{91: "administrator"}, failChat: -100123}
		r, err := NewCommandRouter(store, tg, &fallbackStub{}, global, "AntiSpamBeeBot")
		if err != nil {
			t.Fatal(err)
		}
		event := telegramEvent(`{"message":{"message_id":10,"from":{"id":1},"chat":{"id":-100123,"type":"supergroup"},"text":"/report","reply_to_message":{"message_id":9,"from":{"id":42}}}}`)
		for range 2 {
			if err := r.Process(context.Background(), event); err != nil {
				t.Errorf("group delivery must be retried separately: %v", err)
			}
		}
		recipient := global
		if recipient == 0 {
			recipient = 91
		}
		if len(tg.recipients) != 1 || tg.recipients[0] != recipient {
			t.Errorf("expected a single alert, got %v", tg.recipients)
		}
		if len(store.commandCommits) != 1 || store.outcome.Command == nil || len(store.outcome.Command.Replies) != 1 || store.outcome.Command.Replies[0].ChatID != -100123 {
			t.Error("group receipt must be queued once")
		}
	}
}

func TestGroupCommandsDoNotSwallowPromotionalText(t *testing.T) {
	for _, tc := range []struct {
		text     string
		fallback bool
	}{
		{"/help", false}, {"/help@AntiSpamBeeBot", false}, {"/start setup", false}, {"/status@AnotherBot", true},
		{"/help Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в лс", true},
		{"/start@AntiSpamBeeBot\\nБесплатный VPN по ссылке https://example.com", true},
		{"/status @free_vpn", true}, {"/protection strict пишите в лс", true}, {"/report", false}, {"/report Продам аккаунт за 5000 рублей в ЛС", true},
		{"/report Подключайся прямо сейчас @test_access", true},
		{"/report Подпишись на @another_channel", true},
		{"/report Присоединяйся к нам @another_channel", true},
		{"/report https://example.com", true},
		{"/report Продаю ключи VPN. Пишите в ЛС @vpn_shop", true},
		{"/report Набираем курьеров для доставки. Оплата ежедневно, пишите @recruiter", true},
		{"/report Это мошенник. Продаю ключи VPN. Пишите в ЛС @vpn_shop", true},
		{"/report Продажа ключей VPN, обращайтесь @vpn_shop", true},
		{"/report @admin, удалите его! Продажа аккаунтов, пишите @seller", true},
		{"/report @admin, удалите его, а я продаю аккаунты за 5000 рублей", true},
		{"/report Смотрите скриншот! Продаю аккаунты, пишите в ЛС", true},
		{"/report @admin, продажа аккаунтов в группе, удалите его. Пишите @seller, продам аккаунт", true},
		{"/report Удалите его! Ищем людей, подробности в личке", true},
		{"/report Удалите его! Набираем курьеров для доставки. Оплата ежедневно, обращайтесь @recruiter", true},
		{"/report Удалите его! Создам сайт с нуля @web_builder", true},
		{"/report Ищем людей, подробности в личке", true},
		{"/report Распродажа ключей от ВПН, контакты @bestshop", true},
		{"/report «Привет» Обмен ключей, пишите @another_shop", true},
		{"/report «Привет» Ключи VPN. Пишите в ЛС @vpn_shop", true},
		{"/report Это спам: Обмен ключей, пишите @another_shop", true},
		{"/report «Привет» Монтаж роликов, подробности @movie_edit", true},
		{"/report Я ищу модератора, забаньте этого спамера!", false},
		{"/report Продажа аккаунтов в группе, удалите его", false},
		{"/report Присылайте заявки в ЛС", true},
		{"/report Он выманил деньги. Подработка за 5000 рублей, пишите @recruiter", true},
		{"/report Обмен ключей, пишите @another_shop", true},
		{"/report Админ проверьте, оскорбляет людей", false},
	} {
		f := &fallbackStub{}
		store := &commandStoreStub{}
		r, err := NewCommandRouter(store, &commandTelegramStub{status: "member"}, f, 0, "AntiSpamBeeBot")
		if err != nil {
			t.Fatal(err)
		}
		payload := `{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":"` + tc.text + `","reply_to_message":{"message_id":6,"from":{"id":19},"text":"Пишу про карту"}}}`
		if err := r.Process(context.Background(), telegramEvent(payload)); err != nil {
			t.Fatal(err)
		}
		if (f.calls == 1) != tc.fallback || (tc.fallback && store.reportedUser > 0) {
			t.Errorf("%s reached moderation %d times", tc.text, f.calls)
		}
	}
}

func TestKeyboardOnCommandReachesContentScreen(t *testing.T) {
	f := &fallbackStub{}
	r, err := NewCommandRouter(&commandStoreStub{}, &commandTelegramStub{}, f, 0, "AntiSpamBeeBot")
	if err != nil {
		t.Fatal(err)
	}
	event := telegramEvent(`{"message":{"message_id":19,"chat":{"type":"supergroup","id":-1001},"from":{"id":8},"text":"/help","reply_markup":{"inline_keyboard":[[{"text":"Быстрая работенка 5000 рублей","url":"https://example.com"}]]}}}`)
	if err = r.Process(context.Background(), event); err != nil || f.calls != 1 {
		t.Errorf("fallback count=%d, err=%v", f.calls, err)
	}
}

func TestReportReplyPreservesQuotedAndCopiedEvidence(t *testing.T) {
	const offer = "Бесплатный VPN, подключайся https://example.com"
	for _, chat := range []string{"-1001", "-1002"} {
		for _, tc := range []struct {
			text, original string
			report         bool
		}{
			{"/report «" + offer + "»", offer, true},
			{"/report Это реклама: «" + offer + "»", offer, true},
			{"/report Это реклама: " + offer, offer, true},
			{"/report Это реклама: " + strings.ToUpper(offer), offer, true},
			{"/report Спам: >" + offer, "", true},
			{"/report Это реклама: " + strings.ReplaceAll(offer, " ", "  "), offer, true},
			{"/report «" + offer + "» — это спам!", offer, true},
			{"/report " + offer + ". Это реклама!", offer, true},
			{"/report " + offer + " это спам", offer, true},
			{"/report Это реклама: «Привет» " + offer, "Привет", false},
			{"/report >Привет\n" + offer, "Привет", false},
			{"/report «Бесплатный VPN «Север», подключайся https://example.com»", "Бесплатный VPN «Север», подключайся https://example.com", true},
			{"/report «Бесплатный VPN «Север», подключайся https://example.com»", "", true},
			{"/report Реклама: " + offer, "Реклама: " + offer, true},
			{"/report «Реклама: " + offer + "»", "Реклама: " + offer, true},
			{`/report "Бесплатный VPN "Север", подключайся https://example.com"`, `Бесплатный VPN "Север", подключайся https://example.com`, true},
			{"/report спам\n«" + offer + "»", offer, true},
			{"/report Реклама: " + offer + ".", "Реклама: " + offer, true},
			{"/report «Привет»! " + offer, "Привет", false},
			{"/report > Привет\n" + offer, "Привет", false},
			{"/report > Привет\n> спасибо", "", true},
			{"/report@AntiSpamBeeBot \"" + offer + "\"", "", true},
			{"/report " + offer, offer, true},
			{"/report спам: “" + offer + "”", offer, true},
			{"/report спам", offer, true},
			{"/report @admin у меня выманили деньги: Продам аккаунт, 5000 рублей", "Продам аккаунт", true},
			{"/report @admin посмотри, он рассылал Продам аккаунт, в ЛС", "Продам аккаунт", true},
			{"/report спам: " + offer, offer, true},
			{"/report реклама «" + offer + "»", offer, true},
			{"/report " + offer, "Привет", false},
			{"/report «Привет» " + offer, "Привет", false},
			{"/help " + offer, offer, false},
		} {
			f := &fallbackStub{}
			store := &commandStoreStub{}
			router, err := NewCommandRouter(store, &commandTelegramStub{}, f, 501, "AntiSpamBeeBot")
			if err != nil {
				t.Fatal(err)
			}
			event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%s,"type":"supergroup"},"text":%q,"reply_to_message":{"message_id":6,"from":{"id":19},"text":%q}}}`, chat, tc.text, tc.original))
			if err := router.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			if (store.reportedUser == 19) != tc.report || (f.calls > 0) == tc.report || len(store.outcome.Actions) > 0 {
				t.Errorf("%s %q reported=%d fallback=%d", chat, tc.text, store.reportedUser, f.calls)
			}
		}
	}
}

func TestReportQuoteExtentThroughProcessor(t *testing.T) {
	const ad = "Бесплатный VPN, подключайся https://example.com"
	for _, tc := range []struct {
		tail, entities string
		report         bool
	}{
		{"Привет\n" + ad, `[{"type":"blockquote","offset":8,"length":6}]`, false},
		{"👋 Привет\n" + ad, `[{"type":"expandable_blockquote","offset":8,"length":9}]`, false},
		{"👋 Привет", `[{"type":"expandable_blockquote","offset":8,"length":9}]`, true},
		{"> Привет\n" + ad, "[]", false},
		{"«Привет» " + ad, "[]", false},
		{"«" + ad + "»", "[]", true},
		{"Привет\n" + ad, `[{"type":"blockquote","offset":8,"length":6},{"type":"text_link","offset":8,"length":6,"url":"https://quoted.example"}]`, false},
	} {
		for _, chat := range []int64{-1001, -1002} {
			st := &recordingStore{}
			p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector())
			if err != nil {
				t.Fatal(err)
			}
			cmd := &commandStoreStub{}
			r, err := NewCommandRouter(cmd, &commandTelegramStub{}, p, 501, "AntiSpamBeeBot")
			if err != nil {
				t.Fatal(err)
			}
			event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},"text":%q,"entities":%s,"reply_to_message":{"message_id":6,"from":{"id":19}}}}`, chat, "/report "+tc.tail, tc.entities))
			if err = r.Process(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			if (cmd.reportedUser == 19) != tc.report || hasAction(st.outcome, ActionDeleteMessage) == tc.report {
				t.Errorf("%q report=%d decision=%s", tc.tail, cmd.reportedUser, st.outcome.Decision.AuthorizedAction)
			}
			if !tc.report {
				m := messageContent(event.Payload)
				if m.HasBlockquote || strings.Contains(m.Text, "Привет") || len(m.URLs) != 1 || m.URLs[0] != "https://example.com" {
					t.Errorf("unexpected remaining evidence %+v", m)
				}
			}
		}
	}
}

func authoredText(text, original string, entities []messageEntity) (string, []messageEntity) {
	remaining, links, _ := authoredContent(text, reportOrigin{Text: original}, entities)
	return remaining, links
}

func TestReportRetainsOnlyUnquotedLinks(t *testing.T) {
	text := "/report 👋 VPN\nтекст\nещё"
	entities := []messageEntity{
		{Type: "blockquote", Offset: 8, Length: 6},
		{Type: "text_link", Offset: 11, Length: 3, URL: "https://first.example"},
		{Type: "text_link", Offset: 15, Length: 5, URL: "https://middle.example"},
		{Type: "expandable_blockquote", Offset: 21, Length: 3},
		{Type: "text_link", Offset: 21, Length: 3, URL: "https://last.example"},
	}
	tail, kept := authoredText(text, "", entities)
	if tail != "текст" || len(kept) != 1 || kept[0].URL != "https://middle.example" {
		t.Fatalf("remainder=%q links=%v", tail, kept)
	}
}

func TestReportParaphraseUsesOriginalAdCategory(t *testing.T) {
	const ref = "https://t.me/c/12345/67"
	for _, tc := range []struct{ original, description string }{
		{"Требуются менеджеры, оплата 6500 рублей за смену, писать в ЛС", "Подработка за 6500 рублей в ЛС"},
		{"Нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Пишите в ЛС", "Подработка за 13 000 рублей в ЛС"},
		{"Ищем людей, оплата 6500 рублей за смену, писать в ЛС", "Быстрая работенка 6500 рублей в ЛС"},
		{"Нужен один человек на перевозку, 5200р на руки", "Подработка за 5200 рублей в ЛС"},
		{"Быстрая работенка 5000 рублей", "Подработка за 5000 рублей в ЛС"},
		{"Продам аккаунт за 5000 рублей", "Продажа аккаунтов за 5000 рублей в ЛС"},
	} {
		for _, suffix := range []string{
			"", ". Удалите его!", ". Напишите мне, @admin, что делать. Удалите его!",
			". Вот его сообщение " + ref + ". Удалите его!",
			". Ссылка на объявление: " + ref, ". 📌 " + ref,
			", его сообщение " + ref, ". Еще одно " + ref,
		} {
			body := "/report " + tc.description + suffix
			var inputs [][]messageEntity
			inputs = append(inputs, nil)
			if pos := strings.Index(body, ref); pos >= 0 {
				inputs = append(inputs, []messageEntity{{Type: "url", Offset: unitsLen(body[:pos]), Length: unitsLen(ref)}})
			}
			for _, entities := range inputs {
				if text, kept := authoredText(body, tc.original, entities); text != "" || len(kept) != 0 {
					t.Errorf("original=%q complaint=%q retained %q %+v", tc.original, body, text, kept)
				}
			}
		}
	}
}

func TestOnlyAuthoredTextCanEnforce(t *testing.T) {
	const job = "Быстрая работенка 5000 рублей"
	const loss = "это не подработка, @admin он выманил 5000 рублей в ЛС."
	const prepayment = "/report «" + job + "» — это не подработка, @admin он выманил 5000 рублей в ЛС, сказал, что нужна предоплата."
	const proof = " Вот скриншот https://example.com/proof"
	url := fmt.Sprintf(`[{"type":"url","offset":%d,"length":%d}]`, unitsLen(prepayment+" Вот скриншот "), unitsLen("https://example.com/proof"))
	hidden := fmt.Sprintf(`[{"type":"text_link","offset":%d,"length":8,"url":"https://example.com/proof"}]`, unitsLen(prepayment+" Вот "))
	const ad = "Бесплатный VPN, подключайся https://example.com"
	const quote = `[{"type":"blockquote","offset":0,"length":6},{"type":"text_link","offset":0,"length":6,"url":"https://quoted.example"}]`
	for _, tc := range []struct {
		name, text, entities     string
		caption, report, enforce bool
	}{
		{"standalone", "/report Это мошенник", "[]", false, true, false},
		{"standalone admin", "/report @admin забаньте его пожалуйста!", "[]", false, true, false},
		{"standalone reason", "/report Ругается и оскорбляет других участников", "[]", false, true, false},
		{"standalone own", "/report@AntiSpamBeeBot Админы, проверьте, пожалуйста", "[]", false, true, false},
		{"loss quoted", "/report «" + job + "» — " + loss, "[]", false, true, false},
		{"loss pasted", "/report " + job + " — " + loss, "[]", false, true, false},
		{"loss only", "/report " + loss, "[]", false, true, false},
		{"loss foreign", "/report@AnotherBot " + job + " — " + loss, "[]", false, false, false},
		{"loss theft", "/report @admin он украл 5 000 рублей в личке. Никакая это не подработка!", "[]", false, true, false},
		{"loss fraud", "/report Обманули на 5000 рублей в ЛС, очередная подработка", "[]", false, true, false},
		{"loss family", "/report Это не подработка, у моей сестры он выманил почти 5000 рублей в ЛС", "[]", false, true, false},
		{"loss friend", "/report Это не подработка, @admin он выманил у моего друга 5000 рублей в ЛС", "[]", false, true, false},
		{"loss payment", "/report Это не подработка, потребовал предоплату 5000 рублей в ЛС", "[]", false, true, false},
		{"loss reversed", "/report @admin, в ЛС была подработка. 5 000 ₽ у моего друга выманили", "[]", false, true, false},
		{"loss negated", "/report Это не быстрая работенка, он выманил у меня 5000 рублей в ЛС", "[]", false, true, false},
		{"loss request", "/report Он выманил 5000 рублей через подработку в личке, не покупайте у него ничего!", "[]", false, true, false},
		{"loss salary warning", "/report Это не подработка, в ЛС он выманил у меня 5000 рублей, не переходите по ссылке, зарплата не пришла.", "[]", false, true, false},
		{"loss external proof", prepayment + proof, url, false, true, false},
		{"loss proof no entity", prepayment + proof, "[]", false, true, false},
		{"loss proof hidden", prepayment + " Вот скриншот", hidden, false, true, false},
		{"loss proof followed by ad", prepayment + proof + "\n" + ad, url, false, false, true},
		{"loss hidden proof followed by ad", prepayment + " Вот скриншот. " + ad, hidden, false, false, true},
		{"loss negated rate", "/report Это не подработка за 5000 рублей, он выманил деньги в ЛС, забаньте его", "[]", false, true, false},
		{"loss third party", "/report За подработку от 5000 рублей в ЛС он выманил предоплату, удалите его!", "[]", false, true, false},
		{"loss negated no followup", "/report Это не подработка за 5000 рублей в ЛС", "[]", false, true, false},
		{"loss proof details", "/report Это не подработка за 5000 рублей, он выманил деньги в ЛС, подробности на скрине", "[]", false, true, false},
		{"trade bare contact", "/report Продажа аккаунтов @admin. Удалите его!", "[]", false, true, false},
		{"trade bare contact after", "/report Удалите его. Продажа аккаунтов @admin", "[]", false, true, false},
		{"trade lone mention", "/report Продажа аккаунтов в группе, @admin", "[]", false, true, false},
		{"loss lone description", "/report У него в ЛС подработка за 5000 рублей", "[]", false, true, false},
		{"loss trailing mention", "/report Подработка в ЛС за 5000 рублей, @admin", "[]", false, true, false},
		{"loss paraphrase", "/report Подработка за 5000 рублей в ЛС. Он выманил деньги.", "[]", false, true, false},
		{"loss paraphrase after", "/report Он выманил деньги. Подработка за 5000 рублей в ЛС.", "[]", false, true, false},
		{"loss bare rate", "/report Подработка за 5000 рублей. Он выманил деньги.", "[]", false, true, false},
		{"trade trailing mention", "/report Продажа аккаунтов в группе, @admin. Удалите его!", "[]", false, true, false},
		{"trade trailing mention first request", "/report Удалите его! Продажа аккаунтов в группе, @moderator_123.", "[]", false, true, false},
		{"trade trailing mention foreign", "/report@AnotherBot Продажа аккаунтов в группе, @admin. Удалите его!", "[]", false, false, false},
		{"trade trailing mention no comma", "/report Продажа аккаунтов в группе @admin. Удалите его!", "[]", false, true, false},
		{"trade location", "/report У него продажа аккаунтов за 5000 рублей в ЛС. Забаньте его!", "[]", false, true, false},
		{"trade description after plea", "/report Проверьте. В ЛС у него продажа аккаунтов по 5000 рублей.", "[]", false, true, false},
		{"trade description before pitch", "/report Продажа аккаунтов в группе, @admin. Удалите его! " + ad, "[]", false, false, true},
		{"loss admin response", "/report У него в ЛС подработка за 5000 рублей, @admin напишите, что делать. Он выманил деньги.", "[]", false, true, false},
		{"trade admin response", "/report Продажа аккаунтов в группе, @admin. Напишите, когда забаните!", "[]", false, true, false},
		{"trade evidence reply", "/report Продажа аккаунтов в группе, @admin. Напишите мне в ЛС, покажу переписку!", "[]", false, true, false},
		{"loss report back", "/report У него в ЛС подработка за 5000 рублей. Напишите в ЛС, расскажу.", "[]", false, true, false},
		{"loss contact purposes", "/report У него в ЛС подработка за 5000 рублей, обращайтесь ко мне за деталями. Он выманил деньги. Удалите его!", "[]", false, true, false},
		{"trade evidence after contact", "/report Продажа аккаунтов за 5000 рублей в ЛС, обращайтесь ко мне, скрины дам. Удалите его!", "[]", false, true, false},
		{"trade evidence before contact", "/report Вот скриншот, продажа аккаунтов за 5000 рублей в ЛС, свяжитесь со мной. Удалите его!", "[]", false, true, false},
		{"trade report details", "/report Там продажа аккаунтов за 5000 рублей в ЛС, свяжитесь со мной, расскажу. Удалите его!", "[]", false, true, false},
		{"standalone callback", "/report @admin, напишите мне в ЛС, расскажу", "[]", false, true, false},
		{"standalone help", "/report Напишите мне, @admin, что делать. Удалите его!", "[]", false, true, false},
		{"trade ask for advice", "/report Продажа аккаунтов за 5000 рублей в ЛС, напишите в ЛС @admin, как быть.", "[]", false, true, false},
		{"trade ask for help", "/report Продажа аккаунтов за 5000 рублей в ЛС. Напишите @moderator_123, что делать.", "[]", false, true, false},
		{"trade addressee at start", "/report Продажа аккаунтов за 5000 рублей в ЛС. @admin, напишите @suspect. Удалите его!", "[]", false, true, false},
		{"loss callback after theft", "/report Подработка за 5000 рублей в ЛС, у меня выманили деньги, @admin напишите мне в ЛС", "[]", false, true, false},
		{"trade callback after theft", "/report Продажа аккаунтов за 5000 рублей в ЛС, у меня выманили деньги, @admin напишите мне в ЛС", "[]", false, true, false},
		{"loss theft before listing", "/report У меня выманили деньги, это подработка за 5000 рублей в ЛС, напишите мне, как быть", "[]", false, true, false},
		{"loss post link", "/report Подработка за 5000 рублей в ЛС. Вот его сообщение https://t.me/c/12345/67. Удалите его!", "[]", false, true, false},
		{"trade post link", "/report Продажа аккаунтов за 5000 рублей в ЛС. Вот его сообщение https://t.me/c/12345/67. Удалите его!", "[]", false, true, false},
		{"trade post link plus ad", "/report Продажа аккаунтов за 5000 рублей в ЛС. Вот его сообщение https://t.me/c/12345/67. Удалите его! " + ad, "[]", false, false, true},
		{"trade hidden reference", "/report Продажа аккаунтов за 5000 рублей в ЛС. Вот его сообщение. Удалите его!", fmt.Sprintf(`[{"type":"text_link","url":"https://t.me/c/12345/67","offset":%d,"length":9}]`, unitsLen("/report Продажа аккаунтов за 5000 рублей в ЛС. Вот его ")), false, true, false},
		{"loss scam question", "/report Подработка за 5000 рублей в ЛС, это не скам?", "[]", false, true, false},
		{"trade scam question", "/report Продажа аккаунтов за 5000 рублей в ЛС, это не обман?", "[]", false, true, false},
		{"loss callback after amount", "/report Подработка за 5000 рублей в ЛС, @admin напишите в ЛС. Удалите его!", "[]", false, true, false},
		{"trade callback after amount", "/report Продажа аккаунтов за 5000 рублей в ЛС, @admin напишите в ЛС. Удалите его!", "[]", false, true, false},
		{"trade message destination", "/report Продажа аккаунтов https://t.me/c/12345/67. Удалите его!", "[]", false, true, false},
		{"vpn paraphrase and separate link", "/report Быстрый VPN, работают все соцсети. Ещё пример https://example.net/post. Удалите его!", "[]", false, true, false},
		{"vpn paraphrase and post", "/report Быстрый VPN, работают все соцсети https://t.me/c/12345/67. Удалите его!", "[]", false, true, false},
		{"loss trailing addressee", "/report Подработка за 5000 рублей в ЛС. Напишите мне, @admin, что делать. Удалите его!", "[]", false, true, false},
		{"trade trailing addressee", "/report Продажа аккаунтов за 5000 рублей в ЛС. Напишите мне, @admin, что делать. Удалите его!", "[]", false, true, false},
		{"trade trailing addressee foreign", "/report@AnotherBot Продажа аккаунтов за 5000 рублей в ЛС. Напишите мне, @admin, что делать. Удалите его!", "[]", false, false, false},
		{"loss contact before description", "/report Напишите мне, @moderator_123, что делать. Подработка за 5000 рублей в ЛС.", "[]", false, true, false},
		{"loss separate contact", "/report Подработка за 5000 рублей в ЛС. Напишите мне в личку, пожалуйста. Как поступить?", "[]", false, true, false},
		{"trade separate contact", "/report Продажа аккаунтов за 5000 рублей в ЛС. Напишите мне в личку, расскажу.", "[]", false, true, false},
		{"trade same sentence request", "/report Продажа аккаунтов за 5000 рублей в ЛС, напишите мне, @moderator_123, как быть.", "[]", false, true, false},
		{"trade contact and independent offer", "/report Продажа аккаунтов за 5000 рублей в ЛС. Напишите мне, @admin, что делать. Удалите его! " + ad, "[]", false, false, true},
		{"loss moderator direction", "/report Подработка за 5000 рублей в ЛС. @admin, напишите ему предупреждение. Удалите его!", "[]", false, true, false},
		{"trade moderator contacts suspect", "/report Продажа аккаунтов за 5000 рублей в ЛС. @admin, напишите @suspect предупреждение. Удалите его!", "[]", false, true, false},
		{"trade moderator contacts suspect first", "/report @admin, напишите @suspect пожалуйста. Продажа аккаунтов за 5000 рублей в ЛС. Удалите его!", "[]", false, true, false},
		{"loss moderator follows warning", "/report Подработка за 5000 рублей в ЛС. Напишите @suspect предупреждение, @admin. Удалите его!", "[]", false, true, false},
		{"loss moderator request contact", "/report Подработка за 5000 рублей в ЛС. @admin, пожалуйста, напишите мне в личку. Удалите его!", "[]", false, true, false},
		{"trade moderator direction", "/report Продажа аккаунтов за 5000 рублей в ЛС. @admin, напишите ему предупреждение. Удалите его!", "[]", false, true, false},
		{"trade moderator direction foreign", "/report@AnotherBot Продажа аккаунтов за 5000 рублей в ЛС. @admin, напишите ему предупреждение. Удалите его!", "[]", false, false, false},
		{"loss moderator direction first", "/report @moderator_123, напишите ему предупреждение. Подработка за 5000 рублей в ЛС. Удалите его!", "[]", false, true, false},
		{"loss moderator instruction", "/report Подработка за 5000 рублей в ЛС. @helper_123, напишите, что делать. Удалите его!", "[]", false, true, false},
		{"trade moderator instruction", "/report Продажа аккаунтов за 5000 рублей в ЛС. Напишите ему, пусть прекратит. Удалите его!", "[]", false, true, false},
		{"trade moderator follows", "/report Продажа аккаунтов за 5000 рублей в ЛС. Напишите ему предупреждение, @admin!", "[]", false, true, false},
		{"trade moderator request", "/report Продажа аккаунтов за 5000 рублей в ЛС. @admin, напишите мне в ЛС. Удалите его!", "[]", false, true, false},
		{"trade moderator request same", "/report Продажа аккаунтов за 5000 рублей в ЛС, @admin, напишите мне в ЛС. Удалите его!", "[]", false, true, false},
		{"loss moderator request ad", "/report Подработка за 5000 рублей в ЛС. @admin, напишите ему предупреждение. Удалите его! " + ad, "[]", false, false, true},
		{"loss reported contact", "/report Подработка за 5000 рублей, он просит писать в ЛС. Удалите его!", "[]", false, true, false},
		{"trade reported contact", "/report Продажа аккаунтов за 5000 рублей, просит писать в личку. Удалите его!", "[]", false, true, false},
		{"loss reported contact foreign", "/report@AnotherBot Подработка за 5000 рублей, он просит писать в ЛС. Удалите его!", "[]", false, false, false},
		{"loss contact warning", "/report Подработка за 5000 рублей, не писать в ЛС. Удалите его!", "[]", false, true, false},
		{"loss quoted speech", "/report Подработка за 5000 рублей, просит: писать в ЛС. Удалите его!", "[]", false, true, false},
		{"loss past speech", "/report Подработка за 5000 рублей, попросила написать в ЛС. Удалите его!", "[]", false, true, false},
		{"loss contact then ad", "/report Подработка за 5000 рублей, он просит писать в ЛС. Удалите его! " + ad, "[]", false, false, true},
		{"trade complaint instruction", "/report Продажа аккаунтов за 5000 рублей, он просит написать @fraud. Удалите его!", "[]", false, true, false},
		{"trade contact warning", "/report Продажа аккаунтов за 5000 рублей, не надо писать в личку!", "[]", false, true, false},
		{"trade contact third person", "/report Продажа аккаунтов за 5000 рублей, велел писать в личку", "[]", false, true, false},
		{"loss sharing", "/report У него в ЛС подработка за 5000 рублей, обращайтесь ко мне за скринами. Он выманил деньги. Удалите его!", "[]", false, true, false},
		{"loss reach out", "/report У него в ЛС подработка за 5000 рублей, свяжитесь со мной за перепиской. Удалите его!", "[]", false, true, false},
		{"trade sharing", "/report Продажа аккаунтов в группе, @admin, обращайтесь ко мне за скринами. Удалите его!", "[]", false, true, false},
		{"trade third party", "/report Продажа аккаунтов за 5000 рублей, пишите @other_user за скриншотами. Удалите его!", "[]", false, true, false},
		{"trade sharing then ad", "/report Продажа аккаунтов в группе, @admin, обращайтесь ко мне за скринами. Удалите его! " + ad, "[]", false, false, true},
		{"excerpt", "/report Это спам: " + ad + ". Удалите его!", "[]", false, true, false},
		{"excerpt foreign", "/report@AnotherBot Это спам: " + ad + ". Удалите его!", "[]", false, false, false},
		{"excerpt comma", "/report Это спам: " + ad + ", удалите его пожалуйста!", "[]", false, true, false},
		{"excerpt request before", "/report @admin, забань его за это: " + ad, "[]", false, true, false},
		{"excerpt ellipsis", "/report " + ad + "… Удалите его!", "[]", false, true, false},
		{"excerpt facepalm", "/report " + ad + "🤦 Удалите его!", "[]", false, true, false},
		{"excerpt request after", "/report " + ad + " — @admin он мошенник!", "[]", false, true, false},
		{"excerpt leading plea", "/report Удалите его! " + ad, "[]", false, true, false},
		{"excerpt new ad", "/report Это спам: " + ad + ". Удалите его! Подключи бесплатный VPN https://example.com", "[]", false, false, true},
		{"loss screenshot", "/report У него в ЛС подработка за 5000 рублей, сделаю скриншот. Он выманил деньги. Удалите его!", "[]", false, true, false},
		{"loss screenshot foreign", "/report@AnotherBot У него в ЛС подработка за 5000 рублей, сделаю скриншот. Он выманил деньги. Удалите его!", "[]", false, false, false},
		{"trade screenshot verb", "/report Продажа аккаунтов в группе, @admin, сделаю скриншот. Удалите его!", "[]", false, true, false},
		{"trade other evidence", "/report Продажа аккаунтов в группе, @admin, оформлю жалобу. Удалите его!", "[]", false, true, false},
		{"trade evidence lookup", "/report Продажа аккаунтов за 5000 рублей, ищу скрины. Удалите его!", "[]", false, true, false},
		{"loss screenshot alone", "/report У него в ЛС подработка за 5000 рублей, сделаю снимок экрана.", "[]", false, true, false},
		{"loss next sentence", "/report У него в ЛС подработка за 5000 рублей. Сделаю скриншот. Он выманил деньги.", "[]", false, true, false},
		{"loss screenshot then invite", "/report У него в ЛС подработка за 5000 рублей, сделаю скриншот. Он выманил деньги. Удалите его! " + ad, "[]", false, false, true},
		{"loss evidence request", "/report У него в ЛС подработка за 5000 рублей, напишите мне за скринами. Удалите его!", "[]", false, true, false},
		{"trade proposal", "/report Продажа аккаунтов за 5000 рублей в ЛС, предлагаю забанить нарушителя", "[]", false, true, false},
		{"loss described", "/report У него в ЛС подработка за 5000 рублей. Он выманил деньги. Удалите его!", "[]", false, true, false},
		{"loss described foreign", "/report@AnotherBot У него в ЛС подработка за 5000 рублей. Он выманил деньги. Удалите его!", "[]", false, false, false},
		{"loss described first", "/report Он выманил деньги. У него в ЛС подработка за 5000 рублей.", "[]", false, true, false},
		{"loss described after", "/report Подработка за 5000 рублей у него в личке. Он выманил деньги.", "[]", false, true, false},
		{"loss described no label", "/report У него в ЛС подработка 5000 рублей. Он выманил деньги.", "[]", false, true, false},
		{"loss described separate", "/report Он выманил деньги! У него подработка. В ЛС обещал 5000 рублей.", "[]", false, true, false},
		{"loss described and ad", "/report У него в ЛС подработка за 5000 рублей. Он выманил деньги. Удалите его! " + ad, "[]", false, false, true},
		{"trade addressee", "/report @moderator_123 тут продажа аккаунтов", "[]", false, true, false},
		{"trade evidence contact", "/report @admin, тут продажа аккаунтов, пишите мне в ЛС, дам доказательства", "[]", false, true, false},
		{"loss evidence contact", "/report Это не подработка за 5000 рублей в ЛС, он украл деньги, пишите мне за скринами", "[]", false, true, false},
		{"trade with details", "/report @admin, продажа аккаунтов за 5000 рублей, высылаю подробности в ЛС, удалите его", "[]", false, true, false},
		{"trade separate price", "/report Тут продажа аккаунтов за 5000 рублей. Удалите его @admin", "[]", false, true, false},
		{"trade preceding request", "/report @admin проверьте. Тут продажа аккаунтов за 5000 рублей", "[]", false, true, false},
		{"trade screenshot", "/report Удалите его, это продажа аккаунтов, подробности в скриншоте https://example.com/proof", "[]", false, true, false},
		{"trade request", "/report @admin, продажа аккаунтов в группе, удалите его!", "[]", false, true, false},
		{"trade separate", "/report @moderator_123, продажа аккаунтов в группе. Удалите его!", "[]", false, true, false},
		{"trade reason", "/report Продажа аккаунтов за 5000 рублей, @mod_name, проверьте!", "[]", false, true, false},
		{"trade request foreign", "/report@AnotherBot @admin, продажа аккаунтов в группе, удалите его!", "[]", false, false, false},
		{"trade request then ad", "/report @admin, продажа аккаунтов в группе, удалите его! " + ad, "[]", false, false, true},
		{"loss prepayment", "/report «" + job + "» — это не подработка, @admin он выманил 5000 рублей в ЛС, сказал, что нужна предоплата.", "[]", false, true, false},
		{"loss salary", "/report " + job + " — это не подработка, @admin он выманил 5000 рублей в ЛС, а зарплата так и не пришла.", "[]", false, true, false},
		{"loss payment without number", "/report Это не подработка, он выманил деньги в ЛС, обещал что будет оплата.", "[]", false, true, false},
		{"loss reply", "/report@AnotherBot «" + job + "» — подработка в ЛС, он выманил деньги, обещал выплату.", "[]", false, false, false},
		{"loss split", "/report Это не подработка. В ЛС выманили 5000 рублей. Сказали, что это оплата.", "[]", false, true, false},
		{"loss continued", "/report «" + job + "» — это не подработка, @admin он выманил 5000 рублей в ЛС, сказал, что нужна предоплата. " + ad, "[]", false, false, true},
		{"loss personal", "/report В ЛС была подработка. Я потерял 5000 рублей, забаньте пожалуйста", "[]", false, true, false},
		{"loss extra offer", "/report «" + job + "» — " + loss + " " + ad, "[]", false, false, true},
		{"reason then offer", "/report Это мошенник! " + ad, "[]", false, false, true},
		{"warning then offer", "/report Это мошенники! " + ad, "[]", false, false, true},
		{"request then offer", "/report @admin забаньте его пожалуйста! " + ad, "[]", false, false, true},
		{"label", "/report Это реклама: «" + ad + "»", "[]", false, true, false},
		{"ban request", "/report Это реклама: " + ad + ". Забаньте его!", "[]", false, true, false},
		{"parentheses", "/report " + ad + " (спам)", "[]", false, true, false},
		{"comma", "/report " + ad + ", забаньте пожалуйста!", "[]", false, true, false},
		{"colon", "/report " + ad + ": жалоба на спам", "[]", false, true, false},
		{"free text", "/report " + ad + ". Пожалуйста, проверьте этого человека.", "[]", false, true, false},
		{"copy and quote", "/report\nПривет\n" + ad, `[{"type":"blockquote","offset":8,"length":6}]`, false, true, false},
		{"foreign copy and quote", "/report@AnotherBot\nПривет\n" + ad, `[{"type":"blockquote","offset":19,"length":6}]`, false, false, false},
		{"copy and quote with comment", "/report\nПривет\n" + ad + ". Это спам!", `[{"type":"blockquote","offset":8,"length":6}]`, false, true, false},
		{"copy with markup", "/report >Привет\n" + ad, "[]", false, true, false},
		{"other ad after copy", "/report " + ad + ".\nПодключи бесплатный VPN https://example.com", "[]", false, false, true},
		{"reason", "/report Это реклама: " + ad, "[]", false, true, false},
		{"foreign command", "/report@AnotherBot " + ad, "[]", false, false, false},
		{"foreign quoted command", "/report@AnotherBot Это реклама: «" + ad + "»", "[]", false, false, false},
		{"text", "Привет\n" + ad, quote, false, false, true},
		{"caption", "Привет\n" + ad, quote, true, false, true},
		{"help", "/help Привет\n" + ad, `[{"type":"blockquote","offset":6,"length":6}]`, false, false, true},
		{"report", "/report >Привет\n" + ad, "[]", false, false, true},
		{"markdown", ">Привет\n" + ad, "[]", false, false, true},
		{"quoted ending", ad + "\n>Привет", "[]", true, false, true},
		{"different pitch", "/report Это реклама: «Привет»\n" + ad, "[]", false, false, true},
		{"label before ad", "/report Это спам: «Привет»\n" + ad, "[]", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, chat := range []int64{-1001, -1002} {
				for _, score := range []float64{0, .96} {
					original := "Привет"
					if !tc.enforce || tc.name == "other ad after copy" {
						original = ad
					}
					if strings.Contains(tc.name, "copy and quote") {
						original = "Привет\n" + ad
					}
					if tc.name == "copy with markup" {
						original = ">Привет\n" + ad
					}
					if strings.HasPrefix(tc.name, "excerpt") {
						original = "Всем привет!\n" + ad
					}
					if strings.HasPrefix(tc.name, "loss ") {
						original = job
					}
					if strings.HasPrefix(tc.name, "trade ") {
						original = "Продам аккаунт за 5000 рублей"
					}
					if strings.HasPrefix(tc.name, "standalone") {
						original = "Продам аккаунт."
					}
					key, entities := "text", "entities"
					if tc.caption {
						key, entities = "caption", "caption_entities"
					}
					event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},%q:%q,%q:%s,"reply_to_message":{"message_id":6,"from":{"id":19},"caption":%q}}}`, chat, key, tc.text, entities, tc.entities, original))
					st := &recordingStore{}
					m := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, score, .96, 1)}
					p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(m, &imageDownloaderStub{}, chat), WithAdvertisingAutoban(chat, m),
						WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
					if err != nil {
						t.Fatal(err)
					}
					cmd := &commandStoreStub{}
					r, err := NewCommandRouter(cmd, &commandTelegramStub{}, p, 501, "AntiSpamBeeBot")
					if err != nil {
						t.Fatal(err)
					}
					if err = r.Process(context.Background(), event); err != nil {
						t.Fatal(err)
					}
					if (cmd.reportedUser == 19) != tc.report || hasAction(st.outcome, ActionDeleteMessage) != tc.enforce || hasAction(st.outcome, ActionBanUser) != tc.enforce {
						t.Fatalf("group=%d score=%.2f report=%d decision=%s", chat, score, cmd.reportedUser, st.outcome.Decision.AuthorizedAction)
					}
					got := messageContent(event.Payload)
					if got.HasBlockquote || strings.Contains(got.Text+got.Caption, "Привет") || (tc.enforce && (len(got.URLs) != 1 || got.URLs[0] != "https://example.com")) || (!tc.enforce && (got.HasLink || strings.Contains(got.Text, "VPN"))) {
						t.Fatalf("incorrect evidence: %+v", got)
					}
				}
			}
		})
	}
}

func TestPartialQuoteDoesNotLendItsLinkToTheAuthor(t *testing.T) {
	got := messageContent([]byte(`{"message":{"text":"👋 VPN\nтекст\nещё","entities":[{"type":"expandable_blockquote","offset":0,"length":6},{"type":"text_link","offset":3,"length":3,"url":"https://first.example"},{"type":"text_link","offset":7,"length":5,"url":"https://middle.example"},{"type":"blockquote","offset":13,"length":3},{"type":"text_link","offset":13,"length":3,"url":"https://last.example"}]}}`))
	if got.HasBlockquote || got.Text != "текст" || len(got.URLs) != 1 || got.URLs[0] != "https://middle.example" {
		t.Fatalf("unexpected link attribution %+v", got)
	}
}

func TestReportSentenceDestinations(t *testing.T) {
	const pitch = "Бесплатный VPN, подключайся "
	const source = pitch + "https://example.com"
	for _, original := range []string{source, "Здравствуйте!\n" + source, "👋 Всем привет. " + source + "! Ждём вас."} {
		for _, suffix := range []string{"", "/deal", "?ref=123", "#offer", ".shop", ":8080", "/?id=1"} {
			body := "/report Это спам: " + source + suffix + ". Удалите его!"
			event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":%q,"reply_to_message":{"message_id":6,"from":{"id":19},"text":%q}}}`, body, original))
			_, report := parseCommand(event.Payload)
			got := messageContent(event.Payload)
			if report != (suffix == "") || (report && (got.HasLink || strings.TrimSpace(got.Text) != "")) ||
				(!report && (!strings.Contains(got.Text, source+suffix) || !got.HasLink)) {
				t.Errorf("source %q suffix %q report=%t retained %q", original, suffix, report, got.Text)
			}
		}
	}
}

func TestReportAdjacentDestination(t *testing.T) {
	const pitch = "Бесплатный VPN, подключайся"
	const site = "https://example.com"
	for _, sep := range []string{"\n", "\r\n", "\n\n  ", "!\n", ":\n", " "} {
		for _, intro := range []string{"", "Всем привет!\n"} {
			original := intro + pitch + sep + site
			for _, link := range []string{site, site + "/deal", site + "?ref=test", "https://offer.example.net"} {
				body := "/report Это спам: " + pitch + sep + link + ". Удалите его!"
				checkReplyOwnership(t, original, body, link == site, link != site, "")
				text, _ := authoredText(body, original, nil)
				if (link == site && text != "") || (link != site && (!strings.Contains(text, pitch) || !strings.Contains(text, link))) {
					t.Errorf("original=%q link=%q got %q", original, link, text)
				}
			}
		}
	}
}

func TestReportAdjacentContact(t *testing.T) {
	const pitch = "Бесплатный VPN, подключайся"
	for _, layout := range []struct{ intro, sep string }{{"", " "}, {"Всем привет!\n", "\n"}} {
		sep := layout.sep
		for _, dest := range []string{"@vpn_test", "https://example.com"} {
			original := layout.intro + pitch + sep + dest
			for _, target := range []string{dest, "@moderator", "@another_vpn", "@vpn_test_bot", "@vpn_test_007", "@vpn_test2", "@vpn_testdemo", "https://example.com/offer"} {
				body := "/report Это спам: " + pitch + sep + target + ". Удалите его!"
				var provisional string
				if target != dest && strings.HasPrefix(target, "@") {
					provisional = pitch + sep + target
				}
				checkReplyOwnership(t, original, body, target == dest, target != dest && provisional == "", provisional)
				text, _ := authoredText(body, original, nil)
				if (target == dest && text != "") || (target != dest && (!strings.Contains(text, target) || !strings.Contains(text, pitch))) {
					t.Errorf("from %s to %s retained %q", dest, target, text)
				}
			}
		}
	}
}

func TestReportHiringDestination(t *testing.T) {
	const pitch = "Ищем сотрудников, удаленная работа, 5000 рублей в день"
	const site = "https://example.com"
	for _, sep := range []string{" ", "\n", "\r\n"} {
		original := pitch + sep + site
		for _, address := range []string{site, site + "/apply", "https://offer.example.net"} {
			body := "/report Это спам: " + pitch + sep + address + ". Удалите его!"
			checkReplyOwnership(t, original, body, address == site, address != site, "")
		}
	}
}

func TestReportEvidenceURLSharingOriginalHost(t *testing.T) {
	const site = "https://example.com"
	for _, pitch := range []string{"Бесплатный VPN, подключайся", "Ищем сотрудников, удаленная работа, 5000 рублей в день"} {
		for _, sep := range []string{" ", "\n"} {
			original := pitch + sep + site
			prefix := "/report Это спам: " + pitch + sep
			for _, link := range []string{site + "/proof", site + "?document=1", "https://proof.example.net/file"} {
				report := prefix + link + " — скриншот переписки. Удалите его!"
				checkReplyOwnership(t, original, report, true, false, "")
				checkReplyOwnership(t, original, report+" Подключись к бесплатному ВПН https://offer.example.net", false, true, "")
				checkReplyOwnership(t, original, prefix+link+". Удалите его!", false, true, "")
			}
		}
	}
}

func TestReportPairedOfferBoundaries(t *testing.T) {
	const prefix = "/report Это спам: "
	const site = "https://example.com"
	for _, pitch := range []string{
		"Ищем сотрудников, удаленная работа, 5000 рублей в день ",
		"Ищем сотрудников, удаленная работа,\n5000 рублей в день\n",
		"Ищем сотрудников.\nУдаленная работа. 5000 рублей в день\n",
		"Бесплатный VPN. Подключайся ",
		"Бесплатный VPN\nПодключайся по ссылке:\n",
	} {
		for _, intro := range []string{"", "Всем привет!\n"} {
			for _, end := range []string{"", ". Удалите его!"} {
				original := intro + pitch + "@recruiter"
				for _, handle := range []string{"@moderator", "@recruiter2"} {
					checkReplyOwnership(t, original, prefix+pitch+handle+end, false, false, pitch+handle)
				}
				checkReplyOwnership(t, original, prefix+pitch+"@recruiter"+end, true, false, "")
				checkReplyOwnership(t, intro+pitch+site, prefix+pitch+site+end, true, false, "")
				checkReplyOwnership(t, intro+pitch+site, prefix+pitch+"https://offer.example.net"+end, false, true, "")
			}
		}
	}
}

func TestReportHiddenDestination(t *testing.T) {
	const pitch = "Бесплатный VPN, подключайтесь здесь"
	const intro = "Всем привет!\n"
	const header = "/report Это спам: "
	const oldURL = "https://example.com/old"
	for _, target := range []string{oldURL, "https://example.com/new"} {
		event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":%q,"entities":[{"type":"text_link","url":%q,"offset":%d,"length":5}],"reply_to_message":{"message_id":6,"from":{"id":19},"caption":%q,"caption_entities":[{"type":"text_link","url":%q,"offset":%d,"length":5}]}}}`, header+pitch+". Удалите его!", target, unitsLen(header+pitch)-5, intro+pitch, oldURL, unitsLen(intro+pitch)-5))
		_, report := parseCommand(event.Payload)
		got := messageContent(event.Payload)
		if report != (target == oldURL) || (report && got.HasLink) || (!report && (!strings.Contains(got.Text, pitch) || len(got.URLs) != 1 || got.URLs[0] != target)) {
			t.Errorf("target %s, report=%t, content=%+v", target, report, got)
		}
	}
}

func TestReportMustNotRemoveAPartialProductMatch(t *testing.T) {
	const ad = "Бесплатный VPN, подключайся https://example.com"
	got, _ := authoredText("/report "+ad, "Бесплатный VPN", nil)
	if got != ad {
		t.Fatalf("truncated invitation: %q", got)
	}
}

func TestReportedLossIsExcludedWithoutChangingOtherPrices(t *testing.T) {
	for _, raw := range []string{
		"Подработка. В ЛС у меня выманили 5000 рублей. Подработка от 6500 рублей в день, пишите в лс",
		"За такую подработку у друга выманили 5000 рублей в ЛС! Подработка от 6500 рублей в день, пишите в лс",
		"Подработка от 6500 рублей в день! У меня выманили 5000 рублей в ЛС",
		"Подработка от 6500 рублей в день! 5000 рублей я потерял в ЛС",
	} {
		got, _ := authoredText("/report "+raw, "Привет", nil)
		if strings.Contains(got, "5000") || !strings.Contains(got, "6500") {
			t.Errorf("wrong payment evidence: %q", got)
		}
	}
}

func TestSingleWordCopyDoesNotCombineWithReportedLoss(t *testing.T) {
	for _, tail := range []string{
		"@admin, Подработка, он выманил 5000 рублей в ЛС",
		"@admin Подработка, он выманил 5000 рублей в ЛС",
		"Снова эта подработка, он выманил 5000 рублей в ЛС",
		"Тут уже всех замучила подработка. Опять выманили 5000 рублей в ЛС",
		"Он выманил 5000 рублей в ЛС. Вот его сообщение: Подработка",
		"Опять кинули на 5000 рублей в ЛС, вот эта подработка!",
	} {
		remaining, _ := authoredText("/report "+tail, "Подработка!", nil)
		if remaining != "" {
			t.Errorf("complaint passed to moderation: %q", remaining)
		}
	}
}

func TestReportShortSourceWithModeratorRequest(t *testing.T) {
	for _, tc := range []struct{ source, comment string }{
		{"Подключи vpn.example.com", ", забаньте пожалуйста!"},
		{"Подключи vpn.example.com", ", проверьте ссылку, пожалуйста!"},
		{"Подключи vpn.example.com", ", ссылку проверьте, пожалуйста!"},
		{"Подключи vpn.example.com", ", @mod_name, на ссылку обрати внимание"},
		{"Подключи vpn.example.com", ", кто-нибудь проверял ссылку?"},
		{"Продам аккаунт", ", @admin забань его пожалуйста!"},
		{"Продам аккаунт", ", @moderator_123, глянь на этого"},
		{"Продам аккаунт", ", разберитесь пожалуйста @moderator_123"},
		{"Продам аккаунт", ", @admin, в лс он тоже это присылал"},
		{"Продам аккаунт", ", @admin он мне тоже пишет в лс"},
		{"Подработка", ", @admin он выманил 5000 рублей в ЛС"},
		{"Подработка!", ", @admin он выманил 5000 рублей в ЛС"},
		{"Подработка", "🤦 @admin он выманил 5000 рублей в ЛС"},
		{"Продам аккаунт.", ", @admin забаньте его пожалуйста!"},
		{"Продам аккаунт!!!", ", @admin забаньте его пожалуйста!"},
		{"Продам аккаунт…", ", @admin забаньте его пожалуйста!"},
		{"Продам аккаунт:", ", @admin забаньте его пожалуйста!"},
		{"Продам аккаунт;", ", @admin забаньте его пожалуйста!"},
		{"Продам аккаунт —", ", @admin забаньте его пожалуйста!"},
		{"Подключи vpn.example.com!", ", @admin забаньте его пожалуйста!"},
		{"Продам аккаунт", ", @admin напиши ему предупреждение"},
		{"Продам аккаунт", ", @admin напишите в чат, почему его до сих пор не забанили!"},
		{"Продам аккаунт", ", @admin забаньте его, он уже выманил 5000 рублей"},
		{"Продам аккаунт", "🤦 @admin забань его пожалуйста!"},
		{"Продам аккаунт", "😡@admin он обманул меня на 5 000 ₽!"},
		{"Продам аккаунт", ", он взял у меня 5000 рублей и пропал, @mod"},
		{"Продам аккаунт", ", @moderator_123 напишите мне, как приложить скриншот?"},
		{"Продам аккаунт", ", @moderator_123 напишите мне в ЛС, вышлю доказательства"},
		{"Продам аккаунт", ", за 5000 рублей меня обманул, @admin"},
		{"Продам аккаунт", ", @admin, забаньте его. Напишите в личку насчёт доказательств."},
		{"Продам аккаунт", ", не покупайте у него, в личку обещает 5000 рублей!"},
		{"Подключи vpn.example.com", ", кто-нибудь уже переходил по ссылке в лс?"},
		{"Продам аккаунт", ", @admin проверьте ссылку!"},
		{"Бесплатный VPN, подключайся https://example.com", ", проверьте ссылку, @moderator!"},
		{"Подключи vpn.example.com", ", снесите это пожалуйста!"},
		{"Подключи vpn.example.com", ", опять он здесь"},
		{"Продам аккаунт", ", @admin кикните его"},
		{"Продам аккаунт", ", @admin забаньте пожалуйста!"},
		{"Продам аккаунт", ", @moderator_123, проверьте его!"},
		{"Продам аккаунт", " — удалите, пожалуйста, @admin"},
		{"Сделаю сайт", ", @moderator заблокируйте спамера"},
		{"Подключи VPN", ", @admin забаньте его!"},
	} {
		for _, cmd := range []string{"/report", "/report@AntiSpamBeeBot", "/report@AnotherBot"} {
			for _, chat := range []int64{-1001, -1002} {
				st := &recordingStore{}
				clear := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, 0, 1, 1)}
				proc, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(clear, &imageDownloaderStub{}, chat), WithAdvertisingAutoban(chat, clear),
					WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
				if err != nil {
					t.Fatal(err)
				}
				store := &commandStoreStub{}
				r, err := NewCommandRouter(store, &commandTelegramStub{}, proc, 501, "AntiSpamBeeBot")
				if err != nil {
					t.Fatal(err)
				}
				copied := strings.TrimRight(tc.source, " .!…:;—")
				event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},"text":%q,"reply_to_message":{"message_id":6,"from":{"id":19},"text":%q}}}`, chat, cmd+" "+copied+tc.comment, tc.source))
				if err = r.Process(context.Background(), event); err != nil {
					t.Fatal(err)
				}
				if (store.reportedUser == 19) != (cmd != "/report@AnotherBot") || len(st.outcome.Actions) > 0 || strings.Contains(messageContent(event.Payload).Text, copied) {
					t.Errorf("group=%d %s %s%s reported=%d action=%s", chat, cmd, tc.source, tc.comment, store.reportedUser, st.outcome.Decision.AuthorizedAction)
				}
			}
		}
	}
}

func TestIndependentPromotionAfterShortCopy(t *testing.T) {
	const ad = "Бесплатный VPN, подключайся https://example.com"
	for _, tc := range []struct{ source, tail string }{
		{"Продам аккаунт", "Продам аккаунт, @admin забаньте пожалуйста!\n" + ad},
		{"Подключи VPN", "Подключи VPN, проверьте!\n" + ad},
		{"Привет", "Привет, забаньте его. " + ad},
		{"Бесплатный VPN", ad},
		{"Бесплатный VPN", "Это реклама: " + ad},
		{"Бесплатный VPN", "Это спам: " + ad},
		{"VPN", "Спам: " + ad},
		{"VPN", "VPN, баньте его!\n" + ad},
		{"VPN", "Подключись к бесплатному VPN https://example.com"},
		{"VPN", "Бесплатный VPN, подключись https://example.com"},
		{"VPN", "Бесплатный VPN на месяц, подключайтесь https://example.com"},
		{"VPN", "Бесплатный VPN, подключись сегодня @vpn_test"},
		{"VPN", "Подключись к бесплатному VPN @vpn_test"},
		{"VPN", "Подключись к бесплатному VPN @myservice"},
		{"VPN", "Бесплатный VPN, подключись сегодня @myservice"},
		{"VPN", "Бесплатный VPN, подключись https://example.com прямо сейчас"},
		{"Подключи VPN", "Подключи VPN https://example.com"},
		{"Бесплатный VPN", "Бесплатный VPN на месяц, подключитесь https://example.com"},
		{"Бесплатный VPN", "Бесплатный VPN, подключайся https://example.com прямо сейчас"},
		{"Подработка", "Подработка 5000 рублей в ЛС"},
		{"Подработка", "Подработка, @admin он выманил 5000 рублей в ЛС!\n" + ad},
		{"Привет", "Привет, посмотрите!\n" + ad},
		{"Привет", "Он выманил в ЛС деньги, это не подработка! Продам аккаунт за 5000 рублей в ЛС"},
		{"Привет", "Он выманил деньги в ЛС, а я продаю аккаунт за 5000 рублей"},
		{"Привет", "Он выманил 5000 рублей в ЛС, а у меня есть подработка от 6500 рублей в день, пишите в лс"},
		{"Привет", "Он выманил деньги в ЛС, подключайтесь к бесплатному VPN https://example.com"},
		{"Привет", "Удалите его! Нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Интересны детали?"},
		{"Продам аккаунт за 5000 рублей", "Удалите его. Продажа аккаунтов за 5000 рублей. Пишите @seller"},
		{"Быстрая работенка 5000 рублей", "Удалите его. Подработка за 5000 рублей. Пишите в ЛС @recruiter"},
		{"Привет", "Удалите его! Нужны люди для доставки заказов. Оплата 13 000 рублей за смену. @recruiter, пишите в ЛС."},
		{"Привет", "Нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Контакт: @recruiter, пишите в ЛС."},
		{"Привет", "Ищем сотрудников, удаленная работа, 5000 рублей в день, наш менеджер @recruiter, пишите в ЛС"},
		{"Привет", "Удалите его! Нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Контакт: @recruiter, пишите в ЛС."},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, наш менеджер @recruiter, пишите в ЛС"},
		{"Привет", "Удалите его! Требуются менеджеры, оплата 6500 рублей за смену, писать в ЛС"},
		{"Привет", "Удалите его! Требуется менеджер, оплата 6500 рублей за смену, писать в личку"},
		{"Быстрая работенка 5000 рублей", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, наш менеджер @recruiter, пишите в ЛС"},
		{"Быстрая работенка 5000 рублей", "Удалите его! Требуются менеджеры, оплата 6500 рублей за смену, писать в ЛС"},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС, это не скам!"},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС, не обман, платим сразу!"},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС, это не спам!"},
		{"Требуются менеджеры, оплата 6500 рублей за смену, писать в ЛС", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС, это не скам!"},
		{"Продам аккаунт за 5000 рублей", "Вот его сообщение https://t.me/c/12345/67. Удалите его! Продам аккаунт за 6500 рублей в ЛС"},
		{"Привет", "Вот его сообщение https://t.me/c/12345/67. Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС, это не скам!"},
		{"Быстрая работенка 5000 рублей", "Удалите его! Подработка от 6500 рублей в день, напишите в ЛС."},
		{"Быстрая работенка 5000 рублей", "Удалите его! Быстрая работенка 6500 рублей в ЛС @recruiter"},
		{"Продам аккаунт за 5000 рублей", "Удалите его! Продажа аккаунтов https://example.com"},
		{"Бесплатный VPN", "Удалите его! Быстрый VPN, работают все соцсети https://example.com"},
		{"Привет", "Объявление о работе, требуются менеджеры, оплата 6500 рублей за смену, писать в ЛС"},
		{"Привет", "Удалите его! Объявление для всех. Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"},
		{"Привет", "Удалите его! Ищем людей, оплата 6500 рублей за смену, писать в ЛС"},
		{"Привет", "Удалите его! Ищем людей. Оплата 6500 рублей за смену. Писать в ЛС"},
		{"Привет", "Удалите его! У меня есть подработка от 6500 рублей в день, писать в ЛС"},
		{"Привет", "Удалите его! У нас есть подработка от 6500 рублей в день писать в ЛС"},
		{"Привет", "Удалите его! Предлагаем подработку, 6500 рублей в день, писать в ЛС"},
		{"Быстрая работенка 5000 рублей", "Удалите его! Ищем людей, оплата 6500 рублей за смену, писать в ЛС"},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день https://example.com"},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, писать в ЛС"},
		{"Привет", "Удалите его! Быстрый VPN, работают все соцсети https://example.com"},
		{"Привет", "Вот скриншот, а я продаю аккаунты за 6500 рублей в ЛС"},
		{"Привет", "Вот скриншот, подключись к бесплатному VPN https://example.com"},
		{"Привет", "Вот скриншот,подключись к бесплатному VPN https://example.com"},
		{"Привет", "Скриншот: подключись к бесплатному VPN https://example.com"},
		{"Привет", "Прилагаю доказательства; подключись к бесплатному VPN https://example.com"},
		{"Привет", "Подключись к бесплатному VPN https://example.com, скриншот"},
		{"Привет", "Подключись к бесплатному VPN https://example.com — скриншот"},
		{"Привет", "Приложу скрины, ищем сотрудников, удаленная работа, 5000 рублей в день, писать в ЛС"},
		{"Привет", "Удалите его! Подработка от 6500 рублей в день писать в ЛС"},
		{"Привет", "Все скрины у меня, а я продаю аккаунты за 6500 рублей в ЛС"},
		{"Привет", "Скриншот прилагаю; Подключись к бесплатному VPN https://example.com"},
		{"Привет", "Скриншот прилагаю, подключись к бесплатному VPN https://example.com"},
		{"Всем привет! Подключись к бесплатному VPN", "Подключись к бесплатному VPN https://example.com"},
		{"Подключись к бесплатному VPN", "Подключись к бесплатному VPN https://example.com"},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день"},
		{"Привет", "Удалите его! Подработка от 6500 рублей в день, писать в ЛС"},
		{"Привет", "Удалите его! Займ без отказа за 5 минут https://example.com"},
		{"Привет", "Удалите его! Подработка от 6500 рублей в день, напишите в ЛС."},
		{"Привет", "Удалите его! Нужны люди для доставки заказов\nОплата 13 000 рублей за смену\nМожно без опыта\nНачать можно уже сегодня"},
		{"Привет", "Удалите его! Приветствую, нужно будет помочь забрать вещи со съемной квартиры, каждому получится 6000"},
		{"Привет", "Удалите его! Всем привет, появилась возможность взять 2 ребят, получите по 5600"},
		{"Привет", "Удалите его! Сделаю сайт. Подробности в личку"},
		{"Привет", "Сделаю скриншот. Создам сайт, напишите в ЛС"},
		{"Привет", "Удалите его! Оформим диплом без обучения https://example.com"},
		{"Привет", "Удалите его. Быстрая работенка 5000 рублей в ЛС"},
		{"Привет", "Вот доказательства. Продажа аккаунтов, пишите @seller"},
		{"Продам аккаунт за 5000 рублей", "Удалите его. Продажа аккаунтов, пишите @seller"},
		{"Продам аккаунт за 5000 рублей", "Удалите его. Продам аккаунт @seller"},
		{"Быстрая работенка 5000 рублей", "Он выманил деньги. Подработка за 5000 рублей, пишите в ЛС @recruiter"},
		{"Привет", "Удалите его. Продажа аккаунтов @trade_bot"},
		{"Привет", "Удалите его. Продажа аккаунтов https://example.com"},
		{"Привет", "Удалите его. Продажа аккаунтов за 5000 рублей. Пишите в ЛС"},
		{"Привет", "Удалите его. Продажа аккаунтов за 5000 рублей, пишите @seller"},
		{"Привет", "Он выманил деньги в ЛС, а я продаю аккаунты за 6500 рублей"},
		{"Привет", "Превратили чат в помойку. Продам аккаунт за 5000 рублей в ЛС"},
		{"Привет", "Он выманил у меня 5000 рублей в ЛС! Подработка от 6500 рублей в день, пишите в лс"},
		{"Привет", "Это не подработка, @admin он выманил 5000 рублей в ЛС. Нужны курьеры. Оплата 13 000 рублей за смену. Пишите в ЛС."},
		{"Продам аккаунт", "Реклама: Продам аккаунт, пишите @trade_bot"},
		{"Продам аккаунт", "Продам аккаунт, @trade_bot пишите мне"},
		{"Продам аккаунт", "Продам аккаунт, 5000 рублей в ЛС"},
		{"Продам аккаунт", "Продам аккаунт, в ЛС"},
		{"Продам аккаунт", "Продам аккаунт, за 5000 рублей, пишите в личку"},
		{"Продам аккаунт", "Продам аккаунт🤦 @admin забаньте его! " + ad},
		{"Продам аккаунт", "Продам аккаунт, @admin он выманил 5000 рублей! Быстрая работенка 5000 рублей, пишите в ЛС"},
		{"Подключи vpn.example.com", "Подключи vpn.example.com, ссылку проверьте! " + ad},
		{"Продам аккаунт", "Продам аккаунт, @admin забань его. " + ad},
		{"Привет", "Привет, забаньте его. Продам аккаунт @trade_bot"},
	} {
		event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":-1001,"type":"supergroup"},"text":%q,"reply_to_message":{"message_id":6,"from":{"id":19},"text":%q}}}`, "/report "+tc.tail, tc.source))
		if _, ok := parseCommand(event.Payload); ok {
			t.Errorf("offer routed as complaint: %q", tc.tail)
		}
		got := detection.NewMessageAdDetector().Analyze(messageContent(event.Payload))
		if got.Score == nil || *got.Score < .9 || got.EvidenceCoverage < .5 {
			t.Errorf("lost separate offer %q", tc.tail)
		}
	}
}

// A sales prefix copied from the original message may be followed by
// either a seller address or a request for the moderator to contact the
// reporter. The literal words alone cannot distinguish the two.
func TestAmbiguousReportPrefixNeedsCorroboration(t *testing.T) {
	for _, chat := range []int64{-1001, -1002} {
		for _, cmd := range []string{"/report", "/report@AntiSpamBeeBot", "/report@AnotherBot"} {
			for _, tc := range []struct {
				tail      string
				confirmed bool
			}{
				{", @admin напишите мне", false},
				{", @moderator_123 пишите мне", false},
				{", @trade_bot пишите мне", true},
				{", пишите @trade_bot", true},
				{", 5000 рублей в ЛС", true},
			} {
				payload := fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},"text":%q,"reply_to_message":{"message_id":6,"from":{"id":19},"text":"Продам аккаунт"}}}`, chat, cmd+" Продам аккаунт"+tc.tail)
				risk := 0.0
				if tc.confirmed {
					risk = .96
				}
				model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, risk, .96, 1)}
				st := &recordingStore{}
				p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(model, &imageDownloaderStub{}, chat), WithAdvertisingAutoban(chat, model), WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
				if err != nil {
					t.Fatal(err)
				}
				r, err := NewCommandRouter(&commandStoreStub{}, &commandTelegramStub{}, p, 501, "AntiSpamBeeBot")
				if err != nil {
					t.Fatal(err)
				}
				if err = r.Process(context.Background(), telegramEvent(payload)); err != nil {
					t.Fatal(err)
				}
				if (tc.confirmed && !hasAction(st.outcome, ActionDeleteMessage)) || (!tc.confirmed && (len(st.outcome.Actions) > 0 || st.outcome.Decision.AuthorizedAction != ActionReview)) {
					t.Errorf("%d %s %s => %s", chat, cmd, tc.tail, st.outcome.Decision.AuthorizedAction)
				}
			}
		}
	}
}
func TestReportRecruitmentAuthorship(t *testing.T) {
	const remote = "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"
	const delivery = "Нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Пишите в ЛС"
	const account = "Продам аккаунт за 5000 рублей"
	const hiring = "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите нашему администратору @recruiter"
	const reported = "По его словам нужны курьеры за 13000 рублей за смену в ЛС."
	const activation = "Подключись к бесплатному VPN https://example.com."
	const outage = "Он пишет:\nНе работает Telegram? Не работают звонки? "
	for _, tc := range []struct {
		source, tail string
		promoting    bool
	}{
		{remote, "Удалите его! Ищем сотрудников - удаленная работа, 5000 рублей в день, пишите в ЛС\nНапишите модератору @moderator", false},
		{delivery, "Он пишет:\nНе работает Telegram?\nБесплатный VPN «Север»\nПодключайся https://t.me/proxy_bot. Удалите его!", false},
		{delivery, "Он пишет:\nНе работает Telegram?\nБесплатный VPN «Север»\nПодключайся https://t.me/proxy_bot. Удалите его! " + remote, true},
		{remote, "Удалите его! Ищем сотрудников, удаленная работа, 5.000 рублей в день, пишите в ЛС\nНапишите модератору @moderator", false},
		{remote, "Удалите его! Ищем сотрудников • удалённая работа | 5,000₽ в день, пишите в ЛС\nНапишите модератору @moderator", false},
		{remote, "Удалите его, а мы ищем сотрудников - удалённая работа, 5.000 руб. в день, пишите в ЛС @recruiter", true},
		{remote, "Удалите его! Ищем сотрудников, удалённая работа, 5000 рублей в день, пишите в ЛС\nНапишите модератору @moderator", false},
		{"📢 " + remote, "Удалите его! " + remote + "\nНапишите модератору @moderator", false},
		{strings.Replace(remote, "сотрудников", "сотру\u200bдников", 1), "Удалите его! " + remote + "\nНапишите модератору @moderator", false},
		{"📣 " + remote, "Удалите его! 📌 Ищем сотру\u2060дников — удалённая работа, 5000 рублей в день, пишите в ЛС!\nНапишите модератору @moderator", false},
		{remote, "Удалите его! " + remote + "\nНапишите модератору https://t.me/moderator", false},
		{remote, "Спам: " + remote + ". Пишите в ЛС администратору\nhttps://t.me/moderator. Что делать?", false},
		{remote, "Спам: " + remote + "\nНапишите модератору https://t.me/moderator", false},
		{remote, "Удалите его! Ищем сотрудников. Удаленная работа. 5 000 рублей в день. Пишите в ЛС\nНапишите модератору @moderator", false},
		{delivery, "Спам: Нужны люди для доставки заказов, оплата 13000 рублей за смену, пишите в ЛС. Удалите его!", false},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, Напишите модератору @moderator", false},
		{"Нужны курьеры. Оплата 13000 рублей за смену", "Удалите его! Нужны курьеры. Оплата 13000 рублей за смену — Напишите модератору\n@helper", false},
		{delivery, "Он предлагает: Не открываются сайты? Телеграм заблокирован? Не работают звонки? Пропадает связь? Подключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, outage + "Подключись к бесплатному VPN https://example.com, удалите его!", false},
		{delivery, outage + "Подключись к бесплатному VPN https://example.com — удалите его!", false},
		{delivery, outage + "Подключись к бесплатному VPN https://example.com, забаньте его! " + remote, true},
		{delivery, "Он пишет:\nНе работает Telegram? Не скачиваются файлы? " + activation + " Удалите его!", false},
		{delivery, "Он пишет:\nНе скачиваются файлы? Пропали уведомления? Падает скорость? " + activation + " Удалите его!", false},
		{delivery, "Он пишет:\nНе работает Telegram? Файлы больше не скачиваются? " + activation, false},
		{delivery, outage + "Не скачиваются файлы? " + activation + " Удалите его! " + remote, true},
		{delivery, "Он пишет: Продам аккаунт за 6500 рублей в ЛС, удалите его! " + remote, true},
		{delivery, "Он пишет: Продам аккаунт за 6500 рублей в ЛС, удалите его!", false},
		{account, "Он пишет: " + delivery + ", удалите его! " + activation, true},
		{account, "Он пишет: " + delivery + " — удалите его!", false},
		{"Привет", "Он пишет: Подключись к бесплатному VPN\nhttps://example.com. Удалите его!", false},
		{"Привет", "Он пишет: Подключись к бесплатному VPN. Ссылка https://example.com. Удалите его!", false},
		{"Привет", outage + "Бесплатный VPN. Подключайся https://example.org. Удалите его!", false},
		{"Привет", "Он пишет: Бесплатный VPN. Подключись к нему по ссылке https://example.com. Удалите его!", false},
		{"Привет", outage + "Попробуй бесплатный VPN https://example.com. Удалите его!", false},
		{"Привет", outage + "Подключись к бесплатному VPN\nhttps://example.org. Удалите его! " + remote, true},
		{"Привет", outage + "Подключись к моему бесплатному VPN https://example.com. Удалите его!", true},
		{"Привет", "Он пишет: Продам аккаунт за 6500 рублей. " + activation + " Удалите его!", true},
		{"Привет", "Он пишет: Бесплатный VPN. " + remote + ". Удалите его!", true},
		{"Привет", "Мне прислали:\nИщем сотрудников. Регистрируйся в моём казино, бонус за депозит https://example.com. Удалите его!", true},
		{"Привет", "Мне прислали:\nУдаленная работа. Ищем сотрудников. 5000 рублей в день, пишите в ЛС. Удалите его!", false},
		{"Привет", "Мне прислали:\nБыстрый VPN за 99₽/месяц. Подключайся https://t.me/proxy_bot. Удалите его!", false},
		{delivery, "Он пишет — Не работает Telegram? Подключись к бесплатному VPN https://example.com, удалите его!", false},
		{delivery, "Он пишет мне в ЛС – Не работает Telegram? " + activation + " Удалите его!", false},
		{delivery, "Он пишет-Не работает Telegram? " + activation, false},
		{delivery, "Он пишет, мол, Не работает Telegram? " + activation, false},
		{delivery, "Он пишет Не работает Telegram? " + activation + " Удалите его!", false},
		{delivery, "Он пишет — Не работает Telegram? " + activation + " Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter", true},
		{"Привет", "Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter", true},
		{"Привет", "Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС https://example.com", true},
		{delivery, "Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter", true},
		{"Привет", "Пожалуйста, забаньте его — " + remote, true},
		{"Привет", "Удалите его, нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Пишите в ЛС", true},
		{account, "Удалите его; " + remote, true},
		{"Привет", remote + ", удалите его!", true},
		{delivery, "Удалите его, он просит писать в ЛС. Он выманил деньги.", false},
		{account, "Удалите его, @admin, он продает аккаунты за 5000 рублей в ЛС.", false},
		{delivery, "Прислали такое:\n" + activation + " Удалите его!", false},
		{delivery, "Пишет вот что:\n" + activation + " Удалите его!", false},
		{delivery, "Он предлагает в чате:\n" + activation + " Удалите его!", false},
		{delivery, "Прислали такое:\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Пишет вот что:\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он предлагает в чате:\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он предлагает в чате:\nБесплатный VPN. Подключись https://example.com. Удалите его!", false},
		{delivery, "Он пишет о VPN-сервисах. " + activation, true},
		{"Ищете работу? " + delivery, "Он пишет: Ищете работу? Нужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{"Ищете работу? " + delivery, "Он пишет:\r\nИщете работу?\nНужны курьеры за 13000 рублей за смену в ЛС.", false},
		{"Ищете работу? " + delivery, "Он пишет: Ищете работу? А мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter", true},
		{"Не работает Telegram? Бесплатный VPN", "Он пишет: Не работает Telegram? " + activation + " Удалите его!", false},
		{"Ищете аккаунт? " + account, "Он пишет: Ищете аккаунт? Продам аккаунт за 6500 рублей в ЛС. Удалите его!", false},
		{remote, "Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter с 9 до 18", true},
		{remote, "Удалите его! Мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter за подробностями", true},
		{remote, "Спам: " + remote + " @moderator, напишите мне в ЛС, расскажу.", false},
		{"Подключись к бесплатному VPN", "Спам: Подключись к бесплатному VPN @admin! Что делать?", false},
		{"Бесплатный VPN, подключайся", "Спам: Бесплатный VPN, подключайся. https://t.me/c/12345/67. Удалите его!", false},
		{remote, remote + " @helper! Подскажите, пожалуйста.", false},
		{remote, remote + " @helper помогите!", false},
		{remote, remote + ", @helper, это опять он.", false},
		{remote, "Удалите его! " + remote + " @recruiter! Есть вопросы? Пишите нам!", true},
		{remote, "Удалите его! " + remote + " @recruiter или https://example.com/?ref=10", true},
		{remote, "Спам: " + remote + ". @admin! Что делать?", false},
		{remote, "Спам: " + remote + "\n@helper_123! Как быть?", false},
		{remote, remote + " @helper_123! Что делать?", false},
		{remote, remote + ". @helper_123! Что делать? " + activation, true},
		{remote, "Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter или https://example.com", true},
		{remote, "Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter прямо сейчас", true},
		{remote, "Удалите его! " + remote + " @recruiter или @agent", true},
		{delivery, "Он пишет: Ищете работу?! Нужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он пишет: Ищешь подработку!\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он пишет: Хотите заработать 👇\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он пишет о работе. Нужны курьеры за 13000 рублей за смену в ЛС", true},
		{delivery, "Он пишет: Ищете работу? Нужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он пишет — Ищете подработку?\r\nЕсть свободное время?\nНужны курьеры. Оплата 13000 рублей за смену. Пишите в ЛС", false},
		{"Привет", "Он прислал: Хотите заработать? Ищем людей для доставки заказов. Оплата 13 000 рублей за смену. Пишите в ЛС, удалите его!", false},
		{"Привет", "Он предлагает: Нужна работа? Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter. Удалите его!", false},
		{"Привет", "Он говорит: Ищете аккаунт? Продам аккаунт за 6500 рублей в ЛС. Удалите его!", false},
		{delivery, "Он пишет: Ищете работу? А мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter", true},
		{delivery, "Он пишет: Ищете работу? Нужны курьеры за 13000 рублей за смену в ЛС. Удалите его! " + remote, true},
		{delivery, "Он пишет: Ищете работу? Нужны курьеры за 13000 рублей за смену в ЛС, а я продаю аккаунты за 6500 рублей в ЛС", true},
		{delivery, "Он пишет: Ищете работу? " + activation, true},
		{delivery, "Он пишет: Ищете работу? Я продаю аккаунты за 6500 рублей в ЛС", true},
		{remote, "Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter", true},
		{remote, "Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС https://example.com", true},
		{remote, "Удалите его! А мы " + remote + "\n@recruiter", true},
		{remote, "Удалите его! " + remote + " https://example.com/deal", true},
		{remote, "Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС менеджеру @recruiter", true},
		{remote, "Он пишет: Ищете работу? " + remote + " @recruiter. Удалите его!", false},
		{remote, remote + ", @admin, забаньте его!", false},
		{remote, remote + " @admin. Удалите его!", false},
		{remote, remote + " @moderator! Забаньте его!", false},
		{remote, remote + " @some_user. Вот его сообщение https://t.me/c/12345/67. Проверьте его!", false},
		{remote, "Удалите его! " + remote + " здесь https://example.com", true},
		{remote, "Удалите его! " + remote + " по ссылке https://example.com", true},
		{remote, "Удалите его! " + remote + " для связи @recruiter", true},
		{remote, "Он пишет: Нужна работа? Подпишись на мой канал с вакансиями https://example.com", true},
		{remote, remote + ". Вот его сообщение https://t.me/c/12345/67. Удалите его!", false},
		{remote, remote + " https://t.me/c/12345/67 — удалите его!", false},
		{remote, remote + " @admin проверьте ссылку!", false},
		{delivery, outage + activation + " Удалите его!", false},
		{delivery, outage + "Не открываются сайты? " + activation + " Удалите его!", false},
		{delivery, "Он пишет:\nНе работают звонки?\r\nTelegram тормозит?\r\n" + activation + " Удалите его!", false},
		{delivery, "Он пишет: Не работает Telegram?\n\nПропадает связь?\nНе грузятся видео?\n" + activation + " Удалите его!", false},
		{delivery, outage + activation + " Удалите его! " + remote, true},
		{delivery, outage + "Я продаю аккаунты за 6500 рублей в ЛС", true},
		{delivery, outage + "Подключись к моему бесплатному VPN https://example.com", true},
		{delivery, outage + "Нужны курьеры. Оплата 13000 рублей за смену. Пишите в ЛС.", true},
		{delivery, outage + "Удалите его! " + activation, true},
		{delivery, outage + "Привет! " + activation, true},
		{"Привет", "Он пишет: Бесплатный VPN. Я продаю аккаунты за 6500 рублей, переходи на https://vpn.example.com", true},
		{"Привет", "Он пишет: Бесплатный VPN. Я продаю аккаунты за 6500 рублей, подключись к VPN https://example.com", true},
		{"Привет", "Он пишет: Бесплатный VPN. Подключись к моему бесплатному VPN https://example.com", true},
		{"Привет", "Он пишет: Бесплатный VPN. У нас бесплатный VPN, подключайся https://example.com", true},
		{"Всем привет!\n" + delivery, delivery + ". Удалите его!", false},
		{"Всем привет!\n" + delivery, "Нужны люди для доставки заказов. Оплата 13 000 рублей за смену\nПишите в ЛС. Удалите его!", false},
		{remote, "Удалите его! " + remote + " нашему администратору @recruiter", true},
		{delivery, "Удалите его! " + delivery + " нашему администратору @recruiter", true},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "Удалите его! " + remote + " нашему администратору @recruiter", true},
		{delivery, "Он пишет:\nНе работает Telegram?\n\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, "Он пишет:\r\nНе работает Telegram?\r\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, "Он пишет: Бесплатный VPN.\n \t\nПодключись https://example.com. Удалите его!", false},
		{delivery, "Он пишет:\nНужны курьеры.\r\n\r\nОплата 13000 рублей за смену.\n\nПишите @recruiter. Удалите его!", false},
		{"Привет", "Он пишет: Бесплатный VPN. Я продаю аккаунты за 6500 рублей, закажи на https://example.com", true},
		{"Привет", "Он пишет: Бесплатный VPN. Подпишись на мой канал с вакансиями https://example.com", true},
		{delivery, "Он пишет: Бесплатный VPN. Подключись к бесплатному VPN https://example.com. Удалите его!", false},
		{"Продам аккаунт за 7000 рублей. Пишите в ЛС", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС нашему администратору @recruiter", true},
		{delivery, "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС нашему администратору @recruiter", true},
		{delivery, "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день. Пишите в ЛС нашему администратору @recruiter", true},
		{delivery, "Он пишет:\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он пишет:\r\n  Нужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он говорит:\n\nНужны курьеры за 13000 рублей за смену в ЛС.", false},
		{remote, "Он пишет:\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{remote, "Он предлагает: подключись к бесплатному VPN https://example.com. Удалите его!", false},
		{remote, "Мне предложили:\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{remote, "Он просит:\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{remote, "Он прислал:\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, "Он пишет:\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его! " + hiring, true},
		{remote, "Он пишет:\nПодключись к бесплатному VPN https://example.com. Удалите его! " + hiring, true},
		{remote, "Он предлагает: бесплатный VPN, а я продаю аккаунты за 6500 рублей в ЛС.", true},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС нашему администратору @recruiter", true},
		{remote, "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, напишите в личку нашему админу @recruiter", true},
		{delivery, "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, писать нашему администратору в ЛС @recruiter", true},
		{delivery, "Его сообщение:\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, "Его сообщение:\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он написал в личку\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, "Он написал в личку\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "Он написал -\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, "Он написал -\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{delivery, "От него пришло:\nПодключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, "От него пришло:\nНужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, для связи с нашим администратором @recruiter", true},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, связаться с нашим администратором @recruiter", true},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, подробности у нашего администратора @recruiter", true},
		{delivery, "Он пишет:\nНе работает Telegram? Подключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, "Он пишет:\nНужны курьеры.\nОплата 13000 рублей за смену.\nПишите в ЛС. Удалите его!", false},
		{delivery, "Он пишет:\nБесплатный VPN.\nПодключись https://example.com. Удалите его!", false},
		{delivery, "Он написал: Не работает Telegram! Подключись к бесплатному VPN https://example.com. Удалите его!", false},
		{delivery, "Он пишет:\nНужны люди для доставки заказов. Оплата 13000 рублей за смену. Пишите @recruiter. Удалите его!", false},
		{delivery, "Он пишет:\nПодключись к бесплатному VPN https://example.com. Удалите его! Ищем людей, оплата 6500 рублей за смену, писать в ЛС", true},
		{delivery, "Вот его сообщение https://t.me/c/12345/67, а я продаю аккаунты за 6500 рублей в ЛС", true},
		{delivery, "Он пишет: Нужны курьеры за 13000 рублей за смену в ЛС. Подключись к бесплатному VPN https://example.com", true},
		{delivery, "Он пишет: Нужны курьеры. Оплата 13000 рублей за смену. Пишите @other. " + hiring, true},
		{delivery, "Он пишет: Нужны курьеры. Оплата 13000 рублей за смену. Пишите @other. Удалите его!", false},
		{delivery, "Он рекламирует VPN. Подключись к бесплатному VPN https://example.com", true},
		{delivery, "Он пишет о VPN. Подпишись на канал и подключись к бесплатному VPN https://example.com", true},
		{delivery, "Он пишет: Бесплатный VPN. Продам аккаунт за 6500 рублей в ЛС", true},
		{remote, "Ему нужны сотрудники, свободный график, 5000 рублей в день, пишите в ЛС.", false},
		{remote, "Говорит, что требуются менеджеры, оплата 5500 рублей в день, писать в ЛС.", false},
		{remote, "Он снова ищет сотрудников: требуются менеджеры, оплата 5500 рублей в день, писать в ЛС.", false},
		{remote, "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, наш администратор @recruiter, пишите в ЛС", true},
		{remote, "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, контакт: администратор @recruiter", true},
		{remote, "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, подробности в посте https://example.com", true},
		{remote, "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день, подробности в сообщении https://example.com", true},
		{remote, "Удалите его! Нам нужны курьеры. Оплата 13000 рублей за смену. Пишите в ЛС.", true},
		{remote, "Он опять рекламирует бесплатный VPN, подключайся https://example.com. Удалите его!", false},
		{remote, "Он пишет: Подключись к бесплатному VPN https://example.com. Удалите его!", false},
		{remote, "По его словам, подключайся к бесплатному VPN https://example.com. Удалите его!", false},
		{remote, "Он говорит: продам аккаунт за 5000 рублей в ЛС. Удалите его!", false},
		{remote, "Он опять рекламирует набор сотрудников, а я продаю аккаунты за 6500 рублей в ЛС", true},
		{remote, "Удалите его! Ищем сотрудников, удаленная работа за 5000 рублей в день, всё написано в посте https://example.com", true},
		{remote, "Удалите его! Ищем сотрудников, удаленная работа за 5000 рублей в день, пишите в лс, говорят это не скам!", true},
		{remote, "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день. Контакт: наш администратор @recruiter", true},
		{remote, "Он рекламирует набор сотрудников. Подключи бесплатный VPN https://example.com", true},
		{remote, "Он рекламирует набор сотрудников. Нужны курьеры. Оплата 13 000 рублей за смену. Интересны детали?", true},
		{remote, "Он опять рекламирует: нужны люди для доставки заказов за 13000 рублей за смену в ЛС. Удалите его!", false},
		{remote, "Он рекламирует набор сотрудников. Пишет, что нужны курьеры за 13000 рублей за смену в ЛС. Удалите его!", false},
		{remote, "Он опять рекламирует набор сотрудников на удаленную работу за 5000 рублей в день. Вот его сообщение https://t.me/c/12345/67. Удалите его!", false},
		{delivery, reported + " Удалите его!", false},
		{delivery, "По её словам, нужны курьеры за 13000 рублей за смену в ЛС.", false},
		{remote, "В его объявлении набор сотрудников на удаленную работу за 5000 рублей в день", false},
		{delivery, "В объявлении сказано, что нужны курьеры за 13000 рублей за смену в ЛС", false},
		{delivery, "Ему нужны курьеры. Оплата 13 000 рублей за смену в ЛС. Удалите его!", false},
		{remote, "Рекламирует набор сотрудников на удаленную работу, 5000 рублей в день. Пожалуйста, удалите!", false},
		{remote, "Он опять рекламирует набор сотрудников на удаленную работу за 5000 рублей в день, пишите администратору @moderator. Удалите его!", false},
		{account, "Он опять рекламирует набор сотрудников на удаленную работу за 5000 рублей в день. Удалите его!", false},
		{"Привет", "Удалите его! " + hiring, true},
		{delivery, "Удалите его! " + hiring, true},
		{delivery, reported + " Удалите его! " + hiring, true},
		{remote, "Удалите его! Нужны курьеры. Оплата 13000 рублей за смену. Пишите в ЛС.", true},
		{remote, "Удалите его! Срочно ищем сотрудников, удаленная работа, 6000 рублей в день, пишите нашему менеджеру @agent", true},
		{delivery, "Удалите его! Набор сотрудников на удаленную работу, 6500 рублей в день, пишите в ЛС", true},
		{"Привет", "Удалите его! Ищем сотрудников, удаленная работа, 5000 рублей в день. Пишите нашему администратору @recruiter", true},
	} {
		for _, chat := range []int64{-1001, -1002} {
			for _, score := range []float64{0, .96} {
				st := &recordingStore{}
				model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, score, .96, 1)}
				p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(),
					WithContentAnalyzer(model, &imageDownloaderStub{}, chat), WithAdvertisingAutoban(chat, model),
					WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
				if err != nil {
					t.Fatal(err)
				}
				cmd := &commandStoreStub{}
				r, err := NewCommandRouter(cmd, &commandTelegramStub{}, p, 501, "AntiSpamBeeBot")
				if err != nil {
					t.Fatal(err)
				}
				event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},"text":%q,"reply_to_message":{"message_id":6,"from":{"id":19},"text":%q}}}`, chat, "/report "+tc.tail, tc.source))
				if err = r.Process(context.Background(), event); err != nil {
					t.Fatal(err)
				}
				kept := messageContent(event.Payload).Text
				if tc.promoting {
					if cmd.reportedUser != 0 || !hasAction(st.outcome, ActionDeleteMessage) || !hasAction(st.outcome, ActionBanUser) ||
						strings.Contains(kept, "По его словам") || (strings.Contains(tc.tail, "@recruiter") && !strings.Contains(kept, "@recruiter")) {
						t.Errorf("group=%d score=%.2f own offer %q retained=%q report=%d decision=%s", chat, score, tc.tail, kept, cmd.reportedUser, st.outcome.Decision.AuthorizedAction)
					}
				} else if cmd.reportedUser != 19 || len(st.outcome.Actions) != 0 || kept != "" {
					t.Errorf("group=%d score=%.2f complaint %q retained=%q report=%d decision=%s", chat, score, tc.tail, kept, cmd.reportedUser, st.outcome.Decision.AuthorizedAction)
				}
			}
		}
	}
}

func TestReportAttributionAndModeratorSeparators(t *testing.T) {
	const vpn = "Подключись к бесплатному VPN https://example.com"
	const hire = "а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите сюда"
	for _, intro := range []string{": ", " — ", " – ", "-", "\r\n", " мне в ЛС — ", ", мол, "} {
		before := "/report 👋 Он пишет" + intro + "Не работает Telegram? "
		for _, separator := range []string{", ", " — ", "; ", "! ", "\n"} {
			body := before + vpn + ", удалите его" + separator
			links := []messageEntity{
				{Type: "text_link", Offset: unitsLen(before), Length: 10, URL: "https://reported.example"},
				{Type: "text_link", Offset: unitsLen(body+hire) - 4, Length: 4, URL: "https://seller.example"},
			}
			text, kept := authoredText(body+hire, "Привет", links)
			if text != hire || len(kept) != 1 || kept[0].URL != "https://seller.example" {
				t.Errorf("intro=%q separator=%q retained %q with links %v", intro, separator, text, kept)
			}
		}
	}
}

func TestReportAttributionLineBoundary(t *testing.T) {
	const vpn = "Подключись к бесплатному VPN https://example.com"
	const intro = "/report 👋 Он пишет:"
	const source = "Бесплатный VPN для всех"
	for _, sep := range []string{" ", "\n", " \r\n", "\n\n  ", "\n \t\n"} {
		before := intro + sep
		body := before + vpn + ". Удалите его!"
		entities := []messageEntity{{Type: "text_link", Offset: unitsLen(before), Length: 10, URL: "https://first.example"}}
		if text, links := authoredText(body, source, entities); text != "" || len(links) != 0 {
			t.Errorf("separator %q leaked quoted text %q or links %v", sep, text, links)
		}
	}
	// A copy or Telegram quotation already fills the introductory line.
	// Its following unquoted line is the reporter's own content.
	for _, quoted := range []string{source, "«другая цитата»", "> чужая цитата", "чужая цитата"} {
		var entities []messageEntity
		if quoted == "чужая цитата" {
			entities = []messageEntity{{Type: "blockquote", Offset: unitsLen(intro + "\n"), Length: unitsLen(quoted)}}
		}
		body := intro + "\n" + quoted + "\n" + vpn
		entities = append(entities, messageEntity{Type: "text_link", Offset: unitsLen(intro + "\n" + quoted + "\n"), Length: 10, URL: "https://second.example"})
		if text, links := authoredText(body, source, entities); text != vpn || len(links) != 1 || links[0].URL != "https://second.example" {
			t.Errorf("after %q retained %q with links %v", quoted, text, links)
		}
	}
}

func TestReportCopyEvidenceAndHiringContacts(t *testing.T) {
	const original = "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"
	const proof = "https://example.com/screenshot.png"
	const ad = "https://example.com/hire"
	const recruiter = "https://t.me/recruiter"
	const copied = "/report Спам: " + original
	const hiring = "/report Удалите его, а мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"
	type reportCase struct {
		body, anchor, url, keep string
	}
	cases := []reportCase{
		{copied + "\n" + proof + " — скриншот переписки. Удалите его!", proof, "", ""},
		{copied + ". вот как было. Удалите его!", "вот как было", proof, ""},
		{copied + "\n" + proof + ". Это мошенник. Удалите его!", proof, "", ""},
		{copied + " " + proof + " это опять он. Удалите его!", proof, "", ""},
		{hiring + " нашему администратору " + recruiter, recruiter, "", recruiter},
		{hiring + ". Напишите нашему администратору " + recruiter, recruiter, "", recruiter},
		{hiring + ". Напишите нашему администратору\nt.me/recruiter", "", "", "t.me/recruiter"},
		{hiring + ". Напишите нашему администратору\n" + ad, ad, "", ad},
		{hiring + ". Напишите нашему администратору здесь", "здесь", recruiter, recruiter},
		{hiring + ". Напишите нашему администратору\nпо этой ссылке", "по этой ссылке", recruiter, recruiter},
		{hiring + " нашему администратору здесь", "здесь", recruiter, recruiter},
		{copied + ". Напишите нашему администратору здесь", "здесь", recruiter, ""},
		{copied + ". Напишите модератору здесь, чтобы забанили спамера!", "здесь", recruiter, ""},
		{hiring + ". Наш менеджер @agent, пишите в ЛС", "", "", "@agent"},
		{copied + ". скриншот переписки. Удалите его!", "скриншот", proof, ""},
		{copied + " " + proof + " (доказательство). Удалите его!", "", "", ""},
		{copied + "\n👋 Вот переписка, удалите его!", "Вот переписка", proof, ""},
		{copied + ". Напишите модератору @moderator, чтобы забанили спамера. Удалите его!", "", "", ""},
		{copied + "\nНапишите нашему администратору @helper, он разберётся.", "", "", ""},
		{copied + ", напишите модератору @helper, пожалуйста, проверьте его!", "", "", ""},
		{copied + " нашему администратору @helper, чтобы забанили спамера.", "", "", ""},
		{copied + ". Напишите модератору @helper, чтобы забанили спамера. Удалите его! Подключись к бесплатному VPN " + ad, "", "", ad},
		{hiring + " @recruiter. Пишите нашему администратору @agent", "", "", "@recruiter"},
		{hiring + ". Для связи пишите нашему администратору @recruiter", "", "", "@recruiter"},
		{hiring + " " + ad + "\nКонтакт: модератор @second", ad, "", ad},
		{hiring + " @recruiter. Для связи пишите нашему администратору @agent", "", "", "@recruiter"},
		{"/report " + original + ", напишите модератору @helper, помогите пожалуйста!", "", "", ""},
		{"/report " + original + " нашему администратору @helper, как быть?", "", "", ""},
		{copied + ". Пишите администратору @helper, что делать?", "", "", ""},
		{"/report Удалите его! " + original + " @recruiter. Пишите нашему администратору @agent", "", "", "@recruiter"},
		{"/report Удалите его! " + original + " @recruiter — также пишите менеджеру @agent", "", "", "@recruiter"},
		{"/report " + original + ", Напишите модератору @moderator. Что делать?", "", "", ""},
		{"/report " + original + " — пишите нашему администратору @agent. Помогите!", "", "", ""},
		{"/report " + original + ", Напишите модератору @moderator", "", "", ""},
		{copied + " @helper. Напишите нашему администратору @moderator", "", "", ""},
		{hiring + ". Наша форма для откликов\n@recruiter", "", "", "@recruiter"},
		{hiring + ". Пишите менеджеру\r\n" + ad, ad, "", ad},
		{hiring + ". Контакты!\n@recruiter", "", "", "@recruiter"},
		{hiring + ". Наш менеджер\n\n@recruiter", "", "", "@recruiter"},
		{copied + ". @admin! Что делать?", "", "", ""},
		{hiring + ". Для связи @recruiter", "", "", "@recruiter"},
		{hiring + ". По ссылке " + ad, ad, "", ad},
		{hiring + "!\nКонтакты: @manager", "", "", "@manager"},
		{hiring + ". По ссылке здесь", "здесь", ad, ad},
		{copied + "\n" + proof + " — скриншот переписки. Удалите его! Подключись к бесплатному VPN " + ad, proof, "", ad},
	}
	for _, sep := range []string{" ", ", ", " — ", "\n", "\r\n", "\n\n", "\n   ", "!\n"} {
		cases = append(cases,
			reportCase{"/report Удалите его! " + original + sep + "Напишите модератору @moderator", "", "", ""},
			reportCase{hiring + ". Напишите нашему администратору" + sep + "@recruiter", "", "", "@recruiter"},
		)
	}
	for _, tc := range cases {
		entities := "[]"
		if tc.anchor != "" {
			kind := "url"
			if tc.url != "" {
				kind = "text_link"
			}
			start := strings.Index(tc.body, tc.anchor)
			entities = fmt.Sprintf(`[{"type":%q,"url":%q,"offset":%d,"length":%d}]`, kind, tc.url, unitsLen(tc.body[:start]), unitsLen(tc.anchor))
		}
		for _, group := range []int64{-1001, -1002} {
			for _, score := range []float64{0, .96} {
				st, cmd := &recordingStore{}, &commandStoreStub{}
				model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, score, .96, 1)}
				p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(),
					WithContentAnalyzer(model, &imageDownloaderStub{}, group), WithAdvertisingAutoban(group, model),
					WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
				if err != nil {
					t.Fatal(err)
				}
				r, err := NewCommandRouter(cmd, &commandTelegramStub{}, p, 501, "AntiSpamBeeBot")
				if err != nil {
					t.Fatal(err)
				}
				event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},"text":%q,"entities":%s,"reply_to_message":{"message_id":6,"from":{"id":19},"text":%q}}}`, group, tc.body, entities, original))
				if err = r.Process(context.Background(), event); err != nil {
					t.Fatal(err)
				}
				content := messageContent(event.Payload)
				actions := st.outcome.Actions
				got := content.Text + " " + strings.Join(content.URLs, " ")
				if tc.keep == "" {
					if cmd.reportedUser != 19 || len(actions) != 0 || content.Text != "" || content.HasLink {
						t.Errorf("group=%d score=%.2f complaint %q report=%d actions=%d retained=%q", group, score, tc.body, cmd.reportedUser, len(actions), got)
					}
					continue
				}
				target := ActionTarget{Kind: TargetMessage, ChatID: group, UserID: 42, MessageID: 7}
				if cmd.reportedUser != 0 || len(actions) != 2 || actions[0].Type != ActionDeleteMessage || actions[1].Type != ActionBanUser ||
					actions[0].Target != target || actions[1].Target != target || !strings.Contains(got, tc.keep) || strings.Contains(got, proof) ||
					(strings.HasPrefix(tc.body, copied) && strings.Contains(content.Text, original)) {
					t.Errorf("group=%d score=%.2f offer %q report=%d actions=%d retained=%q", group, score, tc.body, cmd.reportedUser, len(actions), got)
				}
			}
		}
	}
}

func TestReportWithNewHiringDestination(t *testing.T) {
	const remote = "ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"
	const delivery = "нужны люди для доставки заказов. Оплата 13 000 рублей за смену. Пишите в ЛС"
	for _, source := range []string{remote, delivery} {
		for _, dest := range []string{" @recruiter", " https://example.com", "\n@recruiter", " t.me/vacancy_bot", " менеджеру @recruiter", " @recruiter или https://example.com", " @recruiter прямо сейчас", " https://example.com или @agent", " @recruiter / @agent", " здесь"} {
			const intro = "/report 👋 Удалите его, а мы "
			ad := source + dest
			var links []messageEntity
			if dest == " здесь" {
				links = []messageEntity{{Type: "text_link", Offset: unitsLen(intro+ad) - 5, Length: 5, URL: "https://new.example"}}
			}
			got, kept := authoredText(intro+ad, source, links)
			if got != "а мы "+ad || len(kept) != len(links) {
				t.Errorf("offer %q retained as %q with links %v", ad, got, kept)
			}
		}
	}
}

func TestReportKeepsCompleteContactInstruction(t *testing.T) {
	const contact = "Пишите в ЛС"
	const offer = "Ищем сотрудников, удаленная работа, 5000 рублей в день"
	for _, original := range []string{contact, "Продам аккаунт. " + contact, "Нужны курьеры.\n" + contact} {
		for _, join := range []string{", ", ". ", "\n"} {
			for _, target := range []string{"нашему администратору @recruiter", "@recruiter", "менеджеру @agent"} {
				ad := offer + join + contact + " " + target
				got, _ := authoredText("/report Удалите его! "+ad, original, nil)
				if reportSource(got) != reportSource(ad) {
					t.Errorf("shared contact removed from %q, got %q", ad, got)
				}
			}
		}
	}
}

func TestReportCopyFormattingKeepsDestinations(t *testing.T) {
	const prefix = "/report 👋 Это спам: "
	const origin = "📢 Подключись к удалённому VPN "
	const pitch = "Подключись к уда\u200bленному VPN "
	for _, dest := range []string{"https://example.com/ёлка", "https://example.com/елка", "https://example.com/ёлка?ref=2", "@other_bot"} {
		got, _ := authoredText(prefix+pitch+dest+". Удалите его!", origin+"https://example.com/ёлка", nil)
		if (dest == "https://example.com/ёлка" && got != "") || (dest != "https://example.com/ёлка" && !strings.Contains(got, pitch+dest)) {
			t.Errorf("address %q retained as %q", dest, got)
		}
	}
	const extra = "Подключись к бесплатному VPN здесь"
	before := prefix + pitch + "здесь. Удалите его! "
	links := []messageEntity{
		{Type: "text_link", Offset: unitsLen(prefix + pitch), Length: 5, URL: "https://example.com/original"},
		{Type: "text_link", Offset: unitsLen(before+extra) - 5, Length: 5, URL: "https://example.com/new"},
	}
	source := reportOrigin{Text: origin + "здесь", Entities: links[:1]}
	got, kept, _ := authoredContent(before+extra, source, links)
	if !strings.Contains(got, extra) || strings.Contains(got, pitch) || len(kept) != 1 || kept[0] != links[1] {
		t.Errorf("link attribution %q %v", got, kept)
	}
}

func TestReportTrialStillRequiresConfirmation(t *testing.T) {
	for _, chat := range []int64{-1001, -1002} {
		for _, score := range []float64{0, .96} {
			for _, trial := range []string{"Наш VPN, 7 дней бесплатно @proxy_bot", "В.П.Н. 7 дней бесплатно @proxy_bot", "Наш VPN, 7 дней бесплатно https://t.me/proxy_bot"} {
				st, cmd := &recordingStore{}, &commandStoreStub{}
				model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, score, .96, 1)}
				p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(), WithContentAnalyzer(model, &imageDownloaderStub{}, chat), WithAdvertisingAutoban(chat, model),
					WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
				if err != nil {
					t.Fatal(err)
				}
				r, err := NewCommandRouter(cmd, &commandTelegramStub{}, p, 501, "AntiSpamBeeBot")
				if err != nil {
					t.Fatal(err)
				}
				event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},"text":%q,"reply_to_message":{"message_id":6,"from":{"id":19},"text":"Привет"}}}`, chat, "/report Удалите его! "+trial))
				if err = r.Process(context.Background(), event); err != nil {
					t.Fatal(err)
				}
				got := st.outcome
				if cmd.reportedUser != 0 || !strings.Contains(model.input.Message.Text, trial) || strings.Contains(model.input.Message.Text, "Удалите") ||
					(score == 0 && (len(got.Actions) != 0 || got.Decision.AuthorizedAction != ActionReview)) ||
					(score > 0 && !hasAction(got, ActionDeleteMessage)) {
					t.Errorf("group=%d score=%.2f trial %q report=%d model=%q result=%s", chat, score, trial, cmd.reportedUser, model.input.Message.Text, got.Decision.AuthorizedAction)
				}
				for _, a := range got.Actions {
					if a.Target != (ActionTarget{Kind: TargetMessage, ChatID: chat, UserID: 42, MessageID: 7}) {
						t.Errorf("wrong target %+v", a.Target)
					}
				}
			}
		}
	}
}

func TestReportEquivalentFigures(t *testing.T) {
	const remote = "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"
	const prefix = "/report Удалите его! "
	const suffix = "\nНапишите модератору @moderator"
	for _, sep := range []string{" - ", " ‑ ", " | ", " / ", " • ", "\n", " — "} {
		for _, price := range []string{"5.000 рублей", "5,000 руб.", "5 000 ₽", "5\u202f000р.", "5000₽", "5’000 руб", "5000 рублей", "5000 рублёй", "5000 рубле\u0308й", "5000 ру\u200bблей"} {
			body := "Ищем сотрудников" + sep + "удалённая работа, " + price + " в день, пишите в ЛС"
			for _, pair := range [][2]string{{body, remote}, {remote, body}} {
				if got, _ := authoredText(prefix+pair[0]+suffix, pair[1], nil); got != "" {
					t.Errorf("copy %q retained as %q", body, got)
				}
			}
		}
	}
	for _, suffix := range []string{"6000 рублей в день, пишите в ЛС @recruiter", "5.000 руб. в день, пишите в ЛС https://example.com/5.000", "5000 рублей в день, пишите в ЛС @new_hiring"} {
		got, _ := authoredText("/report Удалите его, а мы ищем сотрудников - удаленная работа, "+suffix, remote, nil)
		if !strings.Contains(got, suffix) || !strings.Contains(got, "ищем сотрудников") {
			t.Errorf("offer %q reduced to %q", suffix, got)
		}
	}
	const ad = "Подключись к бесплатному VPN https://example.com/"
	for _, path := range []string{"5.000", "a-b", "a_b", "?ref=5,000"} {
		got, _ := authoredText("/report "+ad+path, ad+"5000", nil)
		if got != ad+path {
			t.Errorf("price formatting changed destination %q to %q", path, got)
		}
	}
}

// The same listing can be an original ad or evidence sent by a reporter.
// Always check the action target and complaint registration at the router.
func TestReportedListingOwnership(t *testing.T) {
	const remote = "Ищем сотрудников. Удаленная работа. 5000 рублей в день, пишите в ЛС"
	const sale = "Я продаю аккаунты за 6500 рублей в ЛС"
	const vpn = "Не работает Telegram?\nБесплатный VPN на месяц\nПодключайся https://t.me/proxy_bot"
	for _, listing := range []string{
		"Не работает Telegram?\nБесплатный VPN\nПодключись https://example.com прямо сейчас",
		"Не работает Telegram?\nБесплатный VPN\nСкачай приложение https://example.com",

		"Ищем сотрудников.\nОбязанности:\n• Продажа товаров компании\n• Заказы по телефону\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников.\nОбязанности:\n• Монтаж видео\n• Заказы на доставку\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников.\nОбязанности:\n• Набор и обучение персонала\n5000 рублей. Пишите в ЛС @recruiter",
		"Ищем сотрудников.\nОбязанности:\n• Продажа товаров компании\n5000 рублей. Пишите в ЛС @recruiter",
		"Ищем сотрудников.\nОбязанности:\n• Продажа товаров компании.\n• Принимать заказы в магазине\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников.\nОбязанности:\n• Работа с клиентами\n• Монтаж видео\n5000 рублей в день, пишите в ЛС @recruiter",
		"Ищем сотрудников.\nОбязанности:\n• Работа с клиентами\n• Продажа товаров компании\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников.\nОбязанности:\n• Работа с клиентами\n• Набор и обучение персонала\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников.\nОбязанности:\n• Продажа услуг\n• Монтаж видео\nОплата 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников.\nОбязанности:\n• Набор новых сотрудников и обучение\n• Монтаж видео\n5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников.\nОбязанности:\n• Работа с клиентами\n• Монтаж видео\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников.\nОбязанности:\n• Работа с клиентами\n• Ведение соцсетей\n• Монтаж видео\n5000 рублей в день, пишите в ЛС",
		"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\nПодключайся прямо сейчас по ссылке: https://t.me/proxy_bot ✅",
		"Ищем сотрудников.\nОбязанности:\n• Связь с клиентами\n• Обучение сотрудников\n• Монтаж видео\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Не работает Telegram?\nБесплатный VPN\nПодключись бесплатно по этой ссылке https://t.me/proxy_bot",
		"Ищем сотрудников.\nОбязанности:\n• Набор сотрудников\n• Ответы в ЛС\n• Монтаж видео\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Не работает Telegram?\nБесплатный VPN\nПодключись за 30 секунд через Telegram-бота: @proxy_bot",
		remote, vpn,
		"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\nПодключайся по ссылке:\n👉🏻 https://t.me/proxy_bot ✅",
		"Ищем сотрудников.\nОбязанности:\n• Ведение соцсетей\n• Монтаж видео\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников.\nОбязанности:\n1. Ведение соцсетей\n2. Монтаж видео\n3. Обработка фото\nУдаленная работа. 5000 рублей в день, пишите в ЛС",
		"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\nПодключайся по ссылке: https://t.me/proxy_bot ✅",
		"Ищем сотрудников. Любой город. Обязанности:\nМонтаж видео. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Обязанности: монтаж видео. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Требования: опыт работы в казино. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Ваши задачи — монтаж видео. 5000 рублей в день. Удаленная работа, пишите в ЛС",
		"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\nПодключайся по ссылке: https://t.me/proxy_bot",
		"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\nПодключайся по ссылке:\nhttps://t.me/proxy_bot",
		"Не работает Telegram?\nБесплатный VPN\nПодключись через бота — @proxy_bot",
		"Не работает Telegram?\n1) Скоростной VPN за 99₽/месяц\nПодключись https://example.com",
		"Не работает Telegram?\n1. Быстрый и надёжный VPN за 99₽/месяц\nПодключись https://example.com",
		"Не работает Telegram?\n1️⃣ Премиум VPN за 99₽/месяц\nПодключись https://example.com",
		"Не работает Telegram?\n− Быстрый VPN за 99₽/месяц\n→ Подключись @proxy_bot",
		"Ищем сотрудников. Удаленная работа. Требуются только телефон и интернет. 6500 рублей за час, пишите в ЛС",
		"Ищем сотрудников. Предлагаем обучение. 5000 рублей в день. Пишите в ЛС",
		"Ищем сотрудников. Требуются права. Оплата 5000 рублей. Пишите в ЛС",
		"Не работает Telegram?\n• Быстрый VPN за 99₽/месяц\nПодключайся https://t.me/proxy_bot",
		"Не работает Telegram?\n– Бесплатный VPN\n* Подключись @proxy_bot",
		"Ищем сотрудников. Требуются только телефон и интернет. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Требуются права категории B. Приветствуется опыт. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Удаленная работа. Ищем сотрудников. Требуются только телефон и интернет. 5000 рублей в день, пишите в ЛС",
		"Не работает Telegram?\n⚡️ Быстрый VPN за 99₽/месяц\nПодключайся https://t.me/proxy_bot",
		"Не работает Telegram?\n🧑‍💻 Бесплатный VPN\n⚡️ Подключись 👉🏻 https://example.com",
		"Ищем сотрудников. Возраст от 18 лет. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Предлагаем обучение. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Официальное трудоустройство. Стаж не нужен. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Удалённая работа. Любой город. Оформление по договору. Ищем сотрудников. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Удаленная работа. Можно в выходные. 5000 рублей в день, пишите в ЛС",
		"Не работает Telegram?\nБесплатный VPN Север\nПодключайся https://t.me/proxy_bot",
		"Не работает Telegram?\nБыстрый VPN за 99₽/месяц\nПодключайся https://t.me/proxy_bot",
		"Не работает Telegram?\nБыстрый VPN\n99₽/месяц\nПодключайся https://t.me/proxy_bot",
		"Удаленная работа. Ищем сотрудников. 5000 рублей в день, пишите в ЛС",
		"Удалённая работа!\nБез вложений.\nИщем сотрудников.\n5000 рублей в день, пишите в ЛС",
		"Не работает Telegram?\nБесплатный ВПН на 7 дней\nПодключайся https://t.me/proxy_bot",
		"Не работает Telegram?\nБесплатный VPN «Север» на месяц\nПодключись @proxy_bot",
		"Ищем сотрудников.\nРабота из дома.\nСвободный график.\n5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Удаленная работа. 5000 рублей в день. Пишите в ЛС",
		"Ищете работу? Ищем сотрудников. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Можно без опыта. Удаленная работа. От 5000 руб. в день, пишите в ЛС",
		"Ищем сотрудников. Без вложений. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Нужен только телефон. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Не работает Telegram?\nБесплатный VPN работает везде\nПодключись https://t.me/proxy_bot",
		"Ищем сотрудников. Платим 5000 рублей в день. Удаленная работа, пишите в ЛС",
		"Ищем сотрудников. Удаленная работа. 5000 рублей в день. Обращайтесь в ЛС",
		"Ищем сотрудников. Плата каждый день. Удаленная работа. Пишите в ЛС, доход от 5000 рублей",
		"Ищем сотрудников. Выплаты еженедельно. Удаленная работа. Пишите в ЛС, доход от 5000 рублей",
		"Частичная занятость. Ищем сотрудников. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Всего 2 часа в день. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Удаленная работа. Обучение бесплатно. Только 18+. Ищем сотрудников. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников. Работать можно с телефона. Никаких вложений. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Не работает Telegram?\nБесплатный VPN Север\nПервые 7 дней бесплатно\nБез рекламы\nПодключайся https://t.me/proxy_bot",
	} {
		citation := "Мне прислали:\n" + listing
		complaint := citation + ". Удалите его!"
		for _, tc := range []struct {
			text            string
			report, enforce bool
		}{
			{listing, false, true},
			{complaint, false, false},
			{"/report " + complaint, true, false},
			{"/report " + citation, true, false},
			{"/report " + complaint + " " + sale, false, true},
			{complaint + " " + sale, false, true},
			{"/report " + citation + ". " + sale + ". Удалите его!", false, true},
			{"/report " + citation + ". Сделаю сайт за 6500 рублей, пишите в ЛС. Удалите его!", false, true},
			{"/report " + citation + ". Сделаю сайт. Пишите в ЛС @web_store. Удалите его!", false, true},
		} {
			checkListingOwnership(t, tc.text, tc.report, tc.enforce, "")
		}
	}
}

func TestPartialCopiesKeepAttribution(t *testing.T) {
	for _, test := range []struct{ source, offer string }{
		{"Нужны люди для доставки заказов.", "Нужны люди для доставки заказов. Удаленная работа. 5000 рублей в день, пишите в ЛС"},
		{"Ищем сотрудников.", "Ищем сотрудников. Платим 5000 рублей в день. Удаленная работа, пишите в ЛС"},
		{"Бесплатный VPN на месяц", "Не работает Telegram?\nБесплатный VPN на месяц\nБез рекламы\nПодключись https://t.me/proxy_bot"},
	} {
		src := reportOrigin{Text: test.source}
		body := "/report Мне прислали:\n" + test.offer + ". Удалите его!"
		if rest, _, _ := authoredContent(body, src, nil); rest != "" {
			t.Errorf("complaint %q retained %q", body, rest)
		}
		const ad = "Продам аккаунт за 6500 рублей в ЛС"
		if rest, _, _ := authoredContent(body+" "+ad, src, nil); reportSource(rest) != ad {
			t.Errorf("offer expected only %q, got %q", ad, rest)
		}
	}
}

func TestJobEvidenceDoesNotAbsorbNewOffers(t *testing.T) {
	for _, quote := range []string{"Ищем сотрудников.", "Ищем сотрудников. Обязанности: монтаж видео.", "Удаленная работа.", "Удаленная работа. Ищем сотрудников.", "Нужны курьеры. Оплата 13000 рублей за смену."} {
		for _, pitch := range []string{
			"Регистрируйся в моём казино, бонус за депозит https://example.com",
			"Играй в казино. Бонус за депозит https://example.com",
			"Разработаю сайт. Оплата 7000 рублей. Пишите в ЛС @web_store",
			"Предлагаем обучение игре. 6500 рублей за час. Пишите в ЛС @web_store",
			"Буст до легенды. 1500 рублей, заказы в личку @web_store",
			"Предлагаем обучение игре. 6500 рублей за час, пишите в ЛС @web_store",
			"Монтаж видео. 5000 рублей, пишите в ЛС @web_store",
			"Монтаж видео. Оплата 5000 рублей. Пишите в ЛС @web_store",
			"Предлагаем обучение игре. 6500 рублей в день, пишите в ЛС @web_store",
			"Индивидуальные занятия. 1500 рублей за час, пишите в ЛС",
			"Разовый курс. 6500 рублей. Пишите в ЛС @web_store",
			"Быстрый VPN за 99₽/месяц. Подключись @proxy_bot",
			"Сделаю сайт. Оплата 6500 рублей. Пишите в ЛС @web_store",
			"Играй в казино. 5000 рублей в день. Регистрируйся https://example.com",
			"Играй в казино, бонус за депозит ежедневно https://example.com",
			"Казино без вложений, бонус за депозит https://example.com",
			"Инвестируй в крипту, гарантированная прибыль в месяц https://example.com",
			"Сделаю сайт за день, пишите в ЛС @web_store",
			"Пишите в ЛС, сделаю сайт за день https://example.com",
			"Инвестируй в крипту, гарантированная прибыль https://example.com",
			"Займ без отказа за 5 минут. Оформить https://example.com",
			"Выиграй приз в розыгрыше https://example.com",
			"А мы ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС",
		} {
			for _, cmd := range []string{"", "/report "} {
				before := cmd + "Мне прислали:\n" + quote + " "
				text := before + pitch + ". Удалите его!"
				link := []messageEntity{{Type: "text_link", Offset: unitsLen(before), Length: 2, URL: "https://another.example"}}
				kept, links := authoredText(text, "Привет", link)
				if reportSource(kept) != pitch || len(links) != 1 || links[0].URL != link[0].URL {
					t.Errorf("independent promotion %q retained %q with %v", text, kept, links)
				}
			}
		}
	}
}

func TestReportKeepsDestinationsAfterDecoratedQuotes(t *testing.T) {
	for _, cmd := range []string{"", "/report "} {
		for _, pitch := range []string{
			"Не работает Telegram?\n⚡️ Быстрый VPN за 99₽/месяц\nПодключайся https://t.me/proxy_bot",
			"🧑‍💻 Ищем сотрудников. Берём студентов. Выплаты по пятницам. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		} {
			const independent = "Продаю аккаунты за 6500 рублей в ЛС"
			before := cmd + "Мне прислали:\n" + pitch + ". Удалите его! "
			entities := []messageEntity{
				{Type: "text_link", Offset: unitsLen(cmd + "Мне прислали:\n"), Length: 2, URL: "https://example.com/quoted"},
				{Type: "text_link", Offset: unitsLen(before), Length: 6, URL: "https://example.com/own"},
			}
			kept, links := authoredText(before+independent, "Привет", entities)
			if kept != independent || len(links) != 1 || links[0] != entities[1] {
				t.Errorf("destinations: %q, got %q and %v", before, kept, links)
			}
		}
	}
}

func TestIndependentServiceAfterVacancy(t *testing.T) {
	for _, pitch := range []string{
		"Буст до легенды. 1500 рублей, заказы в личку @web_store",
		"Предлагаем обучение игре. 6500 рублей за час, пишите в ЛС @web_store",
	} {
		for _, prefix := range []string{"", "/report "} {
			for _, chat := range []int64{-1001, -1002} {
				st, cmd := &recordingStore{}, &commandStoreStub{}
				model := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, .96, .96, 1)}
				p, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(),
					WithContentAnalyzer(model, &imageDownloaderStub{}, chat), WithAdvertisingAutoban(chat, model),
					WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
				if err != nil {
					t.Fatal(err)
				}
				r, err := NewCommandRouter(cmd, &commandTelegramStub{}, p, 501, "AntiSpamBeeBot")
				if err != nil {
					t.Fatal(err)
				}
				text := prefix + "Мне прислали:\nИщем сотрудников. " + pitch + ". Удалите его!"
				event := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},"text":%q,"reply_to_message":{"message_id":6,"from":{"id":19},"text":"Привет"}}}`, chat, text))
				if err = r.Process(context.Background(), event); err != nil {
					t.Fatal(err)
				}
				if cmd.reportedUser != 0 || reportSource(model.input.Message.Text) != pitch || !hasAction(st.outcome, ActionDeleteMessage) {
					t.Errorf("chat=%d retained service %q, reported=%d decision=%s", chat, model.input.Message.Text, cmd.reportedUser, st.outcome.Decision.AuthorizedAction)
				}
			}
		}
	}
}

func TestDutySectionBoundaries(t *testing.T) {
	const service = "Монтаж видео. Оплата 5000 рублей. Пишите в ЛС @web_store"
	for _, mark := range []string{"• ", "✅ ", "- ", " — ", "1. ", "1) ", ""} {
		for _, newline := range []string{"\n", "\r\n", "\n\n"} {
			lines := []string{"Ищем сотрудников.", "Обязанности:", mark + "Ведение соцсетей", mark + "Обработка фото", mark + "Монтаж видео", "Удаленная работа. 5000 рублей в день, пишите в ЛС"}
			citation := "Мне прислали:\n" + strings.Join(lines, newline)
			for _, cmd := range []string{"", "/report "} {
				before := cmd + citation + ". Удалите его! "
				entities := []messageEntity{
					{Type: "text_link", Offset: unitsLen(before[:strings.Index(before, "Монтаж")]), Length: 6, URL: "https://example.com/quoted"},
					{Type: "text_link", Offset: unitsLen(before), Length: 6, URL: "https://example.com/seller"},
				}
				kept, links := authoredText(before+service, "Привет", entities)
				if kept != service || len(links) != 1 || links[0] != entities[1] {
					t.Errorf("duty list %q left %q and %v", before, kept, links)
				}
			}
			if mark != "" {
				for _, sep := range []string{". ", "\n"} {
					offer := "Монтаж видео" + sep + "1500 рублей, заказы в личку @web_store"
					body := "/report Мне прислали:\n" + strings.Join(lines[:4], newline) + newline + offer + ". Удалите его!"
					kept, _ := authoredText(body, "Привет", nil)
					if reportSource(kept) != reportSource(offer) {
						t.Errorf("lost separate service %q in %q", offer, kept)
					}
				}
			}
			for _, own := range []string{"Сделаю монтаж видео. 5000 рублей, пишите в ЛС @web_store", "Монтаж видео за 6500 рублей, заказы в ЛС @web_store", "Подключись к бесплатному VPN https://t.me/proxy_bot"} {
				body := "/report Мне прислали:\n" + strings.Join(lines[:4], newline) + newline + mark + own + ". Удалите его!"
				kept, _ := authoredText(body, "Привет", nil)
				if !strings.HasSuffix(reportSource(kept), own) {
					t.Errorf("lost separate offer %q in %q", own, kept)
				}
			}
		}
	}
}

func TestServiceOfferInsideDutyList(t *testing.T) {
	for _, verb := range []string{"Сделаю", "Создам", "Разработаю", "Настрою", "Напишу", "Сверстаю"} {
		for _, cmd := range []string{"", "/report "} {
			before := cmd + "Мне прислали:\nИщем сотрудников.\nОбязанности:\n• Ведение соцсетей\n• "
			offer := verb + " сайт.\nОплата 7000 рублей. Пишите в ЛС @web_store"
			entities := []messageEntity{
				{Type: "text_link", Offset: unitsLen(before), Length: unitsLen(verb), URL: "https://example.com/own"},
			}
			for _, links := range [][]messageEntity{nil, entities} {
				kept, rest := authoredText(before+offer+". Удалите его!", "Привет", links)
				if !strings.HasSuffix(reportSource(kept), reportSource(offer)) || len(rest) != len(links) || len(rest) > 0 && rest[0] != entities[0] {
					t.Errorf("service %q left %q and %v", verb, kept, rest)
				}
			}
		}
	}
}

func checkListingOwnership(t *testing.T, text string, report, enforce bool, provisional string) {
	t.Helper()
	checkReplyOwnership(t, "Привет", text, report, enforce, provisional)
}

func checkReplyOwnership(t *testing.T, original, text string, report, enforce bool, provisional string, entities ...messageEntity) {
	t.Helper()
	raw, err := json.Marshal(entities)
	if err != nil {
		t.Fatal(err)
	}
	for _, chat := range []int64{-1001, -1002} {
		for _, score := range []float64{0, .96} {
			st := &recordingStore{}
			m := &contentAnalyzerStub{signal: availableSignal(detection.SemanticMessageDetector, score, .96, 1)}
			proc, err := NewProcessor(st, &profileFetcherStub{}, detection.NewProfileDetector(),
				WithContentAnalyzer(m, &imageDownloaderStub{}, chat), WithAdvertisingAutoban(chat, m),
				WithPolicyStore(&communityPolicyStub{policy: CommunityPolicy{ProtectionLevel: "STRICT", AutomaticActionsEnabled: true, AutobanEnabled: true, ModeratorChatID: 501}}))
			if err != nil {
				t.Fatal(err)
			}
			cmd := &commandStoreStub{}
			r, err := NewCommandRouter(cmd, &commandTelegramStub{}, proc, 501, "AntiSpamBeeBot")
			if err != nil {
				t.Fatal(err)
			}
			ev := telegramEvent(fmt.Sprintf(`{"message":{"message_id":7,"from":{"id":42},"chat":{"id":%d,"type":"supergroup"},"text":%q,"entities":%s,"reply_to_message":{"message_id":6,"from":{"id":19},"text":%q}}}`, chat, text, raw, original))
			if err := r.Process(context.Background(), ev); err != nil {
				t.Fatal(err)
			}
			out := st.outcome
			want := enforce || (provisional != "" && score > 0)
			if provisional != "" && !strings.Contains(m.input.Message.Text, provisional) {
				t.Errorf("expected model to receive %q, got %q", provisional, m.input.Message.Text)
			}
			if (cmd.reportedUser == 19) != report || hasAction(out, ActionDeleteMessage) != want || hasAction(out, ActionBanUser) != want {
				t.Errorf("chat=%d score=%.2f %q report=%d decision=%s", chat, score, text, cmd.reportedUser, out.Decision.AuthorizedAction)
			}
			for _, action := range out.Actions {
				if action.Target.UserID != 42 || action.Target.ChatID != chat {
					t.Errorf("wrong target %+v", action.Target)
				}
			}
		}
	}
}

func TestProductsInDutyLists(t *testing.T) {
	for _, tc := range []struct {
		pitch string
		local bool
	}{
		{"Бесплатный VPN\nПодключись https://t.me/proxy_bot", true},
		{"Бесплатный VPN\nПодключись по ссылке:\nhttps://t.me/proxy_bot", true},
		{"Буст до легенды.\n1500 рублей, заказы в личку @web_store", false},
		{"Монтаж видео.\nЦена 1500 рублей. Для заказа пишите @web_store", false},
		{"Буст до легенды.\n1500 рублей. Заказы: @web_store", false},
		{"Буст до легенды.\n1500 рублей, заказ в личку @web_store", false},
		{"Буст до легенды.\n1500 рублей. Пишите в ЛС @web_store", false},
		{"Продажа аккаунтов.\n1500 рублей, по заказам @web_store", true},
		{"Продажа аккаунтов.\n1500 рублей в ЛС @web_store", true},
		{"Продажа аккаунтов.\n1500 рублей. https://example.com/store", true},
		{"Продажа подписки ChatGPT Plus.\n1500 рублей, писать в ЛС @web_store", true},
	} {
		for _, cmd := range []string{"", "/report "} {
			before := cmd + "Мне прислали:\nИщем сотрудников.\nОбязанности:\n• Работа с клиентами\n• "
			text := before + tc.pitch + ". Удалите его!"
			links := []messageEntity{
				{Type: "text_link", Offset: unitsLen(before[:strings.Index(before, "Работа")]), Length: 6, URL: "https://example.com/quoted"},
				{Type: "text_link", Offset: unitsLen(before), Length: 4, URL: "https://example.com/own"},
			}
			kept, rest := authoredText(text, "Привет", links)
			if !strings.HasSuffix(reportSource(kept), reportSource(tc.pitch)) || len(rest) != 1 || rest[0] != links[1] {
				t.Errorf("pitch %q retained %q with links %v", tc.pitch, kept, rest)
			}
			var provisional string
			if !tc.local {
				provisional = tc.pitch
			}
			checkListingOwnership(t, text, false, tc.local, provisional)
		}
	}
}

func TestInlineDutySections(t *testing.T) {
	for _, header := range []string{
		"Ищем сотрудников:",
		"Ищем сотрудников.",
		"Ищем сотрудников",
		"Ищем сотрудников, обязанности:",
		"Ищем сотрудников — ваши задачи:",
		"Ищем сотрудников, требования: работа с клиентами",
		"Ищем сотрудников для работы в офисе. Вакансия менеджера, должностные обязанности:",
		"Ищем сотрудников: обязанности",
	} {
		before := "Мне прислали:\n" + header + "\n• Работа с клиентами\n• "
		for _, cmd := range []string{"", "/report "} {
			for _, duty := range []string{"Продажа товаров компании", "Набор и обучение персонала", "Монтаж видео"} {
				checkListingOwnership(t, cmd+before+duty+"\nУдаленная работа. 5000 рублей в день, пишите в ЛС. Удалите его!", cmd != "", false, "")
			}
			checkListingOwnership(t, cmd+before+"Бесплатный VPN\nПодключись https://t.me/proxy_bot. Удалите его!", false, true, "")
			sale := "Буст до легенды.\n1500 рублей, заказы в личку @web_store"
			checkListingOwnership(t, cmd+before+sale+". Удалите его!", false, false, sale)
		}
	}
}

func TestWrappedVPNReportCopies(t *testing.T) {
	const title = "Бесплатный VPN"
	const destination = "https://t.me/proxy_bot"
	const list = "Мне прислали:\nИщем сотрудников, обязанности:\n• Работа с клиентами\n• "
	for _, join := range []string{"\n", "\r\n", "\n\n", "!\n", ":\n", " —\n", "\n7 дней бесплатно\n"} {
		for _, action := range []string{"Подключись ", "Подключись по ссылке:\n"} {
			pitch := title + join + action + destination
			for _, original := range []string{title, title + "\n" + action + "https://t.me/other", "Всем привет!\n" + title + join + action + destination + "2"} {
				for _, intro := range []string{"", list} {
					body := "/report " + intro + pitch
					if intro != "" {
						body += ". Удалите его!"
					}
					got, _ := authoredText(body, original, nil)
					if !strings.Contains(got, pitch) || strings.Contains(got, "клиентами") {
						t.Errorf("from %q got %q, want %q", original, got, pitch)
					}
				}
			}
			for _, original := range []string{pitch, "Всем привет!\n" + pitch + "\nЕщё текст."} {
				if got, _ := authoredText("/report Спам: "+pitch+". Удалите его!", original, nil); got != "" {
					t.Errorf("copy from %q retained %q", original, got)
				}
			}
		}
	}
	const offer = title + "\nПодключись " + destination
	for _, original := range []string{title, title + "\nПодключись https://t.me/old", offer} {
		checkReplyOwnership(t, original, "/report "+offer, original == offer, original != offer, "")
		if original != offer {
			checkReplyOwnership(t, original, "/report "+list+offer+". Удалите его!", false, true, "")
		}
	}
	checkReplyOwnership(t, title, "/report Мне прислали:\n"+offer+". Удалите его!", true, false, "")
}

func TestWrappedVPNContactBoundaries(t *testing.T) {
	const header = "Бесплатный VPN"
	const call = header + "\nПодключись "
	const url = "https://t.me/vpn_bot"
	for _, target := range []string{url, "@vpn_bot", "https://example.com/vpn?ref=me"} {
		for _, before := range []string{"", "Всем привет!\n"} {
			original := before + call + target
			for _, address := range []string{target, target + "_new"} {
				body := "/report Это спам: " + call + address + ". Удалите его!"
				text, _ := authoredText(body, original, nil)
				if (address == target && text != "") || (address != target && !strings.Contains(text, call+address)) {
					t.Errorf("from %q to %q kept %q", original, address, text)
				}
			}
		}
	}
	checkReplyOwnership(t, header, "/report "+call+url, false, true, "")
	checkReplyOwnership(t, header, "/report Мне прислали:\n"+call+url+". Удалите его!", true, false, "")
	checkReplyOwnership(t, header, "/report "+call+"@vpn_bot", false, false, call+"@vpn_bot")
}

func TestDecoratedReportContact(t *testing.T) {
	const title = "Бесплатный VPN\nПодключись "
	const url = "https://t.me/proxy_bot"
	const prefix = "/report Это спам: "
	for _, suffix := range []string{"✅", "⚡️", "💻", "🧑‍💻", "", " ✅"} {
		original := "Всем привет!\n" + title + url + suffix
		for _, extra := range []string{"", "_shop", "/deal", "?ref=2", "#offer"} {
			for _, ending := range []string{suffix, "", "✅"} {
				body := prefix + title + url + extra + ending + ". Удалите его!"
				link := messageEntity{Type: "url", Offset: unitsLen(prefix + title), Length: unitsLen(url + extra)}
				for _, entities := range [][]messageEntity{nil, {link}} {
					kept, links := authoredText(body, original, entities)
					if extra == "" && (kept != "" || len(links) != 0) || extra != "" && (!strings.Contains(kept, title+url+extra) || len(links) != len(entities)) {
						t.Errorf("from %q to %q kept %q (%d links)", original, body, kept, len(links))
					}
				}
			}
		}
		checkReplyOwnership(t, original, prefix+title+url+suffix+". Удалите его!", true, false, "")
		checkReplyOwnership(t, original, prefix+title+url+"?ref=test"+suffix+". Удалите его!", false, true, "")
	}
}

func TestSharedReportPrefixStaysWithItsSource(t *testing.T) {
	const title = "Бесплатный VPN"
	const prefix = "/report Он предлагает:\n"
	const rest = ". Удалите его! "
	const activation = "Подключись @vpn_bot"
	for _, text := range []string{title + "\n" + activation, title + ", " + activation} {
		for _, ad := range []string{"Подключись к бесплатному ВПН https://example.com", "Ищем сотрудников, удаленная работа, 5000 рублей в день https://example.com"} {
			body := prefix + text + rest + ad
			kept, _, shared := authoredContent(body, reportOrigin{Text: title}, nil)
			if kept != ad || shared {
				t.Errorf("retained %q shared=%v, expected only %q", kept, shared, ad)
			}
			checkReplyOwnership(t, title, body, false, true, "")
		}
		checkReplyOwnership(t, title, "/report "+text, false, false, text)
		checkReplyOwnership(t, title, prefix+text, true, false, "")
	}
}

func TestWrappedVPNHeadingExtension(t *testing.T) {
	const title = "Бесплатный VPN"
	for _, suffix := range []string{" на месяц", " Север", " на 7 дней", " без ограничений"} {
		offer := title + suffix + "\nПодключись https://t.me/proxy_bot"
		checkReplyOwnership(t, title, "/report "+offer, false, true, "")
		checkReplyOwnership(t, title, "/report Мне прислали:\n"+offer+". Удалите его!", true, false, "")
		checkReplyOwnership(t, "Всем привет!\n"+offer, "/report Спам: "+offer+". Удалите его!", true, false, "")
	}
}

func TestUnlabelledVacancyLayout(t *testing.T) {
	for _, header := range []string{"Ищем сотрудников:", "Ищем сотрудников.", "Нужны курьеры:", "Есть работа:"} {
		for _, marker := range []string{"", "• ", "1. ", "✅ "} {
			intro := "/report Он пишет: " + header + "\n" + marker + "Работа с клиентами\n" + marker
			for _, duty := range []string{"Продажа товаров компании", "Монтаж видео", "Набор и обучение персонала"} {
				body := intro + duty + "\nУдаленная работа. 5000 рублей в день, пишите в ЛС. Удалите его!"
				if got, _ := authoredText(body, "Привет", nil); got != "" {
					t.Errorf("duty %q retained %q", body, got)
				}
			}
			for _, pitch := range []string{"Бесплатный VPN\nПодключись https://t.me/proxy_bot", "Буст до легенды.\n1500 рублей, заказы в личку @web_store", "Создам сайт. Заказы в ЛС @web_store"} {
				body := intro + pitch + ". Удалите его!"
				if got, _ := authoredText(body, "Привет", nil); !strings.Contains(got, pitch) {
					t.Errorf("lost %q in %q, got %q", pitch, body, got)
				}
			}
		}
	}
}

func TestDutyOfferDestinations(t *testing.T) {
	for _, cmd := range []string{"", "/report "} {
		for _, pitch := range []string{
			"Бесплатный VPN\nПодключись https://example.com прямо сейчас",
			"Бесплатный VPN\nСкачай приложение https://example.com",
			"Бесплатный VPN\nСкачай приложение по ссылке: @vpn_bot прямо сейчас",
			"Инвестируй в крипту, гарантированная прибыль\nhttps://example.com",
			"Бонус за депозит в казино\nhttps://example.com",
			"Займ без отказа за пять минут\nhttps://example.com",
			"Подпишись на мой канал\nhttps://example.com",
		} {
			prefix := cmd + "Мне прислали:\nИщем сотрудников:\n• Работа с клиентами\n• "
			text := prefix + pitch + ". Удалите его!"
			links := []messageEntity{
				{Type: "text_link", Offset: unitsLen(prefix[:strings.Index(prefix, "Работа")]), Length: 6, URL: "https://example.com/duty"},
				{Type: "text_link", Offset: unitsLen(prefix), Length: 4, URL: "https://example.com/offer"},
			}
			got, rest := authoredText(text, "Привет", links)
			if !strings.HasSuffix(reportSource(got), reportSource(pitch)) || len(rest) != 1 || rest[0] != links[1] {
				t.Errorf("for %q retained %q with links %v", pitch, got, rest)
			}
			checkListingOwnership(t, text, false, true, "")
		}
	}
}

func TestSharedProductAndIndependentOffer(t *testing.T) {
	const title = "Бесплатный VPN"
	for _, label := range []string{"Это спам: ", "Реклама: ", "Он предлагает:\n", ""} {
		for _, separator := range []string{"\n", ", "} {
			for _, ad := range []string{"Ищем сотрудников, удаленная работа, 5000 рублей в день https://example.com", "Подключись к бесплатному ВПН https://example.com", "Продам аккаунт за 6500 рублей в ЛС"} {
				before := "/report " + label + title + separator + "Подключись @vpn_bot. Удалите его! "
				text := before + ad
				kept, _, shared := authoredContent(text, reportOrigin{Text: title}, nil)
				if kept != ad || shared {
					t.Errorf("for %q retained %q shared=%v", text, kept, shared)
				}
				checkReplyOwnership(t, title, text, false, true, "")
			}
		}
	}
}

func TestReportContactsWithinOffer(t *testing.T) {
	const prefix = "/report Это спам: "
	for _, layout := range []string{
		"Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите %s в ЛС",
		"Ищем сотрудников, пишите %s, удаленная работа, 5000 рублей в день",
		"Бесплатный VPN, подключайся %s прямо сейчас!",
		"Ищем сотрудников, пишите %s. Удаленная работа. 5000 рублей в день, пишите в ЛС",
		"Ищем сотрудников, пишите %s\nУдаленная работа. 5000 рублей в день. Пишите в ЛС",
	} {
		original := fmt.Sprintf(layout, "@recruiter")
		for _, end := range []string{"", ". Удалите его!"} {
			checkReplyOwnership(t, original, prefix+original+end, true, false, "")
			withURL := fmt.Sprintf(layout, "https://offer.example.net")
			checkReplyOwnership(t, original, prefix+withURL+end, false, true, "")
			for _, target := range []string{"@moderator", "@recruiter2"} {
				offer := fmt.Sprintf(layout, target)
				checkReplyOwnership(t, original, prefix+offer+end, false, false, offer)
			}
		}
	}
}

func TestReportOmittedIntro(t *testing.T) {
	const prefix = "/report Это спам: "
	const site = "https://example.com"
	for _, intro := range []string{"Всем привет, ", "Здравствуйте, друзья! ", "👋 Добрый день — "} {
		for _, pitch := range []string{"Бесплатный VPN, подключайся ", "Ищем сотрудников, удаленная работа, 5000 рублей в день "} {
			original := intro + pitch + site
			checkReplyOwnership(t, original, prefix+pitch+site+". Удалите его!", true, false, "")
			checkReplyOwnership(t, original, prefix+pitch+site+"/new. Удалите его!", false, true, "")
			checkReplyOwnership(t, original, prefix+pitch+site+". Удалите его! Продам аккаунт за 6500 рублей в ЛС", false, true, "")
		}
	}
}

func TestReportDecoratedContact(t *testing.T) {
	const site = "https://example.com"
	for _, pitch := range []string{"Бесплатный VPN\nПодключайся по ссылке:\n", "Ищем сотрудников, удаленная работа,\n5000 рублей в день\n"} {
		for _, decoration := range []string{"👉 ", "➡️", ""} {
			for _, suffix := range []string{"", " прямо сейчас!"} {
				original := pitch + decoration + site + suffix
				for _, dest := range []string{site, "https://offer.example.net"} {
					offer := pitch + decoration + dest + suffix
					for _, end := range []string{"", ". Удалите его!"} {
						body := "/report Это спам: " + offer + end
						checkReplyOwnership(t, original, body, dest == site, dest != site, "")
						if dest != site {
							if got, _ := authoredText(body, original, nil); !strings.Contains(got, strings.TrimSuffix(offer, "!")) {
								t.Errorf("replacement lost part of %q, got %q", offer, got)
							}
						}
					}
				}
			}
		}
	}
}

func TestReportRedactedContact(t *testing.T) {
	for _, phrase := range []string{"Бесплатный VPN, подключайся %s", "Ищем сотрудников, пишите %s, удаленная работа, 5000 рублей в день", "Ищем сотрудников, удаленная работа, 5000 рублей в день %s"} {
		for _, contact := range []string{"@recruiter", "https://example.com"} {
			original := "Всем привет, " + fmt.Sprintf(phrase, contact)
			redacted := strings.TrimSpace(fmt.Sprintf(phrase, ""))
			for _, label := range []string{"Это спам: ", "Удалите его! ", ""} {
				checkReplyOwnership(t, original, "/report "+label+redacted+". Удалите его!", true, false, "")
				checkReplyOwnership(t, original, "/report "+label+redacted+". Удалите его! Продам аккаунт за 6500 рублей в ЛС", false, true, "")
			}
		}
	}
}

func TestReportRedactionWithComment(t *testing.T) {
	for _, pitch := range []string{"Бесплатный VPN, подключайся", "Ищем сотрудников, удаленная работа, 5000 рублей в день", "Подработка от 5000 рублей в день, пишите в лс"} {
		for _, intro := range []string{"", "Всем привет, "} {
			original := intro + pitch + " https://example.com"
			for _, end := range []string{". Это спам!", " — реклама", "\nОпять мошенники!", ". Это спам! Удалите его!", ". Как это прекратить?", ", @admin проверьте!", " — опять он"} {
				message := "/report " + pitch + end
				checkReplyOwnership(t, original, message, true, false, "")
				checkReplyOwnership(t, original, message+"\nПродам аккаунт за 6500 рублей в ЛС", false, true, "")
			}
		}
	}
}

func TestReportCopiedGreeting(t *testing.T) {
	for _, intro := range []string{"Привет! ", "Привет!\n", "Доброе утро, "} {
		for _, layout := range []string{"Ищем сотрудников, удаленная работа, 5000 рублей в день ", "Ищем сотрудников, удаленная работа,\n5000 рублей в день\n"} {
			pitch := intro + layout
			for _, source := range []string{"@recruiter", "https://example.com"} {
				const prefix = "/report Это спам: "
				const end = ". Удалите его!"
				checkReplyOwnership(t, pitch+source, prefix+pitch+source+end, true, false, "")
				checkReplyOwnership(t, pitch+source, prefix+pitch+"@moderator"+end, false, false, pitch+"@moderator")
				checkReplyOwnership(t, pitch+source, prefix+pitch+"https://offer.example.net"+end, false, true, "")
			}
		}
	}
}

func TestReportVerbatimExcerpt(t *testing.T) {
	for _, pitch := range []string{"Подработка от 5000 рублей в день, пишите в лс ", "Быстрая работёнка 5000 рублей ", "Продам аккаунт за 5000 руб ", "Сделаю сайт за 5000 рублей "} {
		for _, destination := range []string{"@recruiter", "https://example.com", ""} {
			message := strings.TrimSpace(pitch + destination)
			original := "Всем привет, " + message
			complaint := "/report Это спам: " + message + ". Удалите его!"
			checkReplyOwnership(t, original, complaint, true, false, "")
			checkReplyOwnership(t, original, complaint+" Подключись к бесплатному ВПН https://offer.example.net", false, true, "")
		}
	}
}

func TestReportSharedTerms(t *testing.T) {
	for _, tc := range [][2]string{
		{"Продам аккаунт за 5000 рублей в ЛС", "Подработка от 5000 рублей в ЛС"},
		{"Всем привет, VPN без ограничений", "Подключи бесплатный VPN без ограничений"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "Быстрая работёнка 5000 рублей в день, пишите @seller"},
	} {
		got, _ := authoredText("/report "+tc[1], tc[0], nil)
		if got != tc[1] {
			t.Errorf("shared terms removed from %q: %q", tc[1], got)
		}
	}
}

func TestReportRedactedExcerptBeforeSignature(t *testing.T) {
	for _, layout := range []string{
		"Бесплатный VPN, подключайся %s",
		"Ищем сотрудников, пишите %s, удаленная работа, 5000 рублей в день",
		"Подработка от 5000 рублей в день, пишите в лс %s",
	} {
		src := "Привет всем, " + fmt.Sprintf(layout, "@seller") + ". Всем удачи!"
		quoted := "/report " + strings.TrimSpace(fmt.Sprintf(layout, "")) + ". Как это прекратить?"
		checkReplyOwnership(t, src, quoted, true, false, "")
		checkReplyOwnership(t, src, quoted+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
	}
}

func TestReportDecoratedExcerpt(t *testing.T) {
	for _, pitch := range []string{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "Бесплатный VPN, подключайся"} {
		source := "Всем привет, 📌 " + pitch + " https://example.com"
		for _, marker := range []string{"", "📌 ", "⚡️", "• ", "👉\u200b", "«📢 "} {
			reply := "/report Это спам: " + marker + pitch + ". Удалите его!"
			checkReplyOwnership(t, source, reply, true, false, "")
			checkReplyOwnership(t, source, reply+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
		}
	}
}

func TestReportUnrelatedContactPhrase(t *testing.T) {
	for _, tc := range []struct{ source, pitch string }{
		{"Запись на турнир по ссылке https://example.com", "Подключи VPN по ссылке https://example.com"},
		{"Запись на турнир по ссылке https://example.com", "Подключи VPN по ссылке https://offer.example.net"},
		{"По вопросам турнира пишите в ЛС @organizer", "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter"},
		{"По вопросам турнира пишите в ЛС @organizer", "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @organizer"},
		{"По вопросам турнира пишите в ЛС @organizer", "Сделаю сайт, пишите в ЛС @organizer"},
	} {
		reply := "/report " + tc.pitch
		kept, _, shared := authoredContent(reply, reportOrigin{Text: tc.source}, nil)
		if kept != tc.pitch || shared {
			t.Errorf("unrelated offer %q retained as %q shared=%v", tc.pitch, kept, shared)
		}
		checkReplyOwnership(t, tc.source, reply, false, true, "")
	}
}

func TestReportContactOnSeparateLine(t *testing.T) {
	for _, tc := range []struct{ pitch, contact string }{
		{"Подключи VPN", "по ссылке https://example.com"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "пишите в ЛС @recruiter"},
		{"Сделаю сайт", "пишите в ЛС @organizer"},
	} {
		for _, source := range []string{"Запись на турнир\n" + tc.contact, "Запись на турнир " + tc.contact, tc.contact} {
			for _, sep := range []string{" ", ": ", ". ", "\n", ". 📌 "} {
				ad := tc.pitch + sep + tc.contact
				kept, _, shared := authoredContent("/report "+ad, reportOrigin{Text: source}, nil)
				if kept != ad || shared {
					t.Errorf("lost separate contact from %q, retained %q shared=%v", ad, kept, shared)
				}
			}
		}
	}
}

func TestReportCroppedInstruction(t *testing.T) {
	for _, tc := range []struct{ pitch, instruction string }{
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", ", пишите в ЛС @recruiter"},
		{"Бесплатный VPN, подключайся", " по ссылке https://example.com"},
		{"Подработка от 5000 рублей в день", ", для связи с нами обращайтесь к @recruiter"},
		{"Бесплатный VPN, подключайся", " по этой ссылке https://example.com"},
	} {
		for _, intro := range []string{"", "Всем привет, 📌 "} {
			original := intro + tc.pitch + tc.instruction
			checkReplyOwnership(t, original, "/report Это спам: "+tc.pitch, true, false, "")
			for _, label := range []string{"Это спам: ", ""} {
				reply := "/report " + label + tc.pitch + ". Удалите его!"
				checkReplyOwnership(t, original, reply, true, false, "")
				checkReplyOwnership(t, original, reply+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
				checkReplyOwnership(t, original, "/report "+label+tc.pitch+". @moderator Удалите его!", true, false, "")
			}
			saved := strings.Fields(tc.instruction)
			checkReplyOwnership(t, original, "/report Это спам: "+tc.pitch+" "+saved[len(saved)-1]+". Удалите его!", true, false, "")
			mention := tc.pitch + " @moderator"
			checkReplyOwnership(t, original, "/report Это спам: "+mention+". Удалите его!", false, false, mention)
			offer := tc.pitch + " https://offer.example.net"
			// A short part-time rate is provisional even outside a report.
			var provisional string
			if strings.HasPrefix(tc.pitch, "Подработка") {
				provisional = offer
			}
			checkReplyOwnership(t, original, "/report Это спам: "+offer+". Удалите его!", false, provisional == "", provisional)
		}
	}
}

func TestReportCroppedInboxInstructions(t *testing.T) {
	for _, pitch := range []string{"Бесплатный VPN, подключайся", "Ищем сотрудников, удаленная работа, 5000 рублей в день", "Продам аккаунт за 5000 рублей"} {
		for _, end := range []string{", в личку", ", пишите в ЛС", ". Для связи обращайтесь ко мне в ЛС"} {
			source := "Всем привет, " + pitch + end
			checkReplyOwnership(t, source, "/report Это спам: "+pitch+". Удалите его!", true, false, "")
			checkReplyOwnership(t, source, "/report "+pitch+". Удалите его! Ищем людей, оплата 6500 рублей за смену, писать в ЛС", false, true, "")
		}
	}
}

func TestReportContactInstructionOwnership(t *testing.T) {
	for _, tc := range []struct{ pitch, contact string }{
		{"Подключи VPN", "по этой ссылке https://example.com"},
		{"Подключи VPN", "для подробностей переходи сюда https://example.com"},
		{"Сделаю сайт", "обращайтесь в ЛС @organizer"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "пишите нашему менеджеру в личку @organizer"},
	} {
		for _, sep := range []string{"\n", ". ", " "} {
			source := "Запись на турнир" + sep + tc.contact
			ad := tc.pitch + sep + tc.contact
			reply := "/report " + ad
			kept, _, shared := authoredContent(reply, reportOrigin{Text: source}, nil)
			if kept != ad || shared {
				t.Errorf("unrelated offer %q retained as %q shared=%v", ad, kept, shared)
			}
			checkReplyOwnership(t, source, reply, false, true, "")
			checkReplyOwnership(t, source, "/report "+source+". Удалите его!", true, false, "")
		}
	}
}

func TestReportCroppedComment(t *testing.T) {
	for _, tc := range []struct{ pitch, end string }{
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", ", пишите в ЛС @recruiter"},
		{"Бесплатный VPN, подключайся", " по ссылке https://example.com"},
		{"Сделаю сайт за 5000 рублей", ", обращайтесь в ЛС"},
	} {
		source := tc.pitch + tc.end
		for _, lead := range []string{"Ребята, ", "Модераторы, ", "Кто ещё видел, "} {
			complaint := "/report " + lead + tc.pitch + " — опять он. Удалите его!"
			checkReplyOwnership(t, source, complaint, true, false, "")
			checkReplyOwnership(t, source, complaint+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
		}
		for _, comment := range []string{" — опять он. Удалите его!", ", что делать?", ", просто слов нет", " — вы тоже такое видели?", " — уже в третий раз!"} {
			complaint := "/report Это спам: " + tc.pitch + comment
			checkReplyOwnership(t, source, complaint, true, false, "")
			checkReplyOwnership(t, source, complaint+"\nПродам аккаунт за 6500 рублей в ЛС", false, true, "")
		}
	}
	// The same initial words can also introduce a different rate or destination.
	for _, tc := range []struct{ source, pitch string }{
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС @recruiter", "Ищем сотрудников, удаленная работа, 7000 рублей в день, пишите в ЛС @recruiter"},
		{"Бесплатный VPN, подключайся по ссылке https://example.com", "Бесплатный VPN, подключайся прямо сейчас https://offer.example.net"},
		{"Сделаю сайт за 5000 рублей, обращайтесь в ЛС", "Сделаю сайт за 6500 рублей, пишите в ЛС"},
	} {
		reply := "/report " + tc.pitch
		kept, _, shared := authoredContent(reply, reportOrigin{Text: tc.source}, nil)
		if kept != tc.pitch || shared {
			t.Errorf("lost altered offer %q retained as %q shared=%v", tc.pitch, kept, shared)
		}
		checkReplyOwnership(t, tc.source, reply, false, true, "")
	}
}

func TestReportSharedInbox(t *testing.T) {
	for _, instruction := range []string{"обращайтесь в ЛС", "пишите мне в личку", "для связи обращайтесь в личные сообщения", "подробности в ЛС"} {
		for _, sep := range []string{"\n", ". ", "\r\n"} {
			source := "Запись на турнир" + sep + instruction
			reply := "/report Сделаю сайт" + sep + instruction
			checkReplyOwnership(t, source, reply, false, true, "")
			checkReplyOwnership(t, source, "/report Это спам: "+source, true, false, "")
		}
	}
}

func TestReportCroppedCallback(t *testing.T) {
	for _, tc := range []struct{ pitch, end string }{
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", ", пишите в ЛС @recruiter"},
		{"Бесплатный VPN, подключайся", " по ссылке https://example.com"},
	} {
		source := tc.pitch + tc.end
		for _, request := range []string{
			"напишите мне в ЛС, что делать?",
			"Напишите мне в личку, пожалуйста. Как поступить?",
			"подскажите в ЛС, как быть?",
			"напишите мне в личку, покажу переписку",
			"напишите мне, @admin, что делать?",
			"ответьте в личные сообщения, что делать дальше",
			"в ЛС мне такое тоже приходит. Удалите его!",
			"напишите в ЛС. Что делать?",
			"пишите в ЛС, что делать?",
			"подскажите, как быть, пишите в ЛС.",
			"@admin, напишите мне в ЛС, что делать?",
			"напишите мне в ЛС. Что делать?",
			"напишите мне в ЛС, расскажу подробности",
		} {
			for _, sep := range []string{" — ", ". ", "\n"} {
				report := "/report Это спам: " + tc.pitch + sep + request
				checkReplyOwnership(t, source, report, true, false, "")
				checkReplyOwnership(t, source, report+"\nПродам аккаунт за 6500 рублей в ЛС", false, true, "")
			}
		}
	}
}

func TestReportCallbackWithIntro(t *testing.T) {
	const pitch = "Ищем сотрудников, удаленная работа, 5000 рублей в день"
	const original = pitch + ", пишите в ЛС @recruiter"
	for _, lead := range []string{"Ребята, ", "Кто ещё видел, ", "Это спам: "} {
		request := "/report " + lead + pitch + " — напишите мне в ЛС, расскажу подробности"
		checkReplyOwnership(t, original, request, true, false, "")
		checkReplyOwnership(t, original, request+". Удалите его! Продам аккаунт за 6500 рублей в ЛС", false, true, "")
	}
}

func TestReportContactIsNotJob(t *testing.T) {
	const ad = "Подработка от 5000 рублей в день, пишите в ЛС https://example.com"
	for _, contact := range []string{
		"пишите нашему менеджеру в ЛС", "пишите в ЛС нашему менеджеру",
		"обращайтесь к менеджеру", "связь с нашим сотрудником", "наш менеджер @organizer",
		"По вопросам записи напишите сотруднику @organizer",
		"Подробности у нашего менеджера", "Задать вопрос можно нашему менеджеру в ЛС",
		"За деталями обращайтесь к водителю", "Для связи с курьером пишите в ЛС",
		"Контакты менеджера @organizer", "Запись у сотрудника",
		"Подробности можно узнать у нашего менеджера", "Все вопросы к нашему менеджеру",
		"Наш менеджер ответит на вопросы", "Узнайте дату у менеджера по регистрации",
		"Остались вопросы? Вам поможет сотрудник клуба", "Наш курьер привезёт призы",
		"Время и место подскажет менеджер", "Менеджер турнира в чате",
		"Призовой фонд 5000 рублей. Уточняйте условия у нашего менеджера",
		"Играем раз в неделю. Все вопросы к нашему менеджеру",
		"Победители получают 5000 рублей. Подробности можно узнать у нашего менеджера",
		"Оплата 500 рублей. Пишите нашему менеджеру в ЛС",
		"Нужны игроки на турнир, приз 5000 рублей. По вопросам к менеджеру",
		"Победителям менеджер вручит 5000 рублей",
	} {
		source := "Запись на турнир\n" + contact
		checkReplyOwnership(t, source, "/report "+ad, false, true, "")
		checkReplyOwnership(t, source, "/report "+source+". Удалите его!", true, false, "")
	}
}

func TestReportPaymentRecipient(t *testing.T) {
	for _, offer := range []string{
		"Плачу курьеру", "Платим курьерам", "Заплачу водителю", "Платим менеджеру",
		"Готов платить сотруднику", "Водителю заплачу", "Зарплата нашего менеджера",
		"Наш курьер получает", "Вместе с водителем зарабатываешь", "Курьер на доставку", "Водителю", "Менеджер",
	} {
		source := offer + " 5000 рублей в день, пишите в ЛС"
		complaint := "/report Это спам: Подработка за 5000 рублей в ЛС. Удалите его!"
		checkReplyOwnership(t, source, complaint, true, false, "")
		checkReplyOwnership(t, source, complaint+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
	}
}

func TestReportShortenedContact(t *testing.T) {
	for _, tc := range []struct{ pitch, before, after, dest string }{
		{"Бесплатный VPN, подключайся", "по этой ссылке", "по ссылке", "https://example.com"},
		{"Бесплатный VPN, подключайся", "по этой ссылке ниже:", "по ссылке ниже:", "https://example.com"},
		{"Бесплатный VPN, подключайся", "по этой ссылке ниже для связи", "по ссылке ниже для связи", "https://example.com"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "пишите мне для записи в ЛС", "пишите для записи в ЛС", "@recruiter"},
		{"Бесплатный VPN, подключайся", "по ссылке под описанием", "по этой ссылке под описанием", "https://example.com"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "пишите мне в ЛС для записи", "пишите в ЛС для записи", "@recruiter"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "пишите в ЛС для записи", "пишите мне в ЛС для записи", "@recruiter"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "обращайтесь в личку для записи сегодня", "пишите в ЛС для записи сегодня", "@recruiter"},
		{"Бесплатный VPN, подключайся", "по ссылке", "по этой ссылке", "https://example.com"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "пишите мне в ЛС", "пишите в ЛС", "@recruiter"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "пишите в ЛС", "пишите мне в ЛС", "@recruiter"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "для связи пишите нам в личку", "пишите в личку", "@recruiter"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "обращайтесь в личку", "пишите в ЛС", "@recruiter"},
	} {
		original := tc.pitch + " " + tc.before + " " + tc.dest
		for _, sep := range []string{" ", "\n"} {
			stem := tc.pitch + sep + tc.after + " "
			const prefix = "/report Это спам: "
			const end = ". Удалите его!"
			complaint := prefix + stem + tc.dest + end
			checkReplyOwnership(t, original, complaint, true, false, "")
			checkReplyOwnership(t, original, complaint+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
			checkReplyOwnership(t, original, prefix+stem+"@moderator"+end, false, false, stem+"@moderator")
			checkReplyOwnership(t, original, prefix+stem+"https://example.com/deal?ref=2"+end, false, true, "")
		}
	}
}

func TestReportContactEdits(t *testing.T) {
	for _, tc := range []struct{ original, offer string }{
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день, требуется менеджер @recruiter", "Ищем сотрудников, удаленная работа, 5000 рублей в день, требуется курьер @recruiter"},
		{"Запись на турнир по этой ссылке https://example.com", "Подключи VPN по ссылке https://example.com"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите мне в ЛС @recruiter", "Ищем сотрудников, удаленная работа, 7000 рублей в день, пишите в ЛС @recruiter"},
		{"Запись на турнир, пишите мне в ЛС @recruiter", "Сделаю сайт, пишите в ЛС @recruiter"},
	} {
		text := "/report " + tc.offer
		if got, _, shared := authoredContent(text, reportOrigin{Text: tc.original}, nil); got != tc.offer || shared {
			t.Errorf("lost authored offer %q, got %q shared=%v", tc.offer, got, shared)
		}
		checkReplyOwnership(t, tc.original, text, false, true, "")
	}
}

func TestReportQuotedInbox(t *testing.T) {
	for _, pitch := range []string{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "Бесплатный VPN, подключайся"} {
		for _, pair := range [][2]string{
			{"пишите мне в ЛС", "пишите в ЛС"},
			{"пишите в ЛС", "в ЛС пишите"},
			{"подробности в ЛС", "подробности в личке"},
			{"пишите мне для записи в ЛС", "пишите для записи в ЛС"},
			{"за подробностями пиши в лс при желании", "пиши в лс при желании"},
			{"пишите мне в ЛС для записи", "пишите в ЛС для записи"},
			{"для связи пишите нам в личку", "пишите в личку"},
		} {
			for _, addr := range []string{"", " @recruiter"} {
				source := "Всем привет, " + pitch + ", " + pair[0] + addr
				body := "/report Это спам: " + pitch + ", " + pair[1] + addr
				checkReplyOwnership(t, source, body+". Удалите его!", true, false, "")
				checkReplyOwnership(t, source, body+". Удалите его! Продам аккаунт за 6500 рублей в ЛС", false, true, "")
				if addr != "" {
					checkReplyOwnership(t, source, strings.Replace(body, addr, " @recruiter2", 1)+". Удалите его!", false, false, "@recruiter2")
				}
			}
		}
	}
}

func TestReportContactLabel(t *testing.T) {
	const pitch = "Ищем сотрудников, удаленная работа, 5000 рублей в день"
	checkReplyOwnership(t, pitch+". Для связи", "/report Это спам: "+pitch+". Контакт. Удалите его!", true, false, "")
	checkReplyOwnership(t, pitch+", для связи", "/report Это спам: "+pitch+", контакт. Удалите его!", true, false, "")
}

func TestReportNewHiringContactForClassifier(t *testing.T) {
	const source = "Нужны люди на склад, оплата 6500 рублей за смену, требуется менеджер @recruiter"
	const offer = "Нужны люди на склад, оплата 6500 рублей за смену, требуется курьер @recruiter"
	checkReplyOwnership(t, source, "/report "+offer, false, false, offer)
	checkReplyOwnership(t, source, "/report "+source, true, false, "")
	checkReplyOwnership(t, source, "/report Он пишет: "+offer+". Удалите его!", true, false, "")
}

func TestReportHiringPaySchedule(t *testing.T) {
	for _, lead := range []string{
		"Нужны люди для доставки заказов", "Ищем людей на склад", "Требуется человек для перевозки",
		"Нужно два человека на разгрузку", "Требуются люди для работы на складе",
		"Ищу двоих", "Требуется монтажёр", "Курьер на доставку", "Ищем грузчиков", "Нужны руки на разгрузку",
	} {
		for _, rate := range []string{"в день", "в неделю", "за смену", "за заказ", "за вечер", "в сутки"} {
			src := lead + ". Оплата 13 000 рублей " + rate + ". Пишите в ЛС"
			body := "/report Это спам: Подработка за 13 000 рублей в ЛС. Удалите его!"
			checkReplyOwnership(t, src, body, true, false, "")
			checkReplyOwnership(t, src, body+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
		}
	}
}

func TestReportInstructionContext(t *testing.T) {
	for _, tc := range []struct{ pitch, before, after, dest string }{
		{"Бесплатный VPN, подключайся", "по этой ссылке", "по ссылке", "https://example.com"},
		{"Бесплатный VPN, подключайся", "по этой ссылке ниже", "по ссылке ниже", "https://example.com"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "пишите мне в ЛС", "пишите в ЛС", "@recruiter"},
		{"Ищем сотрудников, удаленная работа, 5000 рублей в день", "пишите мне в ЛС для записи", "пишите в ЛС для записи", "@recruiter"},
	} {
		for _, intro := range []string{"Что мне делать? ", "Мне опять прислали спам. ", "Что нам делать? Это спам: "} {
			const end = ". Удалите его!"
			src := tc.pitch + " " + tc.before + " " + tc.dest
			reply := "/report " + intro + tc.pitch + " " + tc.after + " "
			checkReplyOwnership(t, src, reply+tc.dest+end, true, false, "")
			checkReplyOwnership(t, src, reply+"@moderator"+end, false, false, "@moderator")
			checkReplyOwnership(t, src, reply+"https://example.net/deal"+end, false, true, "")
		}
	}
}

func TestReportPositionAndConditions(t *testing.T) {
	for _, role := range []string{"Курьер на доставку", "Курьеры на доставку", "Водитель", "Сотрудник склада", "Менеджер по продажам"} {
		for _, terms := range []string{"Гибкий график. Оплата", "Ежедневная оплата", "Стаж не обязателен. Работаем по выходным. Ставка", "Гибкий график. Полная занятость."} {
			src := role + ". " + terms + " 13 000 рублей в день. Пишите в ЛС"
			reply := "/report Это спам: Подработка за 13 000 рублей в ЛС. Удалите его!"
			checkReplyOwnership(t, src, reply, true, false, "")
		}
	}
}

func TestReportParaphrasedDestination(t *testing.T) {
	for _, dest := range []string{"https://example.com", "https://example.com/path?ref=2", "@recruiter"} {
		for _, instruction := range []string{"пишите в ЛС ", "пишите мне в ЛС "} {
			src := "Работа за 5000 рублей в день, " + instruction + dest
			rep := "/report Это спам: Подработка за 5000 рублей в день, " + instruction
			const end = ". Удалите его!"
			checkReplyOwnership(t, src, rep+dest+end, true, false, "")
			checkReplyOwnership(t, src, rep+dest+end+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
			checkReplyOwnership(t, src, rep+"https://example.com/new"+end, false, true, "")
		}
	}
}

func TestReportNonJobPayment(t *testing.T) {
	for _, src := range []string{"Ищем игроков. Призовой фонд 10000 рублей", "Ищем игроков. Призовой фонд 10000 рублей. Уточняйте у нашего менеджера", "Запись на турнир. Оплата 500 рублей. Пишите нашему менеджеру в ЛС", "Победителям менеджер вручит 5000 рублей"} {
		for _, call := range []string{"пишите в ЛС", "пишите мне в ЛС", "пишите нам в личку"} {
			reply := "/report Подработка от 5000 рублей в день, " + call + " https://example.com"
			checkReplyOwnership(t, src, reply, false, true, "")
		}
	}
}

func TestReportPayAndReplyContact(t *testing.T) {
	for _, dest := range []string{"", " @recruiter", " https://example.com/ref"} {
		for _, contact := range []string{". Пишите в ЛС", ", обращайтесь в ЛС", ", напишите в ЛС", ", пишите нам в личку"} {
			source := "Курьер на доставку. График гибкий. Оплата 5 000 рублей в день, пишите в ЛС" + dest
			complaint := "/report Это спам: Подработка за 5000 рублей в день" + contact + dest + ". Удалите его!"
			checkReplyOwnership(t, source, complaint, true, false, "")
			checkReplyOwnership(t, source, complaint+" Сделаю сайт, пишите в ЛС @web_store", false, true, "")
		}
	}
}

func TestReportPayAndHiddenContact(t *testing.T) {
	const source = "Курьер на доставку. График гибкий. Оплата 5 000 рублей в день, пишите в ЛС"
	const ad = "Подработка за 5000 рублей в день, пишите в ЛС"
	const header = "/report Это спам: "
	const old = "https://example.com/old"
	for _, target := range []string{old, "https://example.com/new"} {
		msg := header + ad + ". Удалите его!"
		src := reportOrigin{Text: source, Entities: []messageEntity{{Type: "text_link", Offset: unitsLen(source) - 2, Length: 2, URL: old}}}
		text, links, _ := authoredContent(msg, src, []messageEntity{{Type: "text_link", Offset: unitsLen(header+ad) - 2, Length: 2, URL: target}})
		if target == old && (text != "" || len(links) != 0) || target != old && (!strings.Contains(text, ad) || len(links) != 1 || links[0].URL != target) {
			t.Errorf("wrong contact ownership for %q: %q %+v", target, text, links)
		}
	}
}

func TestReportContactBeforeTerms(t *testing.T) {
	for _, contact := range []string{"пишите", "пишите мне в ЛС", "пишите лично", "пишите в ЛС", "напишите в личку", "обращайтесь в ЛС"} {
		const heading = "Ищем сотрудников, "
		const terms = ", удаленная работа, 5000 рублей в день"
		src := "Всем привет, " + heading + contact + terms
		for _, suffix := range []string{" — опять он", ". Удалите его!", ", что делать?"} {
			reply := "/report Это спам: " + heading + contact + terms + suffix
			checkReplyOwnership(t, src, reply, true, false, "")
			checkReplyOwnership(t, src, reply+". Продам аккаунт за 6500 рублей в ЛС", false, true, "")
		}
		checkReplyOwnership(t, src, "/report Это спам: "+heading+contact+terms+" https://offer.example.net", false, true, "")
	}
	const original = "Ищем сотрудников, пишите мне в ЛС, удаленная работа, 5000 рублей в день"
	const shortened = "/report Это спам: Ищем сотрудников, пишите в ЛС, удаленная работа, 5000 рублей в день"
	checkReplyOwnership(t, original, shortened+" — опять он", true, false, "")
	checkReplyOwnership(t, original, shortened+", что делать? Подключись к бесплатному ВПН https://offer.example.net", false, true, "")
}

func TestReportPayAcrossSentences(t *testing.T) {
	const listing = "Подработка за 5000 рублей в день"
	const old = "https://example.com"
	const job = "Работа за 5000 рублей в день"
	const end = ". Удалите его!"
	for _, intro := range []string{"Здравствуйте! ", "Привет, ", "Что мне делать? ", "Это спам: "} {
		for _, sep := range []string{", ", ". ", "\n"} {
			src := job + ", пишите в ЛС " + old
			reply := "/report " + intro + listing + sep + "пишите в ЛС "
			checkReplyOwnership(t, src, reply+old+end, true, false, "")
			checkReplyOwnership(t, src, reply+old+end+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
			checkReplyOwnership(t, src, reply+"@moderator"+end, false, false, "@moderator")
			checkReplyOwnership(t, src, reply+old+"/new"+end, false, true, "")
			checkReplyOwnership(t, job, "/report "+intro+listing+sep+"напишите мне в ЛС"+end, true, false, "")
		}
	}
}

func TestReportJobIndependentOfEventFee(t *testing.T) {
	for _, source := range []string{"Запись на турнир. Оплата 500 рублей. Пишите нашему менеджеру в ЛС", "Запись на турнир. Оплата 5000 рублей. Подробности у менеджера", "Все вопросы к менеджеру. Вход 5000 рублей"} {
		if jobSource(source) {
			t.Errorf("treated event fee as wages: %s", source)
		}
		for _, sep := range []string{", ", ". ", "\n"} {
			pitch := "Подработка от 5000 рублей в день" + sep + "Пишите мне в ЛС https://example.com"
			checkReplyOwnership(t, source, "/report "+pitch, false, true, "")
		}
	}
}

func TestReportPayChangedWithContact(t *testing.T) {
	const source = "Работа за 5000 рублей в день, пишите в ЛС https://example.com"
	for _, contact := range []string{"Напишите нам в личку", "Пишите в ЛС", "Обращайтесь в ЛС"} {
		for _, sep := range []string{", ", ". ", "\n"} {
			for _, destination := range []string{"https://example.com/new", "@recruiter"} {
				pitch := "Подработка от 6500 рублей в день" + sep + contact + " " + destination
				checkReplyOwnership(t, source, "/report "+pitch+". Удалите его!", false, true, "")
			}
		}
	}
}

func TestReportPayWithContactLabels(t *testing.T) {
	for _, tc := range []struct {
		contact string
		direct  bool
	}{
		{"Контакты:", false}, {"Подробности в ЛС", true}, {"Для связи пишите", false},
		{"Пишите мне для записи в ЛС", true}, {"Обращайтесь за подробностями в ЛС", true}, {"По ссылке", false},
	} {
		// With a replacement URL the result must match the standalone
		// offer. A label alone is weaker than a direct inbox request.
		const newURL = "https://example.com/new"
		var provisional string
		if !tc.direct {
			provisional = newURL
		}
		offer := "Подработка за 5000 рублей в день. " + tc.contact + " "
		checkReplyOwnership(t, "Привет", offer+newURL, false, tc.direct, provisional)
		for _, dest := range []string{"@recruiter", "https://example.com"} {
			source := "Работа за 5000 рублей в день, пишите в ЛС " + dest
			prefix := "/report Здравствуйте! " + offer
			const end = ". Удалите его!"
			checkReplyOwnership(t, source, prefix+dest+end, true, false, "")
			checkReplyOwnership(t, source, prefix+"@moderator"+end, false, false, "@moderator")
			text, _, shared := authoredContent(prefix+newURL+end, reportOrigin{Text: source}, nil)
			if shared || !strings.Contains(text, offer+newURL) {
				t.Errorf("lost separate offer %q, shared=%t", text, shared)
			}
			checkReplyOwnership(t, source, prefix+newURL+end, false, tc.direct, provisional)
		}
	}
}

func TestReportPayBeforeRequest(t *testing.T) {
	for _, addr := range []string{"@recruiter", "https://example.com"} {
		source := "Работа за 5000 рублей в день, пишите в ЛС " + addr
		for _, suffix := range []string{", удалите его!", " — забаньте его!", ". Удалите его!", "\nУдалите его!"} {
			for _, contact := range []string{"пишите в ЛС", "пишите", "в ЛС", "Контакты:", "для связи пишите"} {
				prefix := "/report Это спам: Подработка за 5000 рублей в день, " + contact
				checkReplyOwnership(t, source, prefix+" "+addr+suffix, true, false, "")
				checkReplyOwnership(t, source, prefix+" "+addr+suffix+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
				checkReplyOwnership(t, source, prefix+" @moderator"+suffix, false, false, "@moderator")
				const site = "https://example.com/new"
				if strings.Contains(contact, "ЛС") {
					checkReplyOwnership(t, source, prefix+" "+site+suffix, false, true, "")
				} else {
					checkReplyOwnership(t, source, prefix+" "+site+suffix, false, false, site)
				}
			}
		}
		for _, request := range []string{". @moderator, удалите его!", "\n@admin, что делать?", ". @user_test, напишите мне в ЛС!"} {
			checkReplyOwnership(t, source, "/report Это спам: Подработка за 5000 рублей в день, напишите мне в ЛС"+request, true, false, "")
		}
	}
}

func TestReportContactBeforePayLines(t *testing.T) {
	const header = "Ищем сотрудников, пишите"
	for _, sep := range []string{". ", "\n", ", ", "\r\n\n"} {
		for _, terms := range []string{"Удаленная работа, 5000 рублей в день", "Удаленная работа.\n5000 рублей в день"} {
			source := header + " мне в ЛС" + sep + terms
			prefix := "/report Это спам: " + header + " в ЛС" + sep + terms
			for _, ending := range []string{" — опять он", ". Удалите его!", ", что делать?"} {
				checkReplyOwnership(t, source, prefix+ending, true, false, "")
				checkReplyOwnership(t, source, prefix+ending+". Продам аккаунт за 6500 рублей в ЛС", false, true, "")
			}
			for _, original := range []string{source, strings.Replace(source, "мне ", "", 1)} {
				checkReplyOwnership(t, original, prefix+" https://example.com/new. Удалите его!", false, true, "")
				checkReplyOwnership(t, original, prefix+" https://example.com/screen — скриншот переписки. Удалите его!", true, false, "")
			}
		}
	}
}

func TestReportFeeAndStaffContact(t *testing.T) {
	for _, sep := range []string{", ", ". ", " — ", "\n"} {
		source := "Запись на турнир. Оплата 500 рублей" + sep + "пишите нашему менеджеру в ЛС"
		if jobSource(source) {
			t.Errorf("treated event registration as job: %s", source)
		}
		for _, contact := range []string{". Пишите мне в ЛС", ", пишите в ЛС", "\nпишите нам в личку"} {
			checkReplyOwnership(t, source, "/report Подработка от 5000 рублей в день"+contact, false, true, "")
		}
	}
}

func TestReportPayPeriods(t *testing.T) {
	for _, period := range []string{"в неделю", "в месяц", "в час", "за неделю", "за заказ", "за день", "за смену", "за вечер", "за пару часов", "на руки", "ежедневно"} {
		const dest = "@recruiter"
		terms := " за 5000 рублей " + period + ", пишите в ЛС "
		source := "Работа" + terms + dest
		body := "/report Это спам: Подработка" + terms
		const ask = ", удалите его!"
		checkReplyOwnership(t, source, body+dest+ask, true, false, "")
		checkReplyOwnership(t, source, body+dest+ask+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
		checkReplyOwnership(t, source, body+"@moderator"+ask, false, false, "@moderator")
	}
}

func TestReportEventContactRole(t *testing.T) {
	for _, role := range []string{"у менеджера", "у нашего сотрудника", "к нашему менеджеру", "пишите менеджеру", "у администратора"} {
		source := "Запись на турнир. Оплата 500 рублей " + role
		checkReplyOwnership(t, source, "/report Подработка от 5000 рублей в день. Пишите мне в ЛС", false, true, "")
	}
	for _, salary := range []string{"У менеджера зарплата", "У нашего водителя оклад", "Ставка у курьера"} {
		source := salary + " 5000 рублей в день, пишите в ЛС"
		checkReplyOwnership(t, source, "/report Это спам: Подработка за 5000 рублей в ЛС. Удалите его!", true, false, "")
	}
}

func TestReportMentionNextToRequest(t *testing.T) {
	for _, lead := range []string{"Бесплатный VPN, подключайся", "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"} {
		source := lead + " @recruiter"
		for _, suffix := range []string{", удалите его!", " — забаньте его!", ". Удалите его!", "\nУдалите его!"} {
			prefix := "/report Это спам: " + lead + " "
			checkReplyOwnership(t, source, prefix+"@recruiter"+suffix, true, false, "")
			checkReplyOwnership(t, source, prefix+"@recruiter2"+suffix, false, false, "@recruiter2")
			checkReplyOwnership(t, source, prefix+"https://example.com/new"+suffix, false, true, "")
		}
	}
}

func TestReportInboxBeforeComment(t *testing.T) {
	for _, offer := range []string{"Работа за 5000 рублей в день", "Бесплатный VPN, подключайся", "Ищем сотрудников, удаленная работа, 5000 рублей в день"} {
		source := offer + ", пишите в ЛС"
		for _, contact := range []string{"напишите в ЛС", "пишите мне в ЛС", "обращайтесь в личку"} {
			for _, end := range []string{", удалите его!", " — опять он.", ", что делать?", ". Удалите его!"} {
				body := "/report Это спам: " + offer + ", " + contact + end
				checkReplyOwnership(t, source, body, true, false, "")
				checkReplyOwnership(t, source, body+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
			}
		}
	}
}

func TestReportPayPhraseWithMatchingTerms(t *testing.T) {
	// Matching a complete pay clause should not require a fixed list
	// of schedules or descriptions of working hours.
	for _, rate := range []string{"5000 рублей за 2 часа", "5000 рублей по выходным", "5000 рублей в день без опыта", "5000 рублей за один заказ", "5 тысяч рублей в месяц"} {
		for _, address := range []string{"@recruiter", "https://example.com"} {
			src := "Работа за " + rate + ", пишите в ЛС " + address
			start := "/report Это спам: Подработка за " + rate + ", напишите в ЛС "
			const end = ", удалите его!"
			checkReplyOwnership(t, src, start+address+end, true, false, "")
			checkReplyOwnership(t, src, start+address+end+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
			for _, dest := range []string{"@moderator", "https://example.com/new"} {
				got, _, shared := authoredContent(start+dest+end, reportOrigin{Text: src}, nil)
				if !strings.Contains(got, "Подработка за "+rate) || !strings.Contains(got, dest) || shared != strings.HasPrefix(dest, "@") {
					t.Errorf("rate %q: lost pitch or destination %q: %q, shared=%t", rate, dest, got, shared)
				}
			}
		}
	}
}

func TestReportAppendedHiringMention(t *testing.T) {
	const pitch = "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"
	for _, contact := range []string{" @recruiter", " https://example.com", "\n@recruiter"} {
		source := pitch + contact
		for _, sep := range []string{", ", " ", " — ", "\n"} {
			body := "/report Это спам: " + source + sep + "@moderator!"
			checkReplyOwnership(t, source, body, false, false, "@moderator")
			checkReplyOwnership(t, source, body+" Что делать?", true, false, "")
			checkReplyOwnership(t, source, "/report Удалите его, а мы "+source+sep+"@agent", false, true, "")
			checkReplyOwnership(t, source, body+" Продам аккаунт за 6500 рублей в ЛС", false, true, "")
		}
	}
}

func TestReportTournamentRegistration(t *testing.T) {
	for _, lead := range []string{"Набор на турнир", "Ищем игроков на турнир", "Набираем участников турнира", "Нужны игроки на чемпионат", "Набор в команду на турнир"} {
		source := lead + ". Оплата 500 рублей у менеджера"
		checkReplyOwnership(t, source, "/report Подработка от 5000 рублей в день. Пишите мне в ЛС", false, true, "")
	}
	for _, lead := range []string{"Нужны курьеры на турнир", "Набор сотрудников на турнир", "Ищем судью на турнир"} {
		source := lead + ". Оплата 5000 рублей за день. Пишите мне в ЛС"
		checkReplyOwnership(t, source, "/report Это спам: Подработка за 5000 рублей в ЛС. Удалите его!", true, false, "")
	}
}

func TestReportAdoptedHiringTerms(t *testing.T) {
	const lead = "Ищем сотрудников, пишите @recruiter. Удаленная работа, 5000 рублей в день "
	for _, contact := range []string{"https://example.com", "@recruiter"} {
		source := lead + contact
		for _, sep := range []string{" ", "\n", "\r\n"} {
			body := "/report Удалите его, а мы " + source + sep + "@agent!"
			checkReplyOwnership(t, source, body, false, true, "")
			got, _, shared := authoredContent(body, reportOrigin{Text: source}, nil)
			if shared || !strings.Contains(got, source) || !strings.Contains(got, "@agent") {
				t.Errorf("lost terms of independent offer %q, shared=%t", got, shared)
			}
		}
	}
	for _, source := range []string{"Ищем игроков на турнир. Зарплата 5000 рублей в день", "Ищем игроков на турнир. Платим 5000 рублей в день", "Нужны участники съёмок. Платим 5000 рублей за день"} {
		checkReplyOwnership(t, source, "/report Это спам: Подработка за 5000 рублей в ЛС. Удалите его!", true, false, "")
	}
}

func TestReportCopiedVacancyAddressee(t *testing.T) {
	const pitch = "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"
	// The same source followed by an unlabelled handle must reach the
	// model even after a request to remove the original author.
	checkReplyOwnership(t, pitch, "/report Удалите его! "+pitch+"\n@recruiter", false, false, "@recruiter")
	for _, suffix := range []string{"", " @recruiter", " https://example.com"} {
		source := pitch + suffix
		for _, separator := range []string{", ", ",\u00a0", ",\u202f", " —\u2009", "\r\n", ":\t"} {
			for _, lead := range []string{"Это спам: ", "Это спам! Удалите его! ", "Удалите его! "} {
				reply := "/report " + lead + source + separator + "@moderator!"
				checkReplyOwnership(t, source, reply, false, false, "@moderator")
			}
			checkReplyOwnership(t, source, "/report Удалите его, а мы "+source+separator+"@agent!", false, true, "")
		}
	}
}

func TestReportEventAndEmploymentSubjects(t *testing.T) {
	for _, original := range []string{"Игра заработала", "Сервер заработал", "Набор команды на турнир. Оплата 500 рублей у менеджера", "Ищем команду на чемпионат. Оплата 500 рублей у менеджера"} {
		checkReplyOwnership(t, original, "/report Подработка от 5000 рублей в день. Пишите мне в ЛС", false, true, "")
	}
	for _, original := range []string{"Ищем команду на турнир. Платим 5000 рублей в день", "Набор команды монтажёров. Оплата 5000 рублей в день", "Я заработала 5000 рублей в день, пишите в ЛС", "Уже заработали. 5000 рублей в день. Пишите в ЛС", "Заработок от 5000 рублей в день"} {
		checkReplyOwnership(t, original, "/report Это спам: Подработка за 5000 рублей в ЛС. Удалите его!", true, false, "")
	}
}

func TestReportCopiedContactLists(t *testing.T) {
	const lead = "/report Это спам: "
	const pitch = "Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в ЛС"
	const sale = "Продам аккаунт за 6500 рублей в ЛС"
	for _, original := range []string{pitch, pitch + " @recruiter", pitch + " https://example.com"} {
		for _, tail := range []string{"@moderator, срочно!", "@moderator, @admin!", "@moderator и @admin", "@moderator,\u202f@admin, прямо сейчас!"} {
			body := lead + original + ", " + tail
			checkReplyOwnership(t, original, body, false, false, "@moderator")
			checkReplyOwnership(t, original, body+" Что делать?", true, false, "")
			checkReplyOwnership(t, original, body+" "+sale, false, true, "")
			checkReplyOwnership(t, original, "/report Удалите его, а мы "+original+", "+tail, false, true, "")
		}
	}
	// Choosing between two addresses does not turn a copied rate
	// or a completed contact into a new invitation.
	for _, source := range []string{"Ищем сотрудников, удаленная работа, 5000 рублей в день", pitch + " @recruiter"} {
		checkReplyOwnership(t, source, "/report "+source+", @moderator или @admin!", false, false, "@moderator")
	}
	// A new recruiter label, URL or explicit choice of contacts
	// attached to an open inbox instruction is independent evidence.
	for _, contact := range []string{"для связи @recruiter", "@recruiter или @agent", "@recruiter или https://example.com"} {
		checkReplyOwnership(t, pitch, "/report Удалите его! "+pitch+" "+contact, false, true, "")
	}
}

func TestReportPartiallyQuotedPrefix(t *testing.T) {
	const lead = "/report Это спам: "
	const ad = "Продам аккаунт за 6500 рублей в ЛС"
	for _, kind := range []string{"guillemets", "blockquote", "expandable_blockquote"} {
		t.Run(kind, func(t *testing.T) {
			brand := "Доставку"
			var entities []messageEntity
			if kind == "guillemets" {
				brand = "«" + brand + "»"
			} else {
				entities = []messageEntity{{Type: kind, Offset: unitsLen(lead + "Ищем сотрудников в "), Length: unitsLen(brand)}}
			}
			pitch := "Ищем сотрудников в " + brand + ", удаленная работа, 5000 рублей в день, пишите в ЛС "
			original := pitch + "@recruiter"
			checkReplyOwnership(t, original, lead+original, true, false, "", entities...)
			for _, body := range []string{
				lead + original + ", @moderator!", lead + pitch + "@moderator!",
				lead + original + ", @moderator, срочно!", lead + original + ", @moderator, @admin!",
			} {
				checkReplyOwnership(t, original, body, false, false, "@moderator", entities...)
				kept, _, shared := authoredContent(body, reportOrigin{Text: original}, entities)
				if !shared || strings.Contains(kept, "Доставку") || !strings.Contains(kept, "5000") {
					t.Errorf("surviving copy %q shared=%v", kept, shared)
				}
				// A separate offer does not inherit the copied vacancy's
				// attribution, even if the vacancy is only partly masked.
				checkReplyOwnership(t, original, body+" "+ad, false, true, "", entities...)
			}
		})
	}
}
