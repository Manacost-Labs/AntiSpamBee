package moderation

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"antispambee/internal/detection"
	"antispambee/internal/events"
)

const ReasonModeratorCommand = "MODERATOR_COMMAND"

type commandStore interface {
	terminalRecorder
	RecordUserReport(context.Context, string, int64, int64, int64, int64) (bool, error)
	IsAuthorizedSenderChat(context.Context, string, int64, int64) (bool, error)
	GetCommunityPolicy(context.Context, string, int64, int64) (CommunityPolicy, error)
	ListCommunityPoliciesForModerator(context.Context, string, int64) ([]CommunityPolicy, error)
	ListModerationHistory(context.Context, string, int64) ([]HistoryEntry, error)
}

type reviewRecoveryStore interface {
	RecoverPendingReviewsForChat(context.Context, string, int64, int64) (int, error)
}

type commandTelegram interface {
	GetChatMemberStatus(context.Context, int64, int64) (string, error)
	GetChatTitle(context.Context, int64) (string, error)
	SendMessage(context.Context, int64, string) error
	SendMessageWithURLButton(context.Context, int64, string, string, string) error
}

type eventProcessor interface {
	Process(context.Context, events.TelegramUpdate) error
}

// CommandRouter handles the minimal Telegram-native moderator UI and delegates
// ordinary updates to the detector processor.
type CommandRouter struct {
	botUsername     string
	store           commandStore
	telegram        commandTelegram
	fallback        eventProcessor
	moderatorChatID int64
	addToGroupURL   string
	now             func() time.Time
}

func NewCommandRouter(
	store commandStore,
	telegram commandTelegram,
	fallback eventProcessor,
	moderatorChatID int64,
	botUsername string,
) (*CommandRouter, error) {
	if store == nil || telegram == nil || fallback == nil {
		return nil, fmt.Errorf("command store, Telegram client, and fallback processor are required")
	}
	addToGroupURL, err := botAddToGroupURL(botUsername)
	if err != nil {
		return nil, err
	}
	return &CommandRouter{
		botUsername: botUsername,
		store:       store, telegram: telegram, fallback: fallback,
		moderatorChatID: moderatorChatID, addToGroupURL: addToGroupURL, now: time.Now,
	}, nil
}

func (r *CommandRouter) Process(ctx context.Context, event events.TelegramUpdate) error {
	if handled, err := r.processReviewCallback(ctx, event); handled {
		return err
	}
	if chatID, adminID, ok := botAddedToCommunity(event.Payload); ok {
		return r.recordCommand(ctx, event, nil, CommandCommit{Mutation: CommandMutation{ChatID: chatID, ModeratorUserID: adminID}})
	}
	command, ok := parseCommand(event.Payload)
	if !ok || (command.Addressee != "" && !strings.EqualFold(command.Addressee, r.botUsername)) {
		return r.fallback.Process(ctx, event)
	}
	switch command.Name {
	case "start", "help":
		if err := r.recordCommand(ctx, event, nil); err != nil {
			return err
		}
		if command.ChatType == "private" && command.SenderID > 0 {
			r.recoverModeratorReviews(ctx, event.TenantID, command.SenderID, nil)
		}
		return r.telegram.SendMessageWithURLButton(
			ctx, command.ChatID, commandHelp(), "➕ Добавить в группу", r.addToGroupURL,
		)
	case "report":
		if command.ReplyUserID <= 0 || command.ReplyMessageID <= 0 {
			return r.respondToInvalidCommand(ctx, event, command.ChatID, "Ответьте командой /report на подозрительное сообщение.")
		}
		inserted, err := r.store.RecordUserReport(ctx, event.TenantID, command.ChatID, command.SenderID, command.ReplyUserID, command.ReplyMessageID)
		if err != nil {
			return fmt.Errorf("record user report: %w", err)
		}
		// The unique report row permits one immediate moderator alert. Queue the
		// group receipt separately so a send failure cannot repeat that alert.
		ack := "Жалоба уже зарегистрирована."
		if inserted {
			ack = "Жалоба сохранена. Уведомить модератора не удалось."
			if r.notifyReport(ctx, event.TenantID, command) {
				ack = "Жалоба сохранена и передана модератору."
			}
		}
		return r.recordCommand(ctx, event, nil, CommandCommit{Replies: []CommandReply{{ChatID: command.ChatID, Text: ack}}})
	case "status":
		if command.ChatType == "private" {
			return r.handlePersonalStatus(ctx, event, command)
		}
		if ok, err := r.requireAdmin(ctx, event.TenantID, command); err != nil {
			return err
		} else if !ok {
			return r.respondToInvalidCommand(ctx, event, command.ChatID, "Эта команда доступна только администраторам.")
		}
		policy, err := r.store.GetCommunityPolicy(ctx, event.TenantID, command.ChatID, command.SenderID)
		if err != nil {
			return err
		}
		if err := r.recordCommand(ctx, event, nil); err != nil {
			return err
		}
		return r.telegram.SendMessage(ctx, command.ChatID, fmt.Sprintf(
			"AntiSpamBee: уровень %s, автоматические действия: %t, автобан: %t.",
			policy.ProtectionLevel, policy.AutomaticActionsEnabled, policy.AutobanEnabled,
		))
	case "link":
		return r.handleLink(ctx, event, command)
	case "history":
		return r.handleHistory(ctx, event, command)
	case "protection":
		return r.handleProtection(ctx, event, command)
	case "allow", "unallow":
		return r.handleAllowlist(ctx, event, command, command.Name == "allow")
	case "ban", "mute", "unban", "warn":
		return r.handleModeratorAction(ctx, event, command)
	default:
		return r.fallback.Process(ctx, event)
	}
}

// A report is an alert, never authorization to delete or ban. Keep the
// reporter's identity in the database, out of the Telegram notification.
func (r *CommandRouter) notifyReport(ctx context.Context, tenantID string, command parsedCommand) bool {
	recipient := r.moderatorChatID
	if recipient == 0 {
		if command.ChatID >= 0 {
			return false
		}
		policy, err := r.store.GetCommunityPolicy(ctx, tenantID, command.ChatID, command.SenderID)
		if err != nil || policy.ModeratorChatID <= 0 {
			return false
		}
		recipient = policy.ModeratorChatID
		status, err := r.telegram.GetChatMemberStatus(ctx, command.ChatID, recipient)
		if err != nil || (status != "administrator" && status != "creator") {
			return false
		}
	}
	text := fmt.Sprintf("Новая жалоба на сообщение №%d в чате %d.", command.ReplyMessageID, command.ChatID)
	if group, ok := strings.CutPrefix(strconv.FormatInt(command.ChatID, 10), "-100"); command.ChatType == "supergroup" && ok && group != "" {
		text = fmt.Sprintf("Новая жалоба на сообщение https://t.me/c/%s/%d", group, command.ReplyMessageID)
	}
	return r.telegram.SendMessage(ctx, recipient, text) == nil
}

func (r *CommandRouter) handleLink(ctx context.Context, event events.TelegramUpdate, command parsedCommand) error {
	if command.ChatType == "private" {
		parts := strings.Split(command.Argument, ":")
		chatID, err := strconv.ParseInt(parts[0], 10, 64)
		senderChatID := int64(0)
		if len(parts) == 2 {
			senderChatID, err = strconv.ParseInt(parts[1], 10, 64)
		}
		if err != nil || len(parts) != 2 || chatID == 0 || senderChatID == 0 || command.SenderID <= 0 {
			return r.respondToInvalidCommand(ctx, event, command.ChatID, "Использование: /link CHAT_ID:SENDER_CHAT_ID. Сначала отправьте /link от имени нужной группы.")
		}
		status, err := r.telegram.GetChatMemberStatus(ctx, chatID, command.SenderID)
		if err != nil {
			return r.respondToInvalidCommand(ctx, event, command.ChatID, "Не удалось проверить ваши права в этой группе. Убедитесь, что бот — администратор группы.")
		}
		if status != "administrator" && status != "creator" {
			return r.respondToInvalidCommand(ctx, event, command.ChatID, "Ваш личный аккаунт должен быть администратором этой группы.")
		}
		title, err := r.telegram.GetChatTitle(ctx, chatID)
		if err != nil || strings.TrimSpace(title) == "" {
			title = fmt.Sprintf("Группа %d", chatID)
		}
		return r.recordCommand(ctx, event, nil, CommandCommit{
			Mutation: CommandMutation{ChatID: chatID, ModeratorUserID: command.SenderID, SenderChatID: senderChatID},
			Replies:  []CommandReply{{ChatID: command.ChatID, Text: "Группа привязана: " + title}},
		})
	}
	if (command.ChatType != "group" && command.ChatType != "supergroup") || !command.SentAsChat {
		return r.respondToInvalidCommand(ctx, event, command.ChatID, "Эту команду отправьте от имени группы.")
	}
	if err := r.recordCommand(ctx, event, nil); err != nil {
		return err
	}
	return r.telegram.SendMessage(ctx, command.ChatID, fmt.Sprintf(
		"Чтобы привязать эту группу к личному кабинету, отправьте боту в ЛС: /link %d:%d",
		command.ChatID, command.SenderChatID,
	))
}

func (r *CommandRouter) handlePersonalStatus(ctx context.Context, event events.TelegramUpdate, command parsedCommand) error {
	if command.SenderID <= 0 {
		return r.respondToInvalidCommand(ctx, event, command.ChatID, "Не удалось определить ваш аккаунт Telegram.")
	}
	policies, err := r.store.ListCommunityPoliciesForModerator(ctx, event.TenantID, command.SenderID)
	if err != nil {
		return err
	}
	if err := r.recordCommand(ctx, event, nil); err != nil {
		return err
	}
	r.recoverModeratorReviews(ctx, event.TenantID, command.SenderID, policies)
	if len(policies) == 0 {
		return r.telegram.SendMessage(ctx, command.ChatID, "У вас пока нет подключённых групп. Добавьте бота в группу как администратор.")
	}
	lines := []string{"Ваши группы:"}
	for _, policy := range policies {
		title, err := r.telegram.GetChatTitle(ctx, policy.ChatID)
		if err != nil || strings.TrimSpace(title) == "" {
			title = fmt.Sprintf("Группа %d", policy.ChatID)
		}
		lines = append(lines, fmt.Sprintf(
			"%s: уровень %s, автоматические действия: %t, автобан: %t.\nЖурнал: /history %d",
			title, policy.ProtectionLevel, policy.AutomaticActionsEnabled, policy.AutobanEnabled, policy.ChatID,
		))
	}
	return r.telegram.SendMessage(ctx, command.ChatID, strings.Join(lines, "\n"))
}

func (r *CommandRouter) recoverModeratorReviews(ctx context.Context, tenantID string, moderatorID int64, policies []CommunityPolicy) {
	recovery, ok := r.store.(reviewRecoveryStore)
	if !ok || tenantID == "" || moderatorID <= 0 {
		return
	}
	if policies == nil {
		var err error
		policies, err = r.store.ListCommunityPoliciesForModerator(ctx, tenantID, moderatorID)
		if err != nil {
			slog.Warn("list moderator chats for review recovery", "error", err)
			return
		}
	}
	for _, policy := range policies {
		status, err := r.telegram.GetChatMemberStatus(ctx, policy.ChatID, moderatorID)
		if err != nil || (status != "administrator" && status != "creator") {
			continue
		}
		if _, err := recovery.RecoverPendingReviewsForChat(ctx, tenantID, policy.ChatID, moderatorID); err != nil {
			slog.Warn("recover failed review cards for moderator", "error", err)
		}
	}
}

func botAddedToCommunity(payload json.RawMessage) (int64, int64, bool) {
	type user struct {
		ID int64 `json:"id"`
	}
	type member struct {
		Status string `json:"status"`
	}
	var update struct {
		MyChatMember *struct {
			From *user `json:"from"`
			Chat *struct {
				ID   int64  `json:"id"`
				Type string `json:"type"`
			} `json:"chat"`
			OldChatMember *member `json:"old_chat_member"`
			NewChatMember *member `json:"new_chat_member"`
		} `json:"my_chat_member"`
	}
	if json.Unmarshal(payload, &update) != nil || update.MyChatMember == nil ||
		update.MyChatMember.From == nil || update.MyChatMember.Chat == nil ||
		update.MyChatMember.OldChatMember == nil || update.MyChatMember.NewChatMember == nil {
		return 0, 0, false
	}
	change := update.MyChatMember
	if change.From.ID <= 0 || change.Chat.ID == 0 ||
		(change.Chat.Type != "group" && change.Chat.Type != "supergroup" && change.Chat.Type != "channel") ||
		(change.OldChatMember.Status != "left" && change.OldChatMember.Status != "kicked") ||
		(change.NewChatMember.Status != "member" && change.NewChatMember.Status != "administrator") {
		return 0, 0, false
	}
	return change.Chat.ID, change.From.ID, true
}

type parsedCommand struct {
	Addressee      string
	Name           string
	Argument       string
	ChatID         int64
	ChatType       string
	SenderID       int64
	SenderChatID   int64
	SenderChatType string
	SentAsChat     bool
	MessageID      int64
	ReplyUserID    int64
	ReplyMessageID int64
}

func parseCommand(payload json.RawMessage) (parsedCommand, bool) {
	type user struct {
		ID int64 `json:"id"`
	}
	type chat struct {
		ID   int64  `json:"id"`
		Type string `json:"type"`
	}
	type reply struct {
		reportOrigin
		MessageID int64 `json:"message_id"`
		From      *user `json:"from"`
	}
	var update struct {
		Message *struct {
			MessageID      int64           `json:"message_id"`
			Text           string          `json:"text"`
			From           *user           `json:"from"`
			Chat           *chat           `json:"chat"`
			SenderChat     *chat           `json:"sender_chat"`
			ReplyToMessage *reply          `json:"reply_to_message"`
			Markup         json.RawMessage `json:"reply_markup"`
			Entities       []messageEntity `json:"entities"`
		} `json:"message"`
	}
	if json.Unmarshal(payload, &update) != nil || update.Message == nil || update.Message.Chat == nil {
		return parsedCommand{}, false
	}
	// Telegram represents an anonymous administrator as sender_chat. Depending
	// on the client and linked-discussion setup that identity may be the current
	// group, another group, or its channel; all three are intentional group-side
	// moderator commands.
	sentAsChat := update.Message.SenderChat != nil && update.Message.SenderChat.ID != 0
	if update.Message.From == nil && !sentAsChat {
		return parsedCommand{}, false
	}
	fields := strings.Fields(strings.TrimSpace(update.Message.Text))
	if len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
		return parsedCommand{}, false
	}
	name, addressee, tagged := strings.Cut(strings.ToLower(fields[0][1:]), "@")
	if tagged && addressee == "" {
		return parsedCommand{}, false
	}
	// Group commands accept only the documented arguments. A command prefix
	// must not let a public ad skip moderation or execute an admin action.
	if update.Message.Chat.Type != "private" && len(update.Message.Markup) > 0 {
		return parsedCommand{}, false
	}
	if name == "report" && len(fields) > 1 {
		var original reportOrigin
		if reply := update.Message.ReplyToMessage; reply != nil {
			original = reply.reportOrigin
		}
		if remaining, _, _ := authoredContent(update.Message.Text, original, update.Message.Entities); remaining == "" {
			fields = fields[:1]
		}
	}
	if update.Message.Chat.Type != "private" && len(fields) > 1 {
		if len(fields) != 2 {
			return parsedCommand{}, false
		}
		arg := strings.ToUpper(fields[1])
		switch name {
		case "start":
			if arg != "SETUP" {
				return parsedCommand{}, false
			}
		case "unban":
			if id, err := strconv.ParseInt(arg, 10, 64); err != nil || id <= 0 {
				return parsedCommand{}, false
			}
		case "protection":
			if arg != "OBSERVE" && arg != "SOFT" && arg != "STANDARD" && arg != "STRICT" {
				return parsedCommand{}, false
			}
		default:
			return parsedCommand{}, false
		}
	}
	command := parsedCommand{
		Name: name, Addressee: addressee, ChatID: update.Message.Chat.ID,
		ChatType: update.Message.Chat.Type, SentAsChat: sentAsChat, MessageID: update.Message.MessageID,
	}
	if update.Message.From != nil {
		command.SenderID = update.Message.From.ID
	}
	if update.Message.SenderChat != nil {
		command.SenderChatID = update.Message.SenderChat.ID
		command.SenderChatType = update.Message.SenderChat.Type
	}
	if len(fields) > 1 {
		command.Argument = strings.ToUpper(fields[1])
	}
	if reply := update.Message.ReplyToMessage; reply != nil && reply.From != nil {
		command.ReplyUserID = reply.From.ID
		command.ReplyMessageID = reply.MessageID
	}
	slog.Info("moderator command received",
		"command", command.Name,
		"chat_type", command.ChatType,
		"sent_as_chat", command.SentAsChat,
		"sender_chat_id", command.SenderChatID,
		"sender_chat_type", command.SenderChatType,
	)
	return command, true
}

func (r *CommandRouter) handleProtection(ctx context.Context, event events.TelegramUpdate, command parsedCommand) error {
	if ok, err := r.requireAdmin(ctx, event.TenantID, command); err != nil {
		return err
	} else if !ok {
		return r.respondToInvalidCommand(ctx, event, command.ChatID, "Эта команда доступна только администраторам.")
	}
	valid := map[string]bool{"OBSERVE": true, "SOFT": true, "STANDARD": true, "STRICT": true}
	if !valid[command.Argument] {
		return r.respondToInvalidCommand(ctx, event, command.ChatID, "Использование: /protection observe|soft|standard|strict")
	}
	mutation := CommandMutation{ChatID: command.ChatID, ProtectionLevel: command.Argument}
	if command.SenderID > 0 && command.SenderChatID == 0 {
		mutation.ModeratorUserID = command.SenderID
	}
	return r.recordCommand(ctx, event, nil, CommandCommit{
		Mutation: mutation,
		Replies:  []CommandReply{{ChatID: command.ChatID, Text: "Уровень защиты установлен: " + command.Argument}},
	})
}

func (r *CommandRouter) handleAllowlist(ctx context.Context, event events.TelegramUpdate, command parsedCommand, allowed bool) error {
	if ok, err := r.requireAdmin(ctx, event.TenantID, command); err != nil {
		return err
	} else if !ok {
		return r.respondToInvalidCommand(ctx, event, command.ChatID, "Эта команда доступна только администраторам.")
	}
	if command.ReplyUserID <= 0 {
		return r.respondToInvalidCommand(ctx, event, command.ChatID, "Ответьте этой командой на сообщение пользователя.")
	}
	addedBy := command.SenderID
	if command.SenderChatID != 0 {
		addedBy = command.SenderChatID
	}
	return r.recordCommand(ctx, event, nil, CommandCommit{
		Mutation: CommandMutation{ChatID: command.ChatID, Allowlist: &AllowlistChange{UserID: command.ReplyUserID, AddedBy: addedBy, Allowed: allowed}},
		Replies:  []CommandReply{{ChatID: command.ChatID, Text: "Allowlist обновлён."}},
	})
}

func (r *CommandRouter) handleModeratorAction(ctx context.Context, event events.TelegramUpdate, command parsedCommand) error {
	if ok, err := r.requireAdmin(ctx, event.TenantID, command); err != nil {
		return err
	} else if !ok {
		return r.respondToInvalidCommand(ctx, event, command.ChatID, "Эта команда доступна только администраторам.")
	}
	targetUserID := command.ReplyUserID
	targetMessageID := command.ReplyMessageID
	if command.Name == "unban" && targetUserID <= 0 {
		parsed, err := strconv.ParseInt(command.Argument, 10, 64)
		if err == nil && parsed > 0 {
			targetUserID = parsed
			targetMessageID = command.MessageID
		}
	}
	if targetUserID <= 0 || targetMessageID <= 0 {
		return r.respondToInvalidCommand(ctx, event, command.ChatID, "Ответьте этой командой на сообщение пользователя.")
	}
	status, err := r.telegram.GetChatMemberStatus(ctx, command.ChatID, targetUserID)
	if err != nil {
		return err
	}
	if command.Name != "unban" && (status == "administrator" || status == "creator") {
		return r.respondToInvalidCommand(ctx, event, command.ChatID, "Нельзя применить действие к администратору или владельцу.")
	}
	if command.Name == "warn" {
		return r.recordCommand(ctx, event, nil, CommandCommit{Replies: []CommandReply{{ChatID: command.ChatID, Text: fmt.Sprintf("Предупреждение пользователю %d от модератора.", targetUserID)}}})
	}
	actionType := ActionBanUser
	untilDate := int64(0)
	if command.Name == "mute" {
		actionType = ActionMuteUser
		untilDate = r.now().Add(time.Hour).Unix()
	}
	if command.Name == "unban" {
		actionType = ActionUnbanUser
	}
	target := ActionTarget{
		Kind: TargetMessage, ChatID: command.ChatID,
		UserID: targetUserID, MessageID: targetMessageID,
	}
	action := &ActionRequest{
		Type: actionType, Target: target, UntilDate: untilDate,
		IdempotencyKey: actionIdempotencyKey(event.EventID, actionType, target),
	}
	return r.recordCommand(ctx, event, action, CommandCommit{Replies: []CommandReply{{ChatID: command.ChatID, Text: "Действие поставлено в безопасную очередь."}}})
}

func (r *CommandRouter) requireAdmin(ctx context.Context, tenantID string, command parsedCommand) (bool, error) {
	if command.ChatType != "group" && command.ChatType != "supergroup" {
		return false, nil
	}
	if command.SentAsChat {
		return r.store.IsAuthorizedSenderChat(ctx, tenantID, command.ChatID, command.SenderChatID)
	}
	if command.SenderID <= 0 {
		return false, nil
	}
	status, err := r.telegram.GetChatMemberStatus(ctx, command.ChatID, command.SenderID)
	if err != nil {
		return false, err
	}
	return status == "administrator" || status == "creator", nil
}

func (r *CommandRouter) respondToInvalidCommand(ctx context.Context, event events.TelegramUpdate, chatID int64, message string) error {
	if err := r.recordCommand(ctx, event, nil); err != nil {
		return err
	}
	return r.telegram.SendMessage(ctx, chatID, message)
}

func (r *CommandRouter) recordCommand(ctx context.Context, event events.TelegramUpdate, action *ActionRequest, commits ...CommandCommit) error {
	score, confidence := 0.0, 1.0
	signal := detection.Signal{
		SchemaVersion: "1", Detector: "system.command", DetectorVersion: "command-v1",
		Category: "system.command", Status: detection.StatusAvailable,
		Score: &score, Confidence: &confidence, Severity: detection.SeverityInfo,
		EvidenceCoverage: 1, ReasonCodes: []string{ReasonModeratorCommand},
		MatchedRules: []string{}, CreatedAt: r.now().UTC(),
	}
	decision := Decision{
		RiskScore: 0, DecisionConfidence: 1, EvidenceCoverage: 1,
		RecommendedAction: ActionAllow, AuthorizedAction: ActionAllow,
		AuthorizationReason: ReasonModeratorCommand,
	}
	state := ProcessedAllow
	if action != nil {
		state = DecidedPendingAction
		decision.RecommendedAction = action.Type
		decision.AuthorizedAction = action.Type
	}
	actions := []ActionRequest{}
	if action != nil {
		actions = actionRequestsFor(event.EventID, action.Type, action.Target)
		for index := range actions {
			if actions[index].Type == action.Type {
				actions[index].UntilDate = action.UntilDate
			}
		}
	}
	var evidence *Evidence
	if action != nil {
		var update struct {
			Message struct {
				Reply json.RawMessage `json:"reply_to_message"`
			} `json:"message"`
		}
		_ = json.Unmarshal(event.Payload, &update)
		reply, _ := json.Marshal(struct {
			Message json.RawMessage `json:"message"`
		}{update.Message.Reply})
		evidence = newEvidence(action.Target, messageContent(reply), detection.Profile{}, []detection.Signal{signal}, decision, CommunityPolicy{}, false)
		evidence.AuthorUsername = messageAuthorUsername(reply)
	}
	outcome := Outcome{
		State: state, Signals: []detection.Signal{signal}, Decision: decision, Actions: actions, Evidence: evidence,
	}
	if len(commits) > 0 {
		outcome.Command = &commits[0]
	}
	return r.store.RecordTerminal(ctx, event, outcome)
}

func commandHelp() string {
	return `🐝 AntiSpamBee — защита группы от рекламы и спама.

Для участников:
/report — пожаловаться ответом на сообщение
/help — открыть этот справочник

Для администраторов:
/status — текущий режим защиты
/history CHAT_ID — последние решения и сообщения (в ЛС, хранение 30 дней)
/link — привязать группу к личному кабинету
/protection observe — только наблюдение
/protection soft — ручная модерация
/protection standard — удаление рекламы без автобана
/protection strict — удаление рекламы; автобан за подтверждённый запрещённый канал в профиле
/allow и /unallow — добавить или убрать автора из исключений
/warn — предупредить автора
/mute — ограничить автора на 1 час
/ban — заблокировать автора
/unban USER_ID — снять блокировку

/report, /allow, /unallow, /warn, /mute и /ban отправляйте ответом на сообщение пользователя.`
}

func botAddToGroupURL(username string) (string, error) {
	if len(username) < 5 || len(username) > 32 {
		return "", fmt.Errorf("valid Telegram bot username is required")
	}
	for _, char := range username {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '_' {
			continue
		}
		return "", fmt.Errorf("valid Telegram bot username is required")
	}
	return "https://t.me/" + username + "?startgroup=setup&admin=delete_messages+restrict_members", nil
}
