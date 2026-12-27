package telegramapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"antispambee/internal/detection"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func TestClientNeverIncludesBotTokenInNetworkErrors(t *testing.T) {
	for _, download := range []bool{false, true} {
		t.Run(fmt.Sprintf("download=%v", download), func(t *testing.T) {
			const token = "fixture-private-token"
			networkErr := errors.New("network is unavailable")
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				if download && strings.HasSuffix(request.URL.Path, "/getFile") {
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"ok":true,"result":{"file_path":"photo.jpg"}}`))}, nil
				}
				return nil, networkErr
			})
			client, err := NewClient(ClientConfig{Token: token, BaseURL: "https://example.com", HTTPClient: &http.Client{Transport: transport}})
			if err != nil {
				t.Fatal(err)
			}
			if download {
				_, err = client.DownloadFile(context.Background(), "file-id", 1024)
			} else {
				_, err = client.GetChatMemberStatus(context.Background(), -1001, 42)
			}
			if err == nil || strings.Contains(err.Error(), token) {
				t.Fatal("network error exposes the bot token")
			}
			if !errors.Is(err, networkErr) {
				t.Fatal("redaction must retain the original error for retry handling")
			}
		})
	}
}

func TestClientFetchProfileIncludesPersonalChannelPosts(t *testing.T) {
	requests := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		var body struct {
			ChatID int64 `json:"chat_id"`
			UserID int64 `json:"user_id"`
			Limit  int   `json:"limit"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode request: %v", err)
		}

		switch {
		case r.URL.Path == "/botsecret/getChat" && body.ChatID == 8373323792:
			_, _ = w.Write([]byte(`{"ok":true,"result":{"id":8373323792,"type":"private","username":"Kristinana04Alekseeva","bio":"Добрая, но не для всех","personal_chat":{"id":-1009001,"type":"channel","title":"И там и здесь","username":"job_offer"}}}`))
		case r.URL.Path == "/botsecret/getChat" && body.ChatID == -1009001:
			_, _ = w.Write([]byte(`{"ok":true,"result":{"id":-1009001,"type":"channel","title":"И там и здесь","username":"job_offer","description":"Нужны сотрудники на частичную занятость"}}`))
		case r.URL.Path == "/botsecret/getUserPersonalChatMessages" && body.UserID == 8373323792 && body.Limit == 5:
			_, _ = w.Write([]byte(`{"ok":true,"result":[{"message_id":1,"text":"Пишите в личку"},{"message_id":2,"caption":"Свободный график","photo":[{"file_id":"sized-preview","file_size":1500000,"width":640,"height":480},{"file_id":"oversize-preview","file_size":3000000,"width":1280,"height":960}]},{"message_id":3,"audio":{"file_id":"song"}},{"message_id":4,"channel_chat_created":true},{"message_id":5,"new_chat_photo":[{"file_id":"channel-photo"}]},{"message_id":6,"new_chat_title":"Коллекция 18+"},{"message_id":7,"pinned_message":{"message_id":1,"text":"Пишите в личку"}},{"message_id":8,"delete_chat_photo":true},{"message_id":9,"message_auto_delete_timer_changed":{"message_auto_delete_time":86400}}]}`))
		default:
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	client, err := NewClient(ClientConfig{
		Token:      "secret",
		BaseURL:    server.URL,
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}

	profile, err := client.FetchProfile(context.Background(), 8373323792)
	if err != nil {
		t.Fatalf("FetchProfile() error = %v", err)
	}

	want := detection.Profile{
		Username: "Kristinana04Alekseeva",
		Bio:      "Добрая, но не для всех",
		PersonalChannel: &detection.PersonalChannel{
			Title:              "И там и здесь",
			Username:           "job_offer",
			Description:        "Нужны сотрудники на частичную занятость",
			RecentPosts:        []string{"Пишите в личку", "Свободный график", ""},
			RecentPostImageIDs: []string{"", "sized-preview"},
		},
	}
	if !reflect.DeepEqual(profile, want) {
		t.Fatalf("profile = %#v, want %#v", profile, want)
	}
	if len(requests) != 3 {
		t.Fatalf("requests = %v, want 3 requests", requests)
	}
}

func TestClientFetchProfileStopsWithoutPersonalChannel(t *testing.T) {
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestCount++
		_, _ = w.Write([]byte(`{"ok":true,"result":{"id":42,"type":"private","username":"ordinary_user"}}`))
	}))
	defer server.Close()

	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	profile, err := client.FetchProfile(context.Background(), 42)
	if err != nil {
		t.Fatalf("FetchProfile() error = %v", err)
	}

	if profile.PersonalChannel != nil {
		t.Fatalf("personal channel = %#v, want nil", profile.PersonalChannel)
	}
	if requestCount != 1 {
		t.Fatalf("request count = %d, want 1", requestCount)
	}
}

func TestClientFetchProfileReturnsTelegramError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`))
	}))
	defer server.Close()

	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	if _, err := client.FetchProfile(context.Background(), 42); err == nil {
		t.Fatal("FetchProfile() succeeded, want Telegram API error")
	}
}

func TestClientDownloadsTelegramFileWithinLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/botsecret/getFile":
			_, _ = w.Write([]byte(`{"ok":true,"result":{"file_id":"image","file_size":5,"file_path":"photos/ad.jpg"}}`))
		case "/file/botsecret/photos/ad.jpg":
			_, _ = w.Write([]byte("image"))
		default:
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}

	data, err := client.DownloadFile(context.Background(), "image", 10)
	if err != nil {
		t.Fatalf("DownloadFile() error = %v", err)
	}
	if string(data) != "image" {
		t.Fatalf("DownloadFile() data = %q", data)
	}
}

func TestClientRejectsTelegramFileAboveLimitBeforeDownload(t *testing.T) {
	downloaded := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/botsecret/getFile" {
			_, _ = w.Write([]byte(`{"ok":true,"result":{"file_id":"image","file_size":11,"file_path":"photos/ad.jpg"}}`))
			return
		}
		downloaded = true
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := client.DownloadFile(context.Background(), "image", 10); err == nil {
		t.Fatal("DownloadFile() error = nil, want size limit error")
	}
	if downloaded {
		t.Fatal("oversized Telegram file was downloaded")
	}
}

func TestClientBanChatMember(t *testing.T) {
	var requestBody struct {
		ChatID int64 `json:"chat_id"`
		UserID int64 `json:"user_id"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/banChatMember" {
			t.Fatalf("path = %q, want banChatMember", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&requestBody); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	defer server.Close()

	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	if err := client.BanChatMember(context.Background(), -100777, 42); err != nil {
		t.Fatalf("BanChatMember() error = %v", err)
	}

	if requestBody.ChatID != -100777 || requestBody.UserID != 42 {
		t.Fatalf("request body = %#v", requestBody)
	}
}

func TestClientUnbanChatMember(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/unbanChatMember" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.UnbanChatMember(context.Background(), -100777, 42); err != nil {
		t.Fatalf("UnbanChatMember() error = %v", err)
	}
}

func TestClientDeleteMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/deleteMessage" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		var request struct {
			ChatID    int64 `json:"chat_id"`
			MessageID int64 `json:"message_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.ChatID != -100123 || request.MessageID != 77 {
			t.Fatalf("request = %#v", request)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	defer server.Close()

	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteMessage(context.Background(), -100123, 77); err != nil {
		t.Fatalf("DeleteMessage() error = %v", err)
	}
}

func TestClientDeleteMessageReaction(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/deleteMessageReaction" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		var request struct {
			ChatID    int64 `json:"chat_id"`
			MessageID int64 `json:"message_id"`
			UserID    int64 `json:"user_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.ChatID != -100123 || request.MessageID != 77 || request.UserID != 42 {
			t.Fatalf("request = %#v", request)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	defer server.Close()

	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteMessageReaction(context.Background(), -100123, 77, 42); err != nil {
		t.Fatalf("DeleteMessageReaction() error = %v", err)
	}
}

func TestClientGetChatMemberStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/getChatMember" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"status":"administrator","user":{"id":42,"is_bot":false,"first_name":"A"}}}`))
	}))
	defer server.Close()

	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	status, err := client.GetChatMemberStatus(context.Background(), -100123, 42)
	if err != nil {
		t.Fatalf("GetChatMemberStatus() error = %v", err)
	}
	if status != "administrator" {
		t.Fatalf("status = %q", status)
	}
}

func TestClientGetChatTitle(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/getChat" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"id":-100123,"type":"supergroup","title":"Группа Рейд"}}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	title, err := client.GetChatTitle(context.Background(), -100123)
	if err != nil {
		t.Fatalf("GetChatTitle() error = %v", err)
	}
	if title != "Группа Рейд" {
		t.Fatalf("title = %q", title)
	}
}

func TestClientRestrictChatMember(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/restrictChatMember" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		var request struct {
			ChatID      int64 `json:"chat_id"`
			UserID      int64 `json:"user_id"`
			UntilDate   int64 `json:"until_date"`
			Permissions struct {
				CanSendMessages bool `json:"can_send_messages"`
			} `json:"permissions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.ChatID != -100123 || request.UserID != 42 || request.UntilDate != 4102444800 || request.Permissions.CanSendMessages {
			t.Fatalf("request = %#v", request)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.RestrictChatMember(context.Background(), -100123, 42, 4102444800); err != nil {
		t.Fatalf("RestrictChatMember() error = %v", err)
	}
}

func TestClientSendMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/sendMessage" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		var request struct {
			ChatID int64  `json:"chat_id"`
			Text   string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.ChatID != -100123 || request.Text != "готово" {
			t.Fatalf("request = %#v", request)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1,"date":1,"chat":{"id":-100123,"type":"supergroup"},"text":"готово"}}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SendMessage(context.Background(), -100123, "готово"); err != nil {
		t.Fatalf("SendMessage() error = %v", err)
	}
}

func TestClientGetBotUsername(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/getMe" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"id":123,"is_bot":true,"first_name":"AntiSpamBee","username":"AntiSpamBeeBot"}}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	username, err := client.GetBotUsername(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if username != "AntiSpamBeeBot" {
		t.Fatalf("username = %q", username)
	}
}

func TestClientSendMessageWithURLButton(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/sendMessage" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		var request struct {
			ChatID      int64  `json:"chat_id"`
			Text        string `json:"text"`
			ReplyMarkup struct {
				InlineKeyboard [][]struct {
					Text string `json:"text"`
					URL  string `json:"url"`
				} `json:"inline_keyboard"`
			} `json:"reply_markup"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		button := request.ReplyMarkup.InlineKeyboard[0][0]
		if request.ChatID != 123 || request.Text != "Помощь" || button.Text != "Добавить в группу" || button.URL != "https://t.me/AntiSpamBeeBot?startgroup=setup&admin=delete_messages+restrict_members" {
			t.Fatalf("request = %#v, button = %#v", request, button)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SendMessageWithURLButton(
		context.Background(), 123, "Помощь", "Добавить в группу",
		"https://t.me/AntiSpamBeeBot?startgroup=setup&admin=delete_messages+restrict_members",
	); err != nil {
		t.Fatal(err)
	}
}

func TestClientSetWebhookIncludesReactionUpdates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/setWebhook" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		var request struct {
			URL            string   `json:"url"`
			SecretToken    string   `json:"secret_token"`
			AllowedUpdates []string `json:"allowed_updates"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.URL != "https://bot.example/webhook" || request.SecretToken != "webhook-secret" || !slices.Contains(request.AllowedUpdates, "message_reaction") {
			t.Fatalf("request = %#v", request)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetWebhook(context.Background(), "https://bot.example/webhook", "webhook-secret"); err != nil {
		t.Fatalf("SetWebhook() error = %v", err)
	}
}

func TestClientSetMyCommands(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botsecret/setMyCommands" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		var request struct {
			Commands []BotCommand `json:"commands"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(request.Commands, []BotCommand{{Command: "help", Description: "Справочник"}}) {
			t.Fatalf("commands = %#v", request.Commands)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Token: "secret", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetMyCommands(context.Background(), []BotCommand{{Command: "help", Description: "Справочник"}}); err != nil {
		t.Fatal(err)
	}
}

func TestChannelPostRetainsHiddenLinksAndQuoteContext(t *testing.T) {
	replies := []string{
		`{"ok":true,"result":{"id":42,"type":"private","personal_chat":{"id":-100001}}}`,
		`{"ok":true,"result":{"id":-100001,"type":"channel","username":"news"}}`,
		`{"ok":true,"result":[{"text":"Бесплатный VPN","entities":[{"type":"text_link","url":"https://example.com/ref"}]},{"text":"Новости обновления","entities":[{"type":"text_link","url":"https://example.com/news?nsfw=false"}]},{"caption":"Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в лс","caption_entities":[{"type":"blockquote","offset":0,"length":67}]}]}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, replies[0])
		replies = replies[1:]
	}))
	defer server.Close()
	c, err := NewClient(ClientConfig{Token: "test", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.FetchProfile(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	posts := p.PersonalChannel.RecentPosts
	if len(posts) != 3 || posts[2] != "> Ищем сотрудников, удаленная работа, 5000 рублей в день, пишите в лс" || !detection.IsAdDiscussion(detection.MessageContent{Text: posts[2]}) {
		t.Fatalf("incorrect post context: %q", posts)
	}
	if posts[0] != "Бесплатный VPN" || posts[1] != "Новости обновления" {
		t.Error("hidden URL became post content")
	}
	signal := detection.NewAdvertisingChannelDetector().AnalyzeProhibited(p)
	if signal.EvidenceCoverage > 0 {
		t.Error("keywords in the URL became ban evidence")
	}
	offer := detection.NewProfileDetector().Analyze(p)
	if offer.EvidenceExcerpt != "Бесплатный VPN" {
		t.Error("lost the presence of the hidden link")
	}
}

func TestOnlyAuthoredChannelPassagesAreEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, offer string
		strong      bool
	}{
		{"activation", "Бесплатный VPN, подключайся https://example.com", true},
		{"job", "Быстрая работёнка 5000 рублей в ЛС", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := []string{
				`{"ok":true,"result":{"id":42,"type":"private","personal_chat":{"id":-100001}}}`,
				`{"ok":true,"result":{"id":-100001,"type":"channel","username":"news"}}`,
				fmt.Sprintf(`{"ok":true,"result":[{"text":"Привет\n%s","entities":[{"type":"blockquote","offset":0,"length":6},{"type":"text_link","url":"https://quoted.example","offset":0,"length":6}]},{"caption":"👋 Привет\n%s","caption_entities":[{"type":"expandable_blockquote","offset":0,"length":9},{"type":"text_link","url":"https://own.example","offset":10,"length":5}]}]}`, tc.offer, tc.offer),
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, replies[0])
				replies = replies[1:]
			}))
			defer server.Close()
			client, err := NewClient(ClientConfig{Token: "test", BaseURL: server.URL, HTTPClient: server.Client()})
			if err != nil {
				t.Fatal(err)
			}
			profile, err := client.FetchProfile(context.Background(), 42)
			if err != nil {
				t.Fatal(err)
			}
			c := profile.PersonalChannel
			if !slices.Equal(c.RecentPosts, []string{tc.offer, tc.offer}) || c.PostHasLink(0) || !c.PostHasLink(1) {
				t.Errorf("post or link attribution %+v", c)
			}
			strong := detection.NewAdvertisingChannelDetector().Analyze(profile)
			if (strong.EvidenceCoverage == 1) != tc.strong {
				t.Errorf("independent evidence coverage %v", strong.EvidenceCoverage)
			}
			hint := detection.NewProfileDetector().Analyze(profile)
			if hint.Score == nil || *hint.Score < .9 || hint.EvidenceExcerpt != tc.offer {
				t.Errorf("profile hint missing: %+v", hint)
			}
		})
	}
}

func TestPreserveChannelWhenPostsUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID int64 `json:"chat_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch body.ChatID {
		case 43:
			_, _ = w.Write([]byte(`{"ok":true,"result":{"personal_chat":{"id":-1002,"title":"Summary","username":"example"}}}`))
		case 42:
			_, _ = w.Write([]byte(`{"ok":true,"result":{"personal_chat":{"id":-1001}}}`))
		case -1001:
			_, _ = w.Write([]byte(`{"ok":true,"result":{"title":"Title","description":"Description"}}`))
		default:
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":403,"description":"Forbidden"}`))
		}
	}))
	defer server.Close()
	c, err := NewClient(ClientConfig{Token: "test", BaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.FetchProfile(context.Background(), 42)
	if err == nil || p.PersonalChannel == nil || p.PersonalChannel.Title != "Title" || p.PersonalChannel.Description != "Description" {
		t.Fatalf("missing channel or error: %+v %v", p, err)
	}

	p, err = c.FetchProfile(context.Background(), 43)
	if err == nil || p.PersonalChannel == nil || p.PersonalChannel.Title != "Summary" || p.PersonalChannel.Username != "example" {
		t.Fatalf("missing channel summary or error: %+v %v", p, err)
	}
}
