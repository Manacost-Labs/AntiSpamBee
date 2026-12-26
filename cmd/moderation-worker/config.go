package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

type config struct {
	DatabaseURL                 string
	TelegramBotToken            string
	OpenRouterAPIKey            string
	OpenRouterBaseURL           string
	OpenRouterModel             string
	OpenRouterContentModel      string
	OpenRouterContentChatIDs    []int64
	AppServerContentModel       string
	AppServerSocket             string
	AppServerTokenFile          string
	AdvertisingAutobanChatIDs   []int64
	OpenRouterBanModel          string
	ModerationOperationsChatIDs []int64
	OCREnabled                  bool
	OCRExecutable               string
	OCRLanguage                 string
	OCRMaxBytes                 int64
	OCRTimeout                  time.Duration
	NATSURL                     string
	Stream                      string
	Subject                     string
	Consumer                    string
	RetryDelay                  time.Duration
	ModeratorChatID             int64
	HTTPAddress                 string
}

func loadConfig(getenv func(string) string) (config, error) {
	databaseURL := getenv("DATABASE_URL")
	if databaseURL == "" {
		return config{}, fmt.Errorf("DATABASE_URL is required")
	}
	botToken := getenv("TELEGRAM_BOT_TOKEN")
	if botToken == "" {
		return config{}, fmt.Errorf("TELEGRAM_BOT_TOKEN is required")
	}
	openRouterAPIKey := getenv("OPENROUTER_API_KEY")
	openRouterContentModel := getenv("OPENROUTER_CONTENT_MODEL")
	if openRouterContentModel != "" && openRouterAPIKey == "" {
		return config{}, fmt.Errorf("OPENROUTER_API_KEY is required for OPENROUTER_CONTENT_MODEL")
	}
	appServerContentModel := strings.TrimSpace(getenv("APP_SERVER_CONTENT_MODEL"))
	appServerSocket := getenv("APP_SERVER_SOCKET")
	appServerTokenFile := getenv("APP_SERVER_TOKEN_FILE")
	if appServerContentModel != "" && (appServerSocket == "" || appServerTokenFile == "" || openRouterContentModel == "") {
		return config{}, fmt.Errorf("APP_SERVER_CONTENT_MODEL requires APP_SERVER_SOCKET, APP_SERVER_TOKEN_FILE and OPENROUTER_CONTENT_MODEL as a fallback")
	}
	openRouterContentChatIDs, err := groupIDs(getenv, "OPENROUTER_CONTENT_CHAT_ID")
	if err != nil {
		return config{}, err
	}
	if len(openRouterContentChatIDs) > 0 && openRouterContentModel == "" {
		return config{}, fmt.Errorf("OPENROUTER_CONTENT_CHAT_ID requires OPENROUTER_CONTENT_MODEL")
	}
	moderationOperationsChatIDs, err := groupIDs(getenv, "MODERATION_OPERATIONS_CHAT_ID")
	if err != nil {
		return config{}, err
	}
	advertisingAutobanChatIDs, err := groupIDs(getenv, "AUTOBAN_ADVERTISING_CHAT_ID")
	if err != nil {
		return config{}, err
	}
	openRouterBanModel := valueOrDefault(getenv("OPENROUTER_BAN_MODEL"), "openai/gpt-4.1")
	for _, id := range advertisingAutobanChatIDs {
		if openRouterContentModel == "" || (len(openRouterContentChatIDs) > 0 && !slices.Contains(openRouterContentChatIDs, id)) {
			return config{}, fmt.Errorf("AUTOBAN_ADVERTISING_CHAT_ID requires a group with multimodal classification")
		}
		if openRouterBanModel == openRouterContentModel {
			return config{}, fmt.Errorf("OPENROUTER_BAN_MODEL must differ from OPENROUTER_CONTENT_MODEL")
		}
		if appServerContentModel != "" && strings.TrimPrefix(openRouterBanModel, "openai/") == appServerContentModel {
			return config{}, fmt.Errorf("OPENROUTER_BAN_MODEL must differ from APP_SERVER_CONTENT_MODEL")
		}
	}
	ocrEnabled := false
	if raw := getenv("OCR_ENABLED"); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return config{}, fmt.Errorf("OCR_ENABLED must be true or false")
		}
		ocrEnabled = parsed
	}
	ocrMaxBytes := int64(8 << 20)
	if raw := getenv("OCR_MAX_BYTES"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 || parsed > 20<<20 {
			return config{}, fmt.Errorf("OCR_MAX_BYTES must be between 1 and 20971520")
		}
		ocrMaxBytes = parsed
	}
	ocrTimeout := 12 * time.Second
	if raw := getenv("OCR_TIMEOUT"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed <= 0 || parsed > time.Minute {
			return config{}, fmt.Errorf("OCR_TIMEOUT must be between 1ns and 1m")
		}
		ocrTimeout = parsed
	}
	var moderatorChatID int64
	if raw := getenv("MODERATOR_CHAT_ID"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed == 0 {
			return config{}, fmt.Errorf("MODERATOR_CHAT_ID must be a non-zero integer")
		}
		moderatorChatID = parsed
	}

	return config{
		DatabaseURL:                 databaseURL,
		TelegramBotToken:            botToken,
		OpenRouterAPIKey:            openRouterAPIKey,
		OpenRouterBaseURL:           valueOrDefault(getenv("OPENROUTER_BASE_URL"), "https://openrouter.ai"),
		OpenRouterModel:             valueOrDefault(getenv("OPENROUTER_MODEL"), "~typesafe/jev-latest"),
		OpenRouterContentModel:      openRouterContentModel,
		OpenRouterContentChatIDs:    openRouterContentChatIDs,
		AppServerContentModel:       appServerContentModel,
		AppServerSocket:             appServerSocket,
		AppServerTokenFile:          appServerTokenFile,
		AdvertisingAutobanChatIDs:   advertisingAutobanChatIDs,
		OpenRouterBanModel:          openRouterBanModel,
		ModerationOperationsChatIDs: moderationOperationsChatIDs,
		OCREnabled:                  ocrEnabled,
		OCRExecutable:               valueOrDefault(getenv("OCR_EXECUTABLE"), "tesseract"),
		OCRLanguage:                 valueOrDefault(getenv("OCR_LANGUAGE"), "rus+eng"),
		OCRMaxBytes:                 ocrMaxBytes,
		OCRTimeout:                  ocrTimeout,
		NATSURL:                     valueOrDefault(getenv("NATS_URL"), "nats://127.0.0.1:4222"),
		Stream:                      valueOrDefault(getenv("NATS_STREAM"), "TELEGRAM_EVENTS"),
		Subject:                     valueOrDefault(getenv("NATS_SUBJECT"), "telegram.events"),
		Consumer:                    valueOrDefault(getenv("NATS_CONSUMER"), "moderation-worker"),
		RetryDelay:                  5 * time.Second,
		ModeratorChatID:             moderatorChatID,
		HTTPAddress:                 valueOrDefault(getenv("MODERATION_WORKER_HTTP_ADDR"), ":8082"),
	}, nil
}

func valueOrDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// An absent setting keeps the legacy default. A malformed list must never
// turn a restricted content model into an unrestricted one.
func groupIDs(getenv func(string) string, name string) ([]int64, error) {
	raw := getenv(name)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 32 {
		return nil, fmt.Errorf("%s supports up to 32 groups", name)
	}
	ids := make([]int64, 0, len(parts))
	for _, part := range parts {
		id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
		if err != nil || id >= 0 || slices.Contains(ids, id) {
			return nil, fmt.Errorf("%s requires distinct negative Telegram chat IDs", name)
		}
		ids = append(ids, id)
	}
	return ids, nil
}
