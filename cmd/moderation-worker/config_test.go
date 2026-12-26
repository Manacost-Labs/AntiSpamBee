package main

import (
	"strings"
	"testing"
	"time"
)

func TestLoadConfigAppServerNeedsFallbackAndIndependentConfirmation(t *testing.T) {
	values := map[string]string{
		"DATABASE_URL":                "postgres://localhost/db",
		"TELEGRAM_BOT_TOKEN":          "123456:secret",
		"OPENROUTER_API_KEY":          "mock",
		"APP_SERVER_CONTENT_MODEL":    "gpt-6.2-sol",
		"APP_SERVER_SOCKET":           "/run/bridge.sock",
		"APP_SERVER_TOKEN_FILE":       "/run/secrets/bridge",
		"AUTOBAN_ADVERTISING_CHAT_ID": "-10001",
	}
	getenv := func(key string) string { return values[key] }
	if _, err := loadConfig(getenv); err == nil || !strings.Contains(err.Error(), "as a fallback") {
		t.Fatalf("expected the missing fallback to be rejected, got %v", err)
	}
	values["OPENROUTER_CONTENT_MODEL"] = "google/gemini-3-flash-preview"
	values["OPENROUTER_BAN_MODEL"] = "openai/gpt-6.2-sol"
	if _, err := loadConfig(getenv); err == nil || !strings.Contains(err.Error(), "must differ from APP_SERVER_CONTENT_MODEL") {
		t.Fatalf("expected a shared primary and confirmation model to be rejected, got %v", err)
	}
	values["OPENROUTER_BAN_MODEL"] = "anthropic/claude-sonnet-4.6"
	cfg, err := loadConfig(getenv)
	if err != nil || cfg.AppServerContentModel != "gpt-6.2-sol" {
		t.Fatalf("unable to enable the App Server model: %v", err)
	}
}

func TestLoadConfigUsesSafeDefaults(t *testing.T) {
	values := map[string]string{
		"DATABASE_URL":       "postgres://antispambee:secret@localhost:5432/antispambee",
		"TELEGRAM_BOT_TOKEN": "123456:secret",
		"OPENROUTER_API_KEY": "openrouter-secret",
	}

	config, err := loadConfig(func(key string) string { return values[key] })
	if err != nil {
		t.Fatalf("loadConfig() error = %v", err)
	}

	if config.NATSURL != "nats://127.0.0.1:4222" {
		t.Errorf("NATS URL = %q", config.NATSURL)
	}
	if config.Stream != "TELEGRAM_EVENTS" || config.Subject != "telegram.events" {
		t.Errorf("stream = %q, subject = %q", config.Stream, config.Subject)
	}
	if config.Consumer != "moderation-worker" {
		t.Errorf("consumer = %q", config.Consumer)
	}
	if config.RetryDelay != 5*time.Second {
		t.Errorf("retry delay = %s", config.RetryDelay)
	}
	if config.OpenRouterBaseURL != "https://openrouter.ai" {
		t.Errorf("OpenRouter base URL = %q", config.OpenRouterBaseURL)
	}
	if config.OpenRouterModel != "~typesafe/jev-latest" {
		t.Errorf("OpenRouter model = %q", config.OpenRouterModel)
	}
	if config.HTTPAddress != ":8082" {
		t.Errorf("HTTP address = %q", config.HTTPAddress)
	}
	if config.OCREnabled {
		t.Fatal("OCR must be disabled by default")
	}
	if config.OCRMaxBytes != 8<<20 || config.OCRTimeout != 12*time.Second || config.OCRLanguage != "rus+eng" {
		t.Fatalf("OCR defaults = %d/%s/%q", config.OCRMaxBytes, config.OCRTimeout, config.OCRLanguage)
	}
}

func TestLoadConfigEnablesBoundedOCR(t *testing.T) {
	values := map[string]string{
		"DATABASE_URL":       "postgres://antispambee:secret@localhost:5432/antispambee",
		"TELEGRAM_BOT_TOKEN": "123456:secret",
		"OCR_ENABLED":        "true",
		"OCR_MAX_BYTES":      "4194304",
		"OCR_TIMEOUT":        "8s",
		"OCR_LANGUAGE":       "rus+eng",
	}
	config, err := loadConfig(func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	if !config.OCREnabled || config.OCRMaxBytes != 4<<20 || config.OCRTimeout != 8*time.Second {
		t.Fatalf("OCR config = %#v", config)
	}
}

func TestLoadConfigRejectsInvalidOCRSettings(t *testing.T) {
	values := map[string]string{
		"DATABASE_URL":       "postgres://antispambee:secret@localhost:5432/antispambee",
		"TELEGRAM_BOT_TOKEN": "123456:secret",
		"OCR_ENABLED":        "sometimes",
	}
	if _, err := loadConfig(func(key string) string { return values[key] }); err == nil {
		t.Fatal("loadConfig() error = nil, want invalid OCR setting error")
	}
}

func TestLoadConfigRequiresDatabaseURL(t *testing.T) {
	_, err := loadConfig(func(string) string { return "" })
	if err == nil {
		t.Fatal("loadConfig() succeeded without DATABASE_URL")
	}
}

func TestLoadConfigRequiresTelegramBotToken(t *testing.T) {
	values := map[string]string{
		"DATABASE_URL": "postgres://antispambee:secret@localhost:5432/antispambee",
	}

	_, err := loadConfig(func(key string) string { return values[key] })
	if err == nil {
		t.Fatal("loadConfig() succeeded without TELEGRAM_BOT_TOKEN")
	}
}

func TestLoadConfigKeepsOpenRouterDisabledWithoutAPIKey(t *testing.T) {
	values := map[string]string{
		"DATABASE_URL":       "postgres://antispambee:secret@localhost:5432/antispambee",
		"TELEGRAM_BOT_TOKEN": "123456:secret",
	}

	config, err := loadConfig(func(key string) string { return values[key] })
	if err != nil {
		t.Fatalf("loadConfig() error = %v", err)
	}
	if config.OpenRouterAPIKey != "" {
		t.Fatal("OpenRouter should be disabled without OPENROUTER_API_KEY")
	}
}

func TestGroupLists(t *testing.T) {
	for _, tc := range []struct {
		name, content, ban, ops string
		valid                   bool
	}{
		{"two groups", "-1001, -1002", "-1002,-1001", "-1001,-1002", true},
		{"one group", "-1001", "-1001", "-1001", true},
		{"legacy all groups", "", "-1002", "-1002", true},
		{"ban outside scope", "-1001", "-1001,-1002", "-1001", false},
		{"positive", "-1001,1002", "", "", false},
		{"zero wildcard", "-1001,0", "", "", false},
		{"empty member", "-1001,", "", "", false},
		{"invalid operations scope", "-1001", "", "-1001,abc", false},
		{"duplicate group", "-1001", "", "-1001,-1001", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string]string{"TELEGRAM_BOT_TOKEN": "dummy", "DATABASE_URL": "postgres://localhost/test", "OPENROUTER_API_KEY": "mock", "OPENROUTER_CONTENT_MODEL": "primary", "OPENROUTER_CONTENT_CHAT_ID": tc.content, "AUTOBAN_ADVERTISING_CHAT_ID": tc.ban, "MODERATION_OPERATIONS_CHAT_ID": tc.ops}
			_, err := loadConfig(func(k string) string { return values[k] })
			if (err == nil) != tc.valid {
				t.Fatalf("expected valid=%v, got %v", tc.valid, err)
			}
		})
	}
}
