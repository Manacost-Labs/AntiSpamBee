package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"antispambee/internal/detection"
	"antispambee/internal/eventstream"
	"antispambee/internal/mediaocr"
	"antispambee/internal/moderation"
	"antispambee/internal/openrouter"
	"antispambee/internal/postgresstore"
	"antispambee/internal/telegramapi"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

func main() {
	config, err := loadConfig(os.Getenv)
	if err != nil {
		slog.Error("invalid moderation worker configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, config); err != nil {
		slog.Error("moderation worker stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, config config) error {
	profiles, err := telegramapi.NewClient(telegramapi.ClientConfig{Token: config.TelegramBotToken})
	if err != nil {
		return err
	}
	var semanticOptions []moderation.ProcessorOption
	if config.OpenRouterAPIKey != "" {
		clientConfig := openrouter.ClientConfig{
			APIKey:  config.OpenRouterAPIKey,
			BaseURL: config.OpenRouterBaseURL,
			Model:   config.OpenRouterModel,
		}
		semantic, err := openrouter.NewClient(clientConfig)
		if err != nil {
			return err
		}
		semanticOptions = append(semanticOptions, moderation.WithSemanticAnalyzer(semantic))
		if config.OpenRouterContentModel != "" {
			clientConfig.Model = config.OpenRouterContentModel
			content, err := openrouter.NewClient(clientConfig)
			if err != nil {
				return err
			}
			if config.AppServerContentModel != "" {
				content, err = openrouter.NewAppServerContentClient(config.AppServerSocket, config.AppServerTokenFile, config.AppServerContentModel, content)
				if err != nil {
					return err
				}
				slog.Info("using Codex App Server for content classification", "model", config.AppServerContentModel, "fallback_model", config.OpenRouterContentModel)
			}
			groups := config.OpenRouterContentChatIDs
			if len(groups) == 0 {
				groups = []int64{0} // Legacy unrestricted classifier.
			}
			for _, id := range groups {
				semanticOptions = append(semanticOptions, moderation.WithContentAnalyzer(content, profiles, id))
			}
			if len(config.AdvertisingAutobanChatIDs) > 0 {
				clientConfig.Model = config.OpenRouterBanModel
				verifier, err := openrouter.NewClient(clientConfig)
				if err != nil {
					return err
				}
				for _, id := range config.AdvertisingAutobanChatIDs {
					semanticOptions = append(semanticOptions, moderation.WithAdvertisingAutoban(id, verifier))
				}
			}
		}
	}
	var imageOCR *mediaocr.Extractor
	if config.OCREnabled {
		imageOCR, err = mediaocr.New(profiles, mediaocr.Config{
			Executable: config.OCRExecutable,
			Language:   config.OCRLanguage,
			MaxBytes:   config.OCRMaxBytes,
			Timeout:    config.OCRTimeout,
		})
		if err != nil {
			return fmt.Errorf("configure image OCR: %w", err)
		}
	}

	pool, err := pgxpool.New(ctx, config.DatabaseURL)
	if err != nil {
		return fmt.Errorf("configure PostgreSQL pool: %w", err)
	}
	defer pool.Close()

	connectCtx, cancelConnect := context.WithTimeout(ctx, 5*time.Second)
	err = pool.Ping(connectCtx)
	cancelConnect()
	if err != nil {
		return fmt.Errorf("connect to PostgreSQL: %w", err)
	}

	connection, err := nats.Connect(
		config.NATSURL,
		nats.Name("antispambee-moderation-worker"),
		nats.Timeout(5*time.Second),
		nats.MaxReconnects(-1),
	)
	if err != nil {
		return fmt.Errorf("connect to NATS: %w", err)
	}
	defer connection.Close()

	js, err := jetstream.New(connection)
	if err != nil {
		return fmt.Errorf("create JetStream client: %w", err)
	}

	provisionCtx, cancelProvision := context.WithTimeout(ctx, 10*time.Second)
	err = eventstream.EnsureTelegramStream(provisionCtx, js, config.Stream, config.Subject)
	if err == nil {
		var consumer jetstream.Consumer
		consumer, err = eventstream.EnsureModerationConsumer(
			provisionCtx,
			js,
			config.Stream,
			config.Subject,
			config.Consumer,
		)
		if err == nil {
			cancelProvision()
			return consume(ctx, consumer, connection.IsConnected, pool, profiles, semanticOptions, imageOCR, config)
		}
	}
	cancelProvision()
	return err
}

func consume(
	ctx context.Context,
	consumer jetstream.Consumer,
	queueConnected func() bool,
	pool *pgxpool.Pool,
	profiles *telegramapi.Client,
	semanticOptions []moderation.ProcessorOption,
	imageOCR *mediaocr.Extractor,
	config config,
) error {
	store, err := postgresstore.New(pool)
	if err != nil {
		return err
	}
	options := []moderation.ProcessorOption{
		moderation.WithBehaviorStore(store),
		moderation.WithPolicyStore(store),
	}
	options = append(options, semanticOptions...)
	for _, id := range config.ModerationOperationsChatIDs {
		options = append(options, moderation.WithModerationOperations(id, []byte(config.TelegramBotToken), store))
	}
	if imageOCR != nil {
		options = append(options, moderation.WithImageTextExtractor(imageOCR))
	}
	processor, err := moderation.NewProcessor(store, profiles, detection.NewProfileDetector(), options...)
	if err != nil {
		return err
	}
	identityCtx, cancelIdentity := context.WithTimeout(ctx, 10*time.Second)
	botUsername, err := profiles.GetBotUsername(identityCtx)
	cancelIdentity()
	if err != nil {
		return err
	}
	router, err := moderation.NewCommandRouter(store, profiles, processor, config.ModeratorChatID, botUsername)
	if err != nil {
		return err
	}
	handler, err := eventstream.NewHandler(router, config.RetryDelay, eventstream.WithProcessedEventStore(store))
	if err != nil {
		return err
	}

	metrics := &workerMetrics{}
	consumeContext, err := consumer.Consume(
		func(message jetstream.Msg) {
			if err := handler.Handle(ctx, message); err != nil {
				metrics.failed.Add(1)
				if errors.Is(err, moderation.ErrContentUnavailable) {
					metrics.modelRetries.Add(1)
				}
				slog.Error("moderation event processing failed", "error", err)
				return
			}
			metrics.processed.Add(1)
		},
		jetstream.PullMaxMessages(eventstream.ModerationPullBatchSize),
		jetstream.ConsumeErrHandler(func(_ jetstream.ConsumeContext, err error) {
			slog.Error("JetStream consumer error", "error", err)
		}),
	)
	if err != nil {
		return fmt.Errorf("start moderation consumer: %w", err)
	}

	if len(config.ModerationOperationsChatIDs) > 0 {
		monitorCtx, cancelMonitor := context.WithCancel(ctx)
		var monitors sync.WaitGroup
		for _, chatID := range config.ModerationOperationsChatIDs {
			monitors.Add(1)
			go func() {
				defer monitors.Done()
				monitorOperations(monitorCtx, chatID, consumer, store, profiles, metrics)
			}()
		}
		defer func() { cancelMonitor(); monitors.Wait() }()
	}
	slog.Info("moderation group scopes configured", "content_groups", len(config.OpenRouterContentChatIDs), "autoban_groups", len(config.AdvertisingAutobanChatIDs), "operations_groups", len(config.ModerationOperationsChatIDs))
	server := moderationHealthServer(config.HTTPAddress, pool, queueConnected, metrics)
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- server.ListenAndServe() }()
	slog.Info("moderation worker started")
	var consumeErr error
	select {
	case <-ctx.Done():
	case <-consumeContext.Closed():
		if ctx.Err() == nil {
			consumeErr = fmt.Errorf("moderation consumer stopped unexpectedly")
		}
	case err := <-serverErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			consumeContext.Stop()
			return fmt.Errorf("serve moderation worker health endpoint: %w", err)
		}
	}
	consumeContext.Drain()
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown moderation worker health endpoint: %w", err)
	}

	select {
	case <-consumeContext.Closed():
		return consumeErr
	case <-time.After(10 * time.Second):
		consumeContext.Stop()
		return fmt.Errorf("drain moderation consumer: timeout")
	}
}

type workerMetrics struct {
	processed    atomic.Uint64
	failed       atomic.Uint64
	modelRetries atomic.Uint64
}

func moderationHealthServer(address string, pool *pgxpool.Pool, queueConnected func() bool, metrics *workerMetrics) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, request *http.Request) {
		if !queueConnected() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), time.Second)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = fmt.Fprintf(w,
			"antispambee_events_processed_total %d\nantispambee_events_failed_total %d\n",
			metrics.processed.Load(), metrics.failed.Load(),
		)
	})
	return &http.Server{
		Addr: address, Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
	}
}
