package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"antispambee/internal/postgresstore"
	"antispambee/internal/telegramapi"
	"github.com/nats-io/nats.go/jetstream"
)

type operationsAlert struct {
	kind string
	text string
}

func operationalAlerts(queueSlow, queueUnavailable bool, stats postgresstore.OperationsStatus, modelRetries uint64) []operationsAlert {
	var alerts []operationsAlert
	if queueUnavailable {
		alerts = append(alerts, operationsAlert{"queue_unavailable", "Потеряна связь с очередью модерации."})
	} else if queueSlow {
		alerts = append(alerts, operationsAlert{"queue_slow", "В очереди модерации накопилось 20 или больше событий. Проверьте задержку обработки."})
	}
	if stats.FailedActions > 0 || stats.RetryingActions >= 3 {
		alerts = append(alerts, operationsAlert{"telegram_actions", fmt.Sprintf("Telegram отклоняет действия модерации. Окончательных ошибок: %d, действий в повторной попытке: %d.", stats.FailedActions, stats.RetryingActions)})
	}
	if stats.ModelErrors >= 3 || modelRetries >= 3 {
		alerts = append(alerts, operationsAlert{"classification", "Модель распознавания неоднократно вернула ошибку. Часть сообщений может ждать повторной или ручной проверки."})
	}
	if stats.FailedReviews > 0 {
		alerts = append(alerts, operationsAlert{"review_delivery", fmt.Sprintf("Не удалось доставить карточки проверки модератору: %d. Бот повторит доставку; если карточки не приходят, отправьте /start или перепривяжите группу через /link.", stats.FailedReviews)})
	}
	if stats.StuckActions > 0 || stats.StuckReviews > 0 {
		alerts = append(alerts, operationsAlert{"action_worker_stalled", fmt.Sprintf("Воркер исполнения не забирает очередь более 2 минут (действий: %d, карточек: %d). Проверьте action-worker.", stats.StuckActions, stats.StuckReviews)})
	}
	return alerts
}

type operationsGroup struct {
	chatID           int64
	seenModelRetries uint64
}

func monitorOperations(ctx context.Context, chatIDs []int64, consumer jetstream.Consumer, store *postgresstore.Store, telegram *telegramapi.Client, metrics *workerMetrics) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	monitorOperationTicks(ctx, ticker.C, chatIDs, consumer, func(poll context.Context, group *operationsGroup, slow, unavailable bool) {
		group.report(poll, slow, unavailable, store, telegram, metrics)
	})
}

// Info updates the client's consumer cache. Only this loop may sample it.
// Reports run concurrently across groups, but never overlap for one group.
func monitorOperationTicks(ctx context.Context, ticks <-chan time.Time, chatIDs []int64, consumer jetstream.Consumer,
	report func(context.Context, *operationsGroup, bool, bool),
) {
	groups := make([]operationsGroup, len(chatIDs))
	for i, id := range chatIDs {
		groups[i].chatID = id
	}
	var slowSamples, unavailableSamples int
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ticks:
			if !ok || ctx.Err() != nil {
				return
			}
		}
		poll, cancel := context.WithTimeout(ctx, 12*time.Second)
		readQueue, cancelQueue := context.WithTimeout(poll, 2*time.Second)
		info, err := consumer.Info(readQueue)
		cancelQueue()
		if err != nil {
			unavailableSamples++
			slowSamples = 0
		} else {
			unavailableSamples = 0
			if info.NumPending+uint64(info.NumAckPending) >= 20 {
				slowSamples++
			} else {
				slowSamples = 0
			}
		}
		var reports sync.WaitGroup
		for i := range groups {
			reports.Add(1)
			go func() {
				defer reports.Done()
				report(poll, &groups[i], slowSamples >= 2, unavailableSamples >= 2)
			}()
		}
		reports.Wait()
		cancel()
	}
}

func (group *operationsGroup) report(poll context.Context, slow, unavailable bool, store *postgresstore.Store, telegram *telegramapi.Client, metrics *workerMetrics) {
	chatID := group.chatID
	stats, err := store.OperationsStatus(poll, chatID)
	if err != nil {
		slog.Warn("moderation operation status unavailable")
		return
	}
	modelRetries := metrics.modelRetries.Load()
	alerts := operationalAlerts(slow, unavailable, stats, modelRetries-group.seenModelRetries)
	if stats.ModeratorID == 0 || len(alerts) == 0 {
		return
	}
	status, err := telegram.GetChatMemberStatus(poll, chatID, stats.ModeratorID)
	if err != nil || (status != "administrator" && status != "creator") {
		return
	}
	for _, alert := range alerts {
		reservedUntil, err := store.ReserveOperationsAlert(poll, chatID, alert.kind, 15*time.Minute)
		if err != nil {
			slog.Warn("cannot reserve moderation operation alert", "kind", alert.kind)
			continue
		}
		if reservedUntil.IsZero() {
			continue
		}
		err = telegram.SendMessage(poll, stats.ModeratorID, "AntiSpamBee · "+alert.text)
		if err == nil {
			if alert.kind == "classification" {
				group.seenModelRetries = modelRetries
			}
			if alert.kind == "review_delivery" {
				if _, recoverErr := store.RecoverFailedReviewsForChat(poll, chatID, stats.ModeratorID, postgresstore.MaxAutomaticReviewDeliveries); recoverErr != nil {
					slog.Warn("cannot recover failed moderation review cards", "error", recoverErr)
				}
			}
			continue
		}
		var apiErr *telegramapi.APIError
		if errors.As(err, &apiErr) && apiErr.ErrorCode == 429 {
			delay := max(time.Minute, apiErr.RetryAfter)
			if err := store.RescheduleOperationsAlert(poll, chatID, alert.kind, reservedUntil, delay); err != nil {
				slog.Warn("cannot reschedule moderation operation alert", "kind", alert.kind)
			}
		}
		slog.Warn("cannot deliver moderation operation alert", "kind", alert.kind)
	}
}
