package main

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"antispambee/internal/postgresstore"
	"github.com/nats-io/nats.go/jetstream"
)

func TestOperationalAlertsSeparateQueueAndDependencyFailures(t *testing.T) {
	if alerts := operationalAlerts(false, false, postgresstore.OperationsStatus{RetryingActions: 1, ModelErrors: 1}, 1); len(alerts) != 0 {
		t.Fatalf("one retry must not trigger an alert: %+v", alerts)
	}
	alerts := operationalAlerts(true, false, postgresstore.OperationsStatus{FailedActions: 1, FailedReviews: 2, StuckActions: 1}, 3)
	var kinds []string
	for _, alert := range alerts {
		kinds = append(kinds, alert.kind)
	}
	if !slices.Equal(kinds, []string{"queue_slow", "telegram_actions", "classification", "review_delivery", "action_worker_stalled"}) {
		t.Fatalf("alerts: %v", kinds)
	}
}

type operationsQueueStub struct {
	jetstream.Consumer
	calls atomic.Int32
}

func (q *operationsQueueStub) Info(context.Context) (*jetstream.ConsumerInfo, error) {
	if q.calls.Add(1) > 2 {
		return nil, errors.New("queue unavailable")
	}
	return &jetstream.ConsumerInfo{NumPending: 19, NumAckPending: 1}, nil
}

func TestOperationsSamplesQueueOnceForAllGroups(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	q := &operationsQueueStub{}
	ticks := make(chan time.Time, 4)
	for range cap(ticks) {
		ticks <- time.Now()
	}
	close(ticks)
	type sample struct {
		id         int64
		slow, down bool
		seen       uint64
	}
	got := make(chan sample, 8)
	monitorOperationTicks(ctx, ticks, []int64{-1, -2}, q, func(ctx context.Context, group *operationsGroup, slow, down bool) {
		select {
		case got <- sample{group.chatID, slow, down, group.seenModelRetries}:
		case <-ctx.Done():
			return
		}
		if group.chatID == -1 {
			group.seenModelRetries++
		}
	})
	if q.calls.Load() != 4 || len(got) != 8 || ctx.Err() != nil {
		t.Fatalf("calls=%d, samples=%d, ctx=%v", q.calls.Load(), len(got), ctx.Err())
	}
	close(got)
	rounds := map[int64]int{}
	for s := range got {
		rounds[s.id]++
		n := rounds[s.id]
		wantSeen := uint64(0)
		if s.id == -1 {
			wantSeen = uint64(n - 1)
		}
		if s.slow != (n == 2) || s.down != (n == 4) || s.seen != wantSeen {
			t.Errorf("group sample %d = %+v", n, s)
		}
	}
	if rounds[-1] != 4 || rounds[-2] != 4 {
		t.Fatalf("sample counts=%v", rounds)
	}
}

func TestOperationsCancellationJoinsGroupReports(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	ticks := make(chan time.Time, 1)
	ticks <- time.Now()
	var started, finished atomic.Int32
	monitorOperationTicks(work, ticks, []int64{-1, -2}, &operationsQueueStub{}, func(poll context.Context, _ *operationsGroup, _, _ bool) {
		if started.Add(1) == 2 {
			cancel()
		}
		<-poll.Done()
		finished.Add(1)
	})
	if ctx.Err() != nil || finished.Load() != 2 {
		t.Fatalf("reports finished=%d, ctx=%v", finished.Load(), ctx.Err())
	}
}
