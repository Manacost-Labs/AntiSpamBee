package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type shutdownRunnerStub struct {
	started  chan struct{}
	release  chan struct{}
	calls    atomic.Int32
	stepDone atomic.Bool
}

func (s *shutdownRunnerStub) RunOnce(ctx context.Context) (bool, error) {
	if s.calls.Add(1) == 1 {
		close(s.started)
		<-s.release
		if ctx.Err() == nil {
			s.stepDone.Store(true)
		}
	}
	return true, nil
}

func TestConsumeActionsFinishesInFlightStepOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	runner := &shutdownRunnerStub{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() {
		done <- consumeActions(ctx, runner, 10*time.Millisecond)
	}()
	<-runner.started
	cancel()
	close(runner.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("consumeActions() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("consumeActions did not exit after shutdown")
	}
	if !runner.stepDone.Load() || runner.calls.Load() != 1 {
		t.Fatalf("stepDone=%v calls=%d, want true and 1", runner.stepDone.Load(), runner.calls.Load())
	}
}
