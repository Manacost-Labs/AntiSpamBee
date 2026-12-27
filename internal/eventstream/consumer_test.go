package eventstream

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"antispambee/internal/events"
	"github.com/nats-io/nats.go/jetstream"
)

type processorStub struct {
	err        error
	processed  []events.TelegramUpdate
	operations *[]string
}

func (p *processorStub) Process(_ context.Context, event events.TelegramUpdate) error {
	p.processed = append(p.processed, event)
	*p.operations = append(*p.operations, "process")
	return p.err
}

type messageStub struct {
	data         []byte
	ackErr       error
	nakErr       error
	termErr      error
	ackCount     int
	termCount    int
	numDelivered uint64
	nakDelays    []time.Duration
	operations   *[]string
}

func (m *messageStub) Data() []byte { return m.data }

func (m *messageStub) InProgress() error { return nil }

func (m *messageStub) Term() error {
	m.termCount++
	*m.operations = append(*m.operations, "term")
	return m.termErr
}

func (m *messageStub) Metadata() (*jetstream.MsgMetadata, error) {
	if m.numDelivered == 0 {
		return &jetstream.MsgMetadata{NumDelivered: 1}, nil
	}
	return &jetstream.MsgMetadata{NumDelivered: m.numDelivered}, nil
}

func (m *messageStub) DoubleAck(context.Context) error {
	m.ackCount++
	*m.operations = append(*m.operations, "ack")
	return m.ackErr
}

func (m *messageStub) NakWithDelay(delay time.Duration) error {
	m.nakDelays = append(m.nakDelays, delay)
	*m.operations = append(*m.operations, "nak")
	return m.nakErr
}

func TestHandlerPersistsBeforeAcknowledging(t *testing.T) {
	operations := []string{}
	processor := &processorStub{operations: &operations}
	message := &messageStub{
		data:       []byte(`{"schema_version":"1","tenant_id":"9d83e552-8910-4c46-b55a-63074078829e","event_id":"82373d0f-5740-5f07-b4e8-02c2f4edd824","source_key":"telegram:123456:789","bot_id":123456,"update_id":789,"payload":{}}`),
		operations: &operations,
	}

	handler, err := NewHandler(processor, time.Second)
	if err != nil {
		t.Fatalf("create handler: %v", err)
	}
	if err := handler.Handle(context.Background(), message); err != nil {
		t.Fatalf("handle message: %v", err)
	}

	if !reflect.DeepEqual(operations, []string{"process", "ack"}) {
		t.Errorf("operations = %v, want process then ack", operations)
	}
	if len(processor.processed) != 1 || processor.processed[0].SourceKey != "telegram:123456:789" {
		t.Fatalf("processed events = %#v", processor.processed)
	}
	if message.ackCount != 1 || len(message.nakDelays) != 0 {
		t.Errorf("ack count = %d, nak delays = %v", message.ackCount, message.nakDelays)
	}
}

func TestHandlerNaksWhenPersistenceFails(t *testing.T) {
	operations := []string{}
	processor := &processorStub{err: errors.New("database unavailable"), operations: &operations}
	message := &messageStub{
		data:       []byte(`{"schema_version":"1","tenant_id":"9d83e552-8910-4c46-b55a-63074078829e","event_id":"82373d0f-5740-5f07-b4e8-02c2f4edd824","source_key":"telegram:123456:789","bot_id":123456,"update_id":789}`),
		operations: &operations,
	}

	handler, err := NewHandler(processor, 3*time.Second)
	if err != nil {
		t.Fatalf("create handler: %v", err)
	}
	if err := handler.Handle(context.Background(), message); err == nil {
		t.Fatal("handle message succeeded, want error")
	}

	if !reflect.DeepEqual(operations, []string{"process", "nak"}) {
		t.Errorf("operations = %v, want process then nak", operations)
	}
	if message.ackCount != 0 || !reflect.DeepEqual(message.nakDelays, []time.Duration{3 * time.Second}) {
		t.Errorf("ack count = %d, nak delays = %v", message.ackCount, message.nakDelays)
	}
}

func TestHandlerTerminatesMalformedEvent(t *testing.T) {
	operations := []string{}
	processor := &processorStub{operations: &operations}
	message := &messageStub{data: []byte(`{"update_id":`), operations: &operations}

	handler, err := NewHandler(processor, time.Second)
	if err != nil {
		t.Fatalf("create handler: %v", err)
	}
	err = handler.Handle(context.Background(), message)
	if !errors.Is(err, ErrMalformedEvent) {
		t.Fatalf("handle malformed event err = %v, want ErrMalformedEvent", err)
	}
	if len(processor.processed) != 0 || message.ackCount != 0 || len(message.nakDelays) != 0 || message.termCount != 1 {
		t.Errorf("processed = %d, ack = %d, naks = %v, terms = %d", len(processor.processed), message.ackCount, message.nakDelays, message.termCount)
	}
}

type fastRetryTestErr struct{}

func (fastRetryTestErr) Error() string   { return "temporarily unavailable" }
func (fastRetryTestErr) FastRetry() bool { return true }

func TestHandlerAppliesBoundedExponentialBackoffAndPreservesFastRetry(t *testing.T) {
	const payload = `{"schema_version":"1","tenant_id":"9d83e552-8910-4c46-b55a-63074078829e","event_id":"82373d0f-5740-5f07-b4e8-02c2f4edd824","source_key":"telegram:123456:789","bot_id":123456,"update_id":789}`
	for _, tc := range []struct {
		name         string
		err          error
		numDelivered uint64
		want         time.Duration
	}{
		{"first attempt", errors.New("db error"), 1, 5 * time.Second},
		{"second attempt", errors.New("db error"), 2, 10 * time.Second},
		{"third attempt", errors.New("db error"), 3, 20 * time.Second},
		{"capped backoff", errors.New("db error"), 12, 5 * time.Minute},
		{"fast retry stays short", fastRetryTestErr{}, 5, 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := []string{}
			handler, err := NewHandler(&processorStub{err: tc.err, operations: &ops}, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			msg := &messageStub{data: []byte(payload), numDelivered: tc.numDelivered, operations: &ops}
			if err := handler.Handle(context.Background(), msg); err == nil {
				t.Fatal("expected error")
			}
			if len(msg.nakDelays) != 1 || msg.nakDelays[0] != tc.want {
				t.Fatalf("nak delays = %v, want [%s]", msg.nakDelays, tc.want)
			}
		})
	}
}
