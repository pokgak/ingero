// Package export — otlp_event_logs.go exports individual stored events as OTEL logs.
//
// Only events that pass shouldStore() are exported — the same subset that
// ingero persists to SQLite for `ingero explain`. This is ~1-2% of total
// event volume: anomalies, sync ops, OOM kills, process lifecycle, TCP
// retransmits, slow I/O, and sched_switch for CUDA-active PIDs.
//
// Events are batched and flushed periodically to avoid per-event HTTP overhead.
package export

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/ingero-io/ingero/pkg/events"
)

// EventLogBuffer batches stored events and flushes them as OTEL log records.
type EventLogBuffer struct {
	exporter  *OTLPExporter
	mu        sync.Mutex
	batch     []events.Event
	batchSize int
	lastFlush time.Time
}

// NewEventLogBuffer creates a buffer that flushes events as OTEL logs.
// batchSize controls max events per flush (default 100).
func NewEventLogBuffer(exporter *OTLPExporter, batchSize int) *EventLogBuffer {
	if exporter == nil {
		return nil
	}
	if batchSize <= 0 {
		batchSize = 100
	}
	return &EventLogBuffer{
		exporter:  exporter,
		batchSize: batchSize,
		lastFlush: time.Now(),
	}
}

// Record adds an event to the buffer. Call this only for shouldStore()==true events.
// Non-blocking — drops events if buffer is full.
func (b *EventLogBuffer) Record(evt events.Event) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.batch = append(b.batch, evt)
	shouldFlush := len(b.batch) >= b.batchSize || time.Since(b.lastFlush) > 5*time.Second
	var toFlush []events.Event
	if shouldFlush && len(b.batch) > 0 {
		toFlush = b.batch
		b.batch = make([]events.Event, 0, b.batchSize)
		b.lastFlush = time.Now()
	}
	b.mu.Unlock()

	if len(toFlush) > 0 {
		b.flush(toFlush)
	}
}

// Flush forces a flush of any remaining buffered events. Call at shutdown.
func (b *EventLogBuffer) Flush() {
	if b == nil {
		return
	}
	b.mu.Lock()
	toFlush := b.batch
	b.batch = nil
	b.mu.Unlock()

	if len(toFlush) > 0 {
		b.flush(toFlush)
	}
}

func (b *EventLogBuffer) flush(evts []events.Event) {
	var records []otlpLogRecord
	for _, evt := range evts {
		records = append(records, eventToLogRecord(evt))
	}
	if err := b.exporter.pushLogs(records); err != nil {
		b.exporter.debugf("OTLP: event logs flush error: %v", err)
	}
}

func eventToLogRecord(evt events.Event) otlpLogRecord {
	source := evt.Source.String()
	opName := evt.OpName()

	severity := otlpSeverityInfo
	severityText := "INFO"

	// Escalate severity for high-value events.
	if evt.Source == events.SourceHost {
		switch events.HostOp(evt.Op) {
		case events.HostOOMKill, events.HostPodOOMKill:
			severity = otlpSeverityError
			severityText = "ERROR"
		case events.HostPodRestart, events.HostPodEviction:
			severity = otlpSeverityWarn
			severityText = "WARN"
		}
	}
	if evt.Source == events.SourceTCP {
		severity = otlpSeverityWarn
		severityText = "WARN"
	}

	attrs := []otlpKeyValue{
		{Key: "ingero.signal", Value: stringVal("event")},
		{Key: "ingero.source", Value: stringVal(source)},
		{Key: "ingero.operation", Value: stringVal(opName)},
		{Key: "process.pid", Value: otlpValue{IntValue: int64Ptr(int64(evt.PID))}},
	}

	if evt.Duration > 0 {
		durUS := evt.Duration.Microseconds()
		attrs = append(attrs, otlpKeyValue{
			Key: "ingero.duration_us", Value: otlpValue{IntValue: &durUS},
		})
	}
	if evt.GPUID > 0 {
		gpuID := int64(evt.GPUID)
		attrs = append(attrs, otlpKeyValue{
			Key: "ingero.gpu_id", Value: otlpValue{IntValue: &gpuID},
		})
	}
	if evt.Args[0] > 0 {
		arg0 := int64(evt.Args[0])
		attrs = append(attrs, otlpKeyValue{
			Key: "ingero.arg0", Value: otlpValue{IntValue: &arg0},
		})
	}
	if evt.RetCode != 0 {
		retCode := int64(evt.RetCode)
		attrs = append(attrs, otlpKeyValue{
			Key: "ingero.ret_code", Value: otlpValue{IntValue: &retCode},
		})
	}

	// Include stack trace if resolved.
	if len(evt.Stack) > 0 {
		stackStr := formatStack(evt.Stack)
		if stackStr != "" {
			// semconv: exception.stacktrace (Stable) for stack trace strings.
			attrs = append(attrs, otlpKeyValue{
				Key: "exception.stacktrace", Value: stringVal(stackStr),
			})
		}
	}

	body := fmt.Sprintf("%s %s pid=%d dur=%s", source, opName, evt.PID, evt.Duration)

	return otlpLogRecord{
		TimeUnixNano:   fmt.Sprintf("%d", evt.Timestamp.UnixNano()),
		SeverityNumber: severity,
		SeverityText:   severityText,
		Body:           &otlpAnyValue{StringValue: &body},
		Attributes:     attrs,
	}
}

func formatStack(frames []events.StackFrame) string {
	if len(frames) == 0 {
		return ""
	}
	var hasResolved bool
	for _, f := range frames {
		if f.SymbolName != "" || f.PyFunc != "" {
			hasResolved = true
			break
		}
	}
	if !hasResolved {
		return ""
	}

	buf, _ := json.Marshal(frames)
	return string(buf)
}

func int64Ptr(v int64) *int64 { return &v }
