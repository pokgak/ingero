// Package export — otlp_logs.go exports events and chains as OTEL log records.
//
// Two types of log records are emitted:
//   1. Anomalous CUDA events (flagged by the stats engine) — individual event detail
//   2. Causal chain detections — structured chain summary as a log line
//
// This is NOT all events (24K/sec would overwhelm any log backend). Only
// chain-critical signals are exported: anomalies, causal chains, OOM kills,
// and sched_switch clusters.
//
// Uses the same zero-dependency OTLP/HTTP JSON approach as otlp.go.
// Pushes to <endpoint>/v1/logs.
//
// Enabled via --otlp flag (same endpoint as metrics and traces).
package export

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ingero-io/ingero/internal/correlate"
	"github.com/ingero-io/ingero/internal/stats"
)

// PushChainLogs sends causal chains as structured OTEL log records.
func (e *OTLPExporter) PushChainLogs(chains []correlate.CausalChain) error {
	if e == nil || len(chains) == 0 {
		return nil
	}

	var records []otlpLogRecord
	now := time.Now()

	for _, chain := range chains {
		attrs := []otlpKeyValue{
			{Key: "ingero.signal", Value: stringVal("causal_chain")},
			{Key: "ingero.chain.id", Value: stringVal(chain.ID)},
			{Key: "ingero.chain.severity", Value: stringVal(chain.Severity)},
			{Key: "ingero.chain.root_cause", Value: stringVal(chain.RootCause)},
		}
		if len(chain.Recommendations) > 0 {
			recsJSON, _ := json.Marshal(chain.Recommendations)
			attrs = append(attrs, otlpKeyValue{
				Key: "ingero.chain.recommendations", Value: stringVal(string(recsJSON)),
			})
		}
		if chain.Severity == "HIGH" {
			// semconv: error.type (Stable) on log records.
			attrs = append(attrs, otlpKeyValue{
				Key: "error.type", Value: stringVal(chain.RootCause),
			})
		}

		// semconv: SeverityNumber mapping (Stable).
		// INFO=9, WARN=13, ERROR=17.
		severity := otlpSeverityWarn
		severityText := "WARN"
		if chain.Severity == "HIGH" {
			severity = otlpSeverityError
			severityText = "ERROR"
		} else if chain.Severity == "LOW" {
			severity = otlpSeverityInfo
			severityText = "INFO"
		}

		records = append(records, otlpLogRecord{
			TimeUnixNano:   fmt.Sprintf("%d", now.UnixNano()),
			SeverityNumber: severity,
			SeverityText:   severityText,
			Body:           &otlpAnyValue{StringValue: &chain.Summary},
			Attributes:     attrs,
		})
	}

	return e.pushLogs(records)
}

// PushAnomalyLogs sends anomalous operation stats as OTEL log records.
// Called when the stats engine detects p99 spikes or unusual patterns.
func (e *OTLPExporter) PushAnomalyLogs(ops []stats.OpStats) error {
	if e == nil || len(ops) == 0 {
		return nil
	}

	var records []otlpLogRecord
	now := time.Now()

	for _, op := range ops {
		p99US := op.P99.Microseconds()
		p50US := op.P50.Microseconds()
		attrs := []otlpKeyValue{
			{Key: "ingero.signal", Value: stringVal("anomaly")},
			{Key: "ingero.source", Value: stringVal(op.Source.String())},
			{Key: "ingero.op", Value: stringVal(op.Op)},
			{Key: "ingero.count", Value: otlpValue{IntValue: &op.Count}},
			{Key: "ingero.p50_us", Value: otlpValue{IntValue: &p50US}},
			{Key: "ingero.p99_us", Value: otlpValue{IntValue: &p99US}},
		}

		body := fmt.Sprintf("%s %s p99=%s count=%d", op.Source, op.Op, op.P99, op.Count)

		records = append(records, otlpLogRecord{
			TimeUnixNano:   fmt.Sprintf("%d", now.UnixNano()),
			SeverityNumber: otlpSeverityWarn,
			SeverityText:   "WARN",
			Body:           &otlpAnyValue{StringValue: &body},
			Attributes:     attrs,
		})
	}

	return e.pushLogs(records)
}

func (e *OTLPExporter) pushLogs(records []otlpLogRecord) error {
	payload := otlpLogsPayload{
		ResourceLogs: []otlpResourceLogs{{
			Resource: otlpResource{Attributes: e.resourceAttributes()},
			ScopeLogs: []otlpScopeLogs{{
				Scope:      otlpScope{Name: "ingero", Version: e.config.Version},
				LogRecords: records,
			}},
		}},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("OTLP logs marshal: %w", err)
	}

	url := e.logsURL()
	e.debugf("OTLP: pushing %d log records (%d bytes) to %s", len(records), len(body), url)

	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("OTLP logs request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.config.Headers {
		req.Header.Set(k, v)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		e.mu.Lock()
		e.errors++
		if !e.warnedOnce {
			e.warnedOnce = true
			fmt.Fprintf(os.Stderr, "  Warning: OTLP logs push to %s failed: %v\n", url, err)
		}
		e.mu.Unlock()
		return fmt.Errorf("OTLP logs push: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		e.mu.Lock()
		e.pushes++
		e.mu.Unlock()
		return nil
	}

	e.mu.Lock()
	e.errors++
	e.mu.Unlock()
	return fmt.Errorf("OTLP logs push: %d %s", resp.StatusCode, resp.Status)
}

func (e *OTLPExporter) logsURL() string {
	endpoint := e.config.Endpoint
	scheme := "https"
	if e.config.Insecure {
		scheme = "http"
	}
	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		return strings.TrimRight(endpoint, "/") + "/v1/logs"
	}
	return fmt.Sprintf("%s://%s/v1/logs", scheme, endpoint)
}

// ---------------------------------------------------------------------------
// OTLP/HTTP JSON log payload types
// ---------------------------------------------------------------------------

const (
	otlpSeverityInfo  = 9
	otlpSeverityWarn  = 13
	otlpSeverityError = 17
)

type otlpLogsPayload struct {
	ResourceLogs []otlpResourceLogs `json:"resourceLogs"`
}

type otlpResourceLogs struct {
	Resource  otlpResource    `json:"resource"`
	ScopeLogs []otlpScopeLogs `json:"scopeLogs"`
}

type otlpScopeLogs struct {
	Scope      otlpScope        `json:"scope"`
	LogRecords []otlpLogRecord  `json:"logRecords"`
}

type otlpLogRecord struct {
	TimeUnixNano   string          `json:"timeUnixNano"`
	SeverityNumber int             `json:"severityNumber"`
	SeverityText   string          `json:"severityText"`
	Body           *otlpAnyValue   `json:"body,omitempty"`
	Attributes     []otlpKeyValue  `json:"attributes,omitempty"`
}

type otlpAnyValue struct {
	StringValue *string `json:"stringValue,omitempty"`
}
