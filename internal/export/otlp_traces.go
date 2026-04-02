// Package export — otlp_traces.go exports causal chains as OTEL traces.
//
// Each CausalChain maps to one trace:
//   - Root span: the chain itself (severity, summary, root_cause)
//   - Child spans: each ChainEvent in the timeline (layer, op, detail, duration)
//
// Uses the same zero-dependency OTLP/HTTP JSON approach as otlp.go (metrics).
// Pushes to <endpoint>/v1/traces.
//
// Enabled via --otlp flag (same endpoint as metrics).
package export

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ingero-io/ingero/internal/correlate"
)

// PushTraces sends causal chains as OTEL traces to the configured endpoint.
// Each chain becomes a trace with a root span and child spans per timeline event.
// No-op if the exporter is nil or chains is empty.
func (e *OTLPExporter) PushTraces(chains []correlate.CausalChain) error {
	if e == nil || len(chains) == 0 {
		return nil
	}

	payload := e.buildTracesPayload(chains)

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("OTLP traces marshal: %w", err)
	}

	url := e.tracesURL()
	e.debugf("OTLP: pushing %d traces (%d bytes) to %s", len(chains), len(body), url)

	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("OTLP traces request: %w", err)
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
			fmt.Fprintf(os.Stderr, "  Warning: OTLP traces push to %s failed: %v\n", url, err)
		}
		e.mu.Unlock()
		return fmt.Errorf("OTLP traces push: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		e.mu.Lock()
		e.pushes++
		e.mu.Unlock()
		e.debugf("OTLP: traces push OK (%d %s)", resp.StatusCode, resp.Status)
		return nil
	}

	e.mu.Lock()
	e.errors++
	e.mu.Unlock()
	return fmt.Errorf("OTLP traces push: %d %s", resp.StatusCode, resp.Status)
}

func (e *OTLPExporter) tracesURL() string {
	endpoint := e.config.Endpoint
	scheme := "https"
	if e.config.Insecure {
		scheme = "http"
	}
	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		return strings.TrimRight(endpoint, "/") + "/v1/traces"
	}
	return fmt.Sprintf("%s://%s/v1/traces", scheme, endpoint)
}

// ---------------------------------------------------------------------------
// OTLP/HTTP JSON trace payload construction
// ---------------------------------------------------------------------------

type otlpTracesPayload struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource    `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpSpan struct {
	TraceID            string          `json:"traceId"`
	SpanID             string          `json:"spanId"`
	ParentSpanID       string          `json:"parentSpanId,omitempty"`
	Name               string          `json:"name"`
	Kind               int             `json:"kind"` // 1=INTERNAL
	StartTimeUnixNano  string          `json:"startTimeUnixNano"`
	EndTimeUnixNano    string          `json:"endTimeUnixNano"`
	Attributes         []otlpKeyValue  `json:"attributes,omitempty"`
	Status             *otlpSpanStatus `json:"status,omitempty"`
}

type otlpSpanStatus struct {
	Code    int    `json:"code"` // 0=UNSET, 1=OK, 2=ERROR
	Message string `json:"message,omitempty"`
}

func (e *OTLPExporter) buildTracesPayload(chains []correlate.CausalChain) otlpTracesPayload {
	var allSpans []otlpSpan

	for _, chain := range chains {
		traceID := randomHex(16)
		rootSpanID := randomHex(8)

		now := time.Now()
		chainDuration := estimateChainDuration(chain)
		startNano := now.Add(-chainDuration).UnixNano()
		endNano := now.UnixNano()

		// semconv: error.type (Stable) for error classification on spans.
		// Span status: 0=UNSET, 1=OK, 2=ERROR.
		statusCode := 0
		if chain.Severity == "HIGH" {
			statusCode = 2 // ERROR
		}

		// Vendor-namespaced attributes (ingero.*) for chain-specific data.
		rootAttrs := []otlpKeyValue{
			{Key: "ingero.chain.id", Value: stringVal(chain.ID)},
			{Key: "ingero.chain.severity", Value: stringVal(chain.Severity)},
			{Key: "ingero.chain.root_cause", Value: stringVal(chain.RootCause)},
			{Key: "ingero.chain.explanation", Value: stringVal(chain.Explanation)},
		}
		if chain.Severity == "HIGH" {
			// semconv: error.type (Stable) — type/class of the error.
			rootAttrs = append(rootAttrs, otlpKeyValue{
				Key: "error.type", Value: stringVal(chain.RootCause),
			})
		}
		for i, rec := range chain.Recommendations {
			rootAttrs = append(rootAttrs, otlpKeyValue{
				Key:   fmt.Sprintf("ingero.chain.recommendation.%d", i),
				Value: stringVal(rec),
			})
		}

		rootSpan := otlpSpan{
			TraceID:           traceID,
			SpanID:            rootSpanID,
			Name:              fmt.Sprintf("causal-chain/%s", chain.ID),
			Kind:              1, // INTERNAL
			StartTimeUnixNano: fmt.Sprintf("%d", startNano),
			EndTimeUnixNano:   fmt.Sprintf("%d", endNano),
			Attributes:        rootAttrs,
			Status: &otlpSpanStatus{
				Code:    statusCode,
				Message: chain.Summary,
			},
		}
		allSpans = append(allSpans, rootSpan)

		// Child spans for each timeline event in the causal chain.
		for _, evt := range chain.Timeline {
			childSpanID := randomHex(8)

			evtStart := startNano
			evtEnd := endNano
			if !evt.Timestamp.IsZero() {
				evtStart = evt.Timestamp.UnixNano()
				if evt.Duration > 0 {
					evtEnd = evt.Timestamp.Add(evt.Duration).UnixNano()
				} else {
					evtEnd = evtStart + int64(time.Millisecond)
				}
			}

			childAttrs := []otlpKeyValue{
				{Key: "ingero.layer", Value: stringVal(evt.Layer)},
				{Key: "ingero.operation", Value: stringVal(evt.Op)},
				{Key: "ingero.detail", Value: stringVal(evt.Detail)},
			}
			if evt.Duration > 0 {
				durUS := evt.Duration.Microseconds()
				childAttrs = append(childAttrs, otlpKeyValue{
					Key:   "ingero.duration_us",
					Value: otlpValue{IntValue: &durUS},
				})
			}

			childSpan := otlpSpan{
				TraceID:           traceID,
				SpanID:            childSpanID,
				ParentSpanID:      rootSpanID,
				Name:              fmt.Sprintf("%s/%s", evt.Layer, evt.Op),
				Kind:              1,
				StartTimeUnixNano: fmt.Sprintf("%d", evtStart),
				EndTimeUnixNano:   fmt.Sprintf("%d", evtEnd),
				Attributes:        childAttrs,
			}
			allSpans = append(allSpans, childSpan)
		}
	}

	return otlpTracesPayload{
		ResourceSpans: []otlpResourceSpans{{
			Resource: otlpResource{Attributes: e.resourceAttributes()},
			ScopeSpans: []otlpScopeSpans{{
				Scope: otlpScope{Name: "ingero", Version: e.config.Version},
				Spans: allSpans,
			}},
		}},
	}
}

// estimateChainDuration computes the span of time covered by timeline events.
func estimateChainDuration(chain correlate.CausalChain) time.Duration {
	if len(chain.Timeline) == 0 {
		return 5 * time.Second
	}
	var totalDur time.Duration
	for _, evt := range chain.Timeline {
		if evt.Duration > 0 {
			totalDur += evt.Duration
		} else {
			totalDur += time.Millisecond
		}
	}
	if totalDur < time.Second {
		totalDur = time.Second
	}
	return totalDur
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	rand.Read(b)
	return hex.EncodeToString(b)
}
