package teeserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	attestationpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/attestation"
	bmsaiagentpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/bmsaiagent"
	gecel "github.com/google/go-eventlog/cel"
	"github.com/google/go-tpm-tools/cel"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newGB300TestServer(t *testing.T, agent fakeGB300AttestationAgent, cfg *GB300Config) (*TeeServer, http.Handler) {
	t.Helper()
	var opts []Option
	if cfg != nil {
		opts = append(opts, WithGB300Config(cfg))
	}
	srv, err := New(t.Context(), nil, agent, logging.SimpleLogger(), false, AttestClients{}, opts...)
	if err != nil {
		t.Fatalf("teeserver.New() failed: %v", err)
	}
	return srv, srv.server.Handler
}

func defaultGB300Deps() (fakeGB300AttestationAgent, *GB300Config) {
	agent := fakeGB300AttestationAgent{
		attestGB300Func: func(_ context.Context, _ []byte) (*bmsaiagentpb.Gb300Evidence, error) {
			return &bmsaiagentpb.Gb300Evidence{}, nil
		},
	}
	cfg := &GB300Config{
		SetGPUReadyState: func(context.Context) error { return nil },
		CollectStage2GPU: func(nonce []byte) (*attestationpb.NvidiaAttestationReport, error) {
			return &attestationpb.NvidiaAttestationReport{Nonce: append([]byte(nil), nonce...)}, nil
		},
		VerifyStage2GPU: func(context.Context, *attestationpb.NvidiaAttestationReport, []byte) error {
			return nil
		},
	}
	return agent, cfg
}

func TestSetGPUReadyState_NotRegisteredOnNonGB300(t *testing.T) {
	_, handler := newGB300TestServer(t, fakeGB300AttestationAgent{}, nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestSetGPUReadyState_MethodAndBodyValidation(t *testing.T) {
	srv, handler := newGB300TestServer(t, fakeGB300AttestationAgent{}, &GB300Config{})
	srv.MarkLaunchSeparatorMeasured()

	tests := []struct {
		name     string
		method   string
		body     string
		wantCode int
	}{
		{name: "GET rejected", method: http.MethodGet, body: "", wantCode: http.StatusMethodNotAllowed},
		{name: "malformed JSON", method: http.MethodPost, body: "{", wantCode: http.StatusBadRequest},
		{name: "non-empty JSON object", method: http.MethodPost, body: `{"extra":true}`, wantCode: http.StatusBadRequest},
		{name: "JSON array rejected", method: http.MethodPost, body: `[]`, wantCode: http.StatusBadRequest},
		{name: "trailing JSON rejected", method: http.MethodPost, body: `{}{}`, wantCode: http.StatusBadRequest},
		{name: "oversized body rejected", method: http.MethodPost, body: strings.Repeat(" ", maxSetReadyStateBodySize+1), wantCode: http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(tc.method, gpuSetReadyStateEndpoint, strings.NewReader(tc.body)))
			if w.Code != tc.wantCode {
				t.Errorf("status = %d (body=%q), want %d", w.Code, w.Body.String(), tc.wantCode)
			}
		})
	}
}

func TestSetGPUReadyState_MissingDependencyFailsClosed(t *testing.T) {
	agent, cfg := defaultGB300Deps()
	var rpcCalls atomic.Int32
	cfg.SetGPUReadyState = func(context.Context) error {
		rpcCalls.Add(1)
		return nil
	}
	cfg.VerifyStage2GPU = nil
	srv, handler := newGB300TestServer(t, agent, cfg)
	srv.MarkLaunchSeparatorMeasured()

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d (body=%q), want %d", w.Code, w.Body.String(), http.StatusInternalServerError)
	}
	if rpcCalls.Load() != 0 {
		t.Fatalf("SetGPUReadyState called %d times with nil VerifyStage2GPU, want 0", rpcCalls.Load())
	}
}

func TestSetGPUReadyState_BeforeSeparatorReturns412NotLatched(t *testing.T) {
	agent, cfg := defaultGB300Deps()
	var rpcCalls atomic.Int32
	cfg.SetGPUReadyState = func(context.Context) error {
		rpcCalls.Add(1)
		return nil
	}

	srv, handler := newGB300TestServer(t, agent, cfg)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("before separator status = %d, want %d", w.Code, http.StatusPreconditionFailed)
	}
	if rpcCalls.Load() != 0 {
		t.Fatalf("SetGPUReadyState called %d times before separator, want 0", rpcCalls.Load())
	}

	srv.MarkLaunchSeparatorMeasured()
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("after separator status = %d (body=%q), want %d", w2.Code, w2.Body.String(), http.StatusOK)
	}
}

func TestSetGPUReadyState_GRPCErrorMappingAndNotLatched(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode int
	}{
		{name: "FailedPrecondition", err: status.Error(codes.FailedPrecondition, "fabric not ready"), wantCode: http.StatusPreconditionFailed},
		{name: "wrapped FailedPrecondition", err: fmt.Errorf("rpc: %w", status.Error(codes.FailedPrecondition, "fabric not ready")), wantCode: http.StatusPreconditionFailed},
		{name: "Unavailable", err: status.Error(codes.Unavailable, "socket down"), wantCode: http.StatusServiceUnavailable},
		{name: "DeadlineExceeded", err: status.Error(codes.DeadlineExceeded, "timeout"), wantCode: http.StatusServiceUnavailable},
		{name: "Canceled", err: status.Error(codes.Canceled, "canceled"), wantCode: http.StatusServiceUnavailable},
		{name: "context.DeadlineExceeded", err: context.DeadlineExceeded, wantCode: http.StatusServiceUnavailable},
		{name: "Unimplemented", err: status.Error(codes.Unimplemented, "unsupported"), wantCode: http.StatusNotImplemented},
		{name: "Aborted", err: status.Error(codes.Aborted, "host shutting down"), wantCode: http.StatusInternalServerError},
		{name: "Internal", err: status.Error(codes.Internal, "nvml error"), wantCode: http.StatusInternalServerError},
		{name: "generic error", err: errors.New("boom"), wantCode: http.StatusInternalServerError},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			agent, cfg := defaultGB300Deps()
			failOnce := true
			cfg.SetGPUReadyState = func(context.Context) error {
				if failOnce {
					failOnce = false
					return tc.err
				}
				return nil
			}
			srv, handler := newGB300TestServer(t, agent, cfg)
			srv.MarkLaunchSeparatorMeasured()

			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
			if w.Code != tc.wantCode {
				t.Fatalf("first call status = %d (body=%q), want %d", w.Code, w.Body.String(), tc.wantCode)
			}

			w2 := httptest.NewRecorder()
			handler.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
			if w2.Code != http.StatusOK {
				t.Fatalf("retry status = %d (body=%q), want %d", w2.Code, w2.Body.String(), http.StatusOK)
			}
		})
	}
}

func TestSetGPUReadyState_RetryableStage2ErrorsNotLatched(t *testing.T) {
	t.Run("stage 2 GPU collection error returns 503 then recovers", func(t *testing.T) {
		agent, cfg := defaultGB300Deps()
		failCollect := true
		cfg.CollectStage2GPU = func(nonce []byte) (*attestationpb.NvidiaAttestationReport, error) {
			if failCollect {
				failCollect = false
				return nil, errors.New("nvml transient error")
			}
			return &attestationpb.NvidiaAttestationReport{Nonce: nonce}, nil
		}
		srv, handler := newGB300TestServer(t, agent, cfg)
		srv.MarkLaunchSeparatorMeasured()

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("first call status = %d, want %d", w.Code, http.StatusServiceUnavailable)
		}

		w2 := httptest.NewRecorder()
		handler.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
		if w2.Code != http.StatusOK {
			t.Fatalf("retry status = %d (body=%q), want %d", w2.Code, w2.Body.String(), http.StatusOK)
		}
	})

	verifyErrCases := []struct {
		name     string
		err      error
		wantCode int
	}{
		{name: "Unavailable", err: status.Error(codes.Unavailable, "agent busy"), wantCode: http.StatusServiceUnavailable},
		{name: "DeadlineExceeded", err: status.Error(codes.DeadlineExceeded, "timeout"), wantCode: http.StatusServiceUnavailable},
		{name: "context.Canceled", err: context.Canceled, wantCode: http.StatusServiceUnavailable},
		{name: "InvalidArgument", err: status.Error(codes.InvalidArgument, "missing report"), wantCode: http.StatusInternalServerError},
		{name: "Internal", err: status.Error(codes.Internal, "tpm error"), wantCode: http.StatusInternalServerError},
	}
	for _, tc := range verifyErrCases {
		t.Run("verify "+tc.name, func(t *testing.T) {
			agent, cfg := defaultGB300Deps()
			failOnce := true
			cfg.VerifyStage2GPU = func(context.Context, *attestationpb.NvidiaAttestationReport, []byte) error {
				if failOnce {
					failOnce = false
					return tc.err
				}
				return nil
			}
			srv, handler := newGB300TestServer(t, agent, cfg)
			srv.MarkLaunchSeparatorMeasured()

			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
			if w.Code != tc.wantCode {
				t.Fatalf("first call status = %d (body=%q), want %d", w.Code, w.Body.String(), tc.wantCode)
			}

			w2 := httptest.NewRecorder()
			handler.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
			if w2.Code != http.StatusOK {
				t.Fatalf("retry status = %d (body=%q), want %d", w2.Code, w2.Body.String(), http.StatusOK)
			}
		})
	}
}

func TestSetGPUReadyState_HappyPathLatchAndPlumbing(t *testing.T) {
	var (
		gotR2Nonce     []byte
		gotVerifyNonce []byte
		gotVerifyRep   *attestationpb.NvidiaAttestationReport
		wantRep        = &attestationpb.NvidiaAttestationReport{Nonce: []byte("stage2")}
		rpcCalls       atomic.Int32
		r2Calls        atomic.Int32
		verifyCalls    atomic.Int32
	)
	agent, cfg := defaultGB300Deps()
	cfg.SetGPUReadyState = func(context.Context) error {
		rpcCalls.Add(1)
		return nil
	}
	cfg.CollectStage2GPU = func(nonce []byte) (*attestationpb.NvidiaAttestationReport, error) {
		r2Calls.Add(1)
		gotR2Nonce = append([]byte(nil), nonce...)
		return wantRep, nil
	}
	cfg.VerifyStage2GPU = func(_ context.Context, rep *attestationpb.NvidiaAttestationReport, nonce []byte) error {
		verifyCalls.Add(1)
		gotVerifyRep = rep
		gotVerifyNonce = append([]byte(nil), nonce...)
		return nil
	}

	srv, handler := newGB300TestServer(t, agent, cfg)
	srv.MarkLaunchSeparatorMeasured()

	w1 := httptest.NewRecorder()
	handler.ServeHTTP(w1, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
	if w1.Code != http.StatusOK || w1.Body.String() != "{}" {
		t.Fatalf("first call = (%d, %q), want (200, \"{}\")", w1.Code, w1.Body.String())
	}
	if len(gotR2Nonce) != challengeSize || !bytes.Equal(gotR2Nonce, gotVerifyNonce) {
		t.Fatalf("stage 2 nonce mismatch: collect=%x verify=%x", gotR2Nonce, gotVerifyNonce)
	}
	if gotVerifyRep != wantRep {
		t.Fatalf("VerifyStage2GPU received unexpected report pointer")
	}

	// Second call hits 200 latch without re-invoking any backend.
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
	if w2.Code != http.StatusOK {
		t.Fatalf("latched call status = %d, want %d", w2.Code, http.StatusOK)
	}
	if rpcCalls.Load() != 1 || r2Calls.Load() != 1 || verifyCalls.Load() != 1 {
		t.Fatalf("backend calls = (rpc=%d, r2=%d, verify=%d), want (1, 1, 1)", rpcCalls.Load(), r2Calls.Load(), verifyCalls.Load())
	}

	// /v1/evidence continues to work normally after 200 latch.
	wEv := httptest.NewRecorder()
	handler.ServeHTTP(wEv, httptest.NewRequest(http.MethodPost, evidenceEndpoint, strings.NewReader(`{"challenge":"dGVzdC1jaGFsbGVuZ2U="}`)))
	if wEv.Code != http.StatusOK {
		t.Fatalf("/v1/evidence status = %d (body=%q), want %d", wEv.Code, wEv.Body.String(), http.StatusOK)
	}
}

func TestSetGPUReadyState_ConflictLatchBlocksRepeatAndEvidence(t *testing.T) {
	for _, code := range []codes.Code{codes.FailedPrecondition, codes.DataLoss} {
		t.Run(code.String(), func(t *testing.T) {
			agent, cfg := defaultGB300Deps()
			var rpcCalls, verifyCalls, attestCalls atomic.Int32
			agent.attestGB300Func = func(_ context.Context, _ []byte) (*bmsaiagentpb.Gb300Evidence, error) {
				attestCalls.Add(1)
				return &bmsaiagentpb.Gb300Evidence{}, nil
			}
			cfg.SetGPUReadyState = func(context.Context) error {
				rpcCalls.Add(1)
				return nil
			}
			cfg.VerifyStage2GPU = func(context.Context, *attestationpb.NvidiaAttestationReport, []byte) error {
				verifyCalls.Add(1)
				return fmt.Errorf("verify: %w", status.Error(code, "gpu measurement mismatch"))
			}
			srv, handler := newGB300TestServer(t, agent, cfg)
			srv.MarkLaunchSeparatorMeasured()

			w1 := httptest.NewRecorder()
			handler.ServeHTTP(w1, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
			if w1.Code != http.StatusConflict {
				t.Fatalf("first call status = %d (body=%q), want %d", w1.Code, w1.Body.String(), http.StatusConflict)
			}

			w2 := httptest.NewRecorder()
			handler.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
			if w2.Code != http.StatusConflict {
				t.Fatalf("latched repeat status = %d, want %d", w2.Code, http.StatusConflict)
			}

			wEv := httptest.NewRecorder()
			handler.ServeHTTP(wEv, httptest.NewRequest(http.MethodPost, evidenceEndpoint, strings.NewReader(`{"challenge":"dGVzdC1jaGFsbGVuZ2U="}`)))
			if wEv.Code != http.StatusConflict {
				t.Fatalf("/v1/evidence after 409 latch status = %d (body=%q), want %d", wEv.Code, wEv.Body.String(), http.StatusConflict)
			}

			if rpcCalls.Load() != 1 || verifyCalls.Load() != 1 || attestCalls.Load() != 0 {
				t.Fatalf("backend calls after 409 latch = (rpc=%d, verify=%d, attest=%d), want (1, 1, 0)", rpcCalls.Load(), verifyCalls.Load(), attestCalls.Load())
			}
		})
	}
}

func TestSetGPUReadyState_ConcurrentRequests(t *testing.T) {
	agent, cfg := defaultGB300Deps()
	var rpcCalls atomic.Int32
	cfg.SetGPUReadyState = func(context.Context) error {
		rpcCalls.Add(1)
		time.Sleep(10 * time.Millisecond)
		return nil
	}
	srv, handler := newGB300TestServer(t, agent, cfg)
	srv.MarkLaunchSeparatorMeasured()

	const workers = 8
	var wg sync.WaitGroup
	codesCh := make(chan int, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
			codesCh <- w.Code
		}()
	}
	wg.Wait()
	close(codesCh)

	for code := range codesCh {
		if code != http.StatusOK {
			t.Errorf("concurrent request got status %d, want %d", code, http.StatusOK)
		}
	}
	if got := rpcCalls.Load(); got != 1 {
		t.Fatalf("SetGPUReadyState called %d times across %d concurrent requests, want 1", got, workers)
	}
}

func TestRecordWorkloadEvent_NotRegisteredOnNonGB300(t *testing.T) {
	_, handler := newGB300TestServer(t, fakeGB300AttestationAgent{}, nil)
	body := `{"payload":"` + base64.StdEncoding.EncodeToString([]byte("manifest")) + `"}`
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, eventsEndpoint, strings.NewReader(body)))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestRecordWorkloadEvent_ValidationAndSizeLimit(t *testing.T) {
	agent, cfg := defaultGB300Deps()
	agent.measureEventFunc = func(gecel.Content) error { return nil }
	srv, handler := newGB300TestServer(t, agent, cfg)
	srv.MarkLaunchSeparatorMeasured()

	wReady := httptest.NewRecorder()
	handler.ServeHTTP(wReady, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
	if wReady.Code != http.StatusOK {
		t.Fatalf("setReadyState status = %d, want %d", wReady.Code, http.StatusOK)
	}

	exactDecoded := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), maxWorkloadEventBytes))
	oversizedDecoded := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), maxWorkloadEventBytes+1))
	oversizedBody := strings.Repeat(" ", base64.StdEncoding.EncodedLen(maxWorkloadEventBytes)+eventsJSONEnvelopeOverhead+1)

	tests := []struct {
		name     string
		method   string
		body     string
		wantCode int
	}{
		{name: "GET rejected", method: http.MethodGet, body: "", wantCode: http.StatusMethodNotAllowed},
		{name: "malformed JSON", method: http.MethodPost, body: "{", wantCode: http.StatusBadRequest},
		{name: "unknown field", method: http.MethodPost, body: `{"payload":"YWJj","extra":1}`, wantCode: http.StatusBadRequest},
		{name: "trailing JSON", method: http.MethodPost, body: `{"payload":"YWJj"}{}`, wantCode: http.StatusBadRequest},
		{name: "missing payload", method: http.MethodPost, body: `{}`, wantCode: http.StatusBadRequest},
		{name: "empty payload string", method: http.MethodPost, body: `{"payload":""}`, wantCode: http.StatusBadRequest},
		{name: "newline-only base64 payload", method: http.MethodPost, body: `{"payload":"\r\n"}`, wantCode: http.StatusBadRequest},
		{name: "invalid base64", method: http.MethodPost, body: `{"payload":"!!!not-base64!!!"}`, wantCode: http.StatusBadRequest},
		{name: "decoded payload at exact cap", method: http.MethodPost, body: `{"payload":"` + exactDecoded + `"}`, wantCode: http.StatusOK},
		{name: "decoded payload exceeds cap", method: http.MethodPost, body: `{"payload":"` + oversizedDecoded + `"}`, wantCode: http.StatusRequestEntityTooLarge},
		{name: "raw body exceeds cap", method: http.MethodPost, body: oversizedBody, wantCode: http.StatusRequestEntityTooLarge},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(tc.method, eventsEndpoint, strings.NewReader(tc.body)))
			if w.Code != tc.wantCode {
				t.Errorf("status = %d (body=%q), want %d", w.Code, w.Body.String(), tc.wantCode)
			}
		})
	}

	t.Run("nil request body rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, eventsEndpoint, nil)
		req.Body = nil
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
		}
	})
}

func TestRecordWorkloadEvent_OrderingAndLifecycle(t *testing.T) {
	wantPayload := []byte(`{"cluster_id":"cluster-01","nodes":4}`)
	reqBody := `{"payload":"` + base64.StdEncoding.EncodeToString(wantPayload) + `"}`

	var measured []cel.CosTlv
	agent, cfg := defaultGB300Deps()
	agent.measureEventFunc = func(c gecel.Content) error {
		tlv, ok := c.(cel.CosTlv)
		if !ok {
			return fmt.Errorf("unexpected content type %T", c)
		}
		if len(measured) > 0 {
			return fmt.Errorf("BMSAI MeasureEvent failed: %w", status.Error(codes.AlreadyExists, "already recorded"))
		}
		measured = append(measured, tlv)
		return nil
	}
	srv, handler := newGB300TestServer(t, agent, cfg)

	// 1. Before LaunchSeparator -> 412.
	w1 := httptest.NewRecorder()
	handler.ServeHTTP(w1, httptest.NewRequest(http.MethodPost, eventsEndpoint, strings.NewReader(reqBody)))
	if w1.Code != http.StatusPreconditionFailed {
		t.Fatalf("before separator status = %d, want %d", w1.Code, http.StatusPreconditionFailed)
	}

	// 2. After LaunchSeparator, before setReadyState 200 -> 412.
	srv.MarkLaunchSeparatorMeasured()
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, eventsEndpoint, strings.NewReader(reqBody)))
	if w2.Code != http.StatusPreconditionFailed {
		t.Fatalf("before setReadyState status = %d, want %d", w2.Code, http.StatusPreconditionFailed)
	}

	// 3. Complete setReadyState -> 200.
	wReady := httptest.NewRecorder()
	handler.ServeHTTP(wReady, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
	if wReady.Code != http.StatusOK {
		t.Fatalf("setReadyState status = %d (body=%q), want %d", wReady.Code, wReady.Body.String(), http.StatusOK)
	}

	// 4. First POST /v1/events succeeds and measures cel.WorkloadEventType (12).
	w3 := httptest.NewRecorder()
	handler.ServeHTTP(w3, httptest.NewRequest(http.MethodPost, eventsEndpoint, strings.NewReader(reqBody)))
	if w3.Code != http.StatusOK || w3.Body.String() != "{}" {
		t.Fatalf("first /v1/events = (%d, %q), want (200, \"{}\")", w3.Code, w3.Body.String())
	}
	if len(measured) != 1 || measured[0].EventType != cel.WorkloadEventType || !bytes.Equal(measured[0].EventContent, wantPayload) {
		t.Fatalf("measured = %+v, want 1 event of type %d with %q", measured, cel.WorkloadEventType, wantPayload)
	}

	// 5. Second POST /v1/events maps wrapped AlreadyExists -> 429.
	w4 := httptest.NewRecorder()
	handler.ServeHTTP(w4, httptest.NewRequest(http.MethodPost, eventsEndpoint, strings.NewReader(reqBody)))
	if w4.Code != http.StatusTooManyRequests {
		t.Fatalf("second /v1/events status = %d (body=%q), want %d", w4.Code, w4.Body.String(), http.StatusTooManyRequests)
	}
}

func TestRecordWorkloadEvent_ConflictLatchAndAgentError(t *testing.T) {
	reqBody := `{"payload":"` + base64.StdEncoding.EncodeToString([]byte("manifest")) + `"}`

	t.Run("latched 409 blocks /v1/events with 409", func(t *testing.T) {
		agent, cfg := defaultGB300Deps()
		cfg.VerifyStage2GPU = func(context.Context, *attestationpb.NvidiaAttestationReport, []byte) error {
			return status.Error(codes.FailedPrecondition, "drift")
		}
		var measureCalled atomic.Int32
		agent.measureEventFunc = func(gecel.Content) error {
			measureCalled.Add(1)
			return nil
		}
		srv, handler := newGB300TestServer(t, agent, cfg)
		srv.MarkLaunchSeparatorMeasured()

		wReady := httptest.NewRecorder()
		handler.ServeHTTP(wReady, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
		if wReady.Code != http.StatusConflict {
			t.Fatalf("setReadyState status = %d, want %d", wReady.Code, http.StatusConflict)
		}

		wEv := httptest.NewRecorder()
		handler.ServeHTTP(wEv, httptest.NewRequest(http.MethodPost, eventsEndpoint, strings.NewReader(reqBody)))
		if wEv.Code != http.StatusConflict {
			t.Fatalf("/v1/events after 409 latch status = %d (body=%q), want %d", wEv.Code, wEv.Body.String(), http.StatusConflict)
		}
		if measureCalled.Load() != 0 {
			t.Fatalf("MeasureEvent called %d times after 409 latch, want 0", measureCalled.Load())
		}
	})

	t.Run("agent internal error returns 500", func(t *testing.T) {
		agent, cfg := defaultGB300Deps()
		agent.measureEventFunc = func(gecel.Content) error {
			return fmt.Errorf("BMSAI MeasureEvent failed: %w", status.Error(codes.Internal, "tpm error"))
		}
		srv, handler := newGB300TestServer(t, agent, cfg)
		srv.MarkLaunchSeparatorMeasured()

		wReady := httptest.NewRecorder()
		handler.ServeHTTP(wReady, httptest.NewRequest(http.MethodPost, gpuSetReadyStateEndpoint, strings.NewReader("{}")))
		if wReady.Code != http.StatusOK {
			t.Fatalf("setReadyState status = %d, want %d", wReady.Code, http.StatusOK)
		}

		wEv := httptest.NewRecorder()
		handler.ServeHTTP(wEv, httptest.NewRequest(http.MethodPost, eventsEndpoint, strings.NewReader(reqBody)))
		if wEv.Code != http.StatusInternalServerError {
			t.Fatalf("/v1/events on agent internal error status = %d (body=%q), want %d", wEv.Code, wEv.Body.String(), http.StatusInternalServerError)
		}
	})
}
