package teeserver

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	clogging "cloud.google.com/go/logging"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/go-tpm-tools/agent"
	"github.com/google/go-tpm-tools/verifier"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// recordedEntry is one log call captured by recordingLogger.
type recordedEntry struct {
	Severity clogging.Severity
	Msg      string
	Fields   map[string]any
}

// recordingLogger is a logging.Logger that keeps every entry in memory.
type recordingLogger struct {
	mu      sync.Mutex
	entries []recordedEntry
}

func (l *recordingLogger) Log(severity clogging.Severity, msg string, args ...any) {
	fields := map[string]any{}
	for i := 0; i+1 < len(args); i += 2 {
		if key, ok := args[i].(string); ok {
			fields[key] = args[i+1]
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, recordedEntry{Severity: severity, Msg: msg, Fields: fields})
}

func (l *recordingLogger) Info(msg string, args ...any)  { l.Log(clogging.Info, msg, args...) }
func (l *recordingLogger) Warn(msg string, args ...any)  { l.Log(clogging.Warning, msg, args...) }
func (l *recordingLogger) Error(msg string, args ...any) { l.Log(clogging.Error, msg, args...) }
func (l *recordingLogger) Close()                        {}

// tokenRequestEntries returns the token request entries that were logged.
func (l *recordingLogger) tokenRequestEntries() []recordedEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []recordedEntry
	for _, e := range l.entries {
		if e.Msg == TokenRequestLogMessage {
			out = append(out, e)
		}
	}
	return out
}

func TestTokenRequestLogging(t *testing.T) {
	okAgent := fakeAttestationAgent{
		attestWithClientFunc: func(context.Context, agent.AttestAgentOpts, verifier.Client) ([]byte, error) {
			return []byte("token"), nil
		},
	}
	internalErrAgent := fakeAttestationAgent{
		attestWithClientFunc: func(context.Context, agent.AttestAgentOpts, verifier.Client) ([]byte, error) {
			return nil, status.Error(codes.Internal, "verifier unavailable")
		},
	}

	testCases := []struct {
		name       string
		clients    AttestClients
		agent      agent.AttestationAgent
		method     string
		path       string
		body       string
		wantFields map[string]any
	}{
		{
			name:    "GCA default token",
			clients: AttestClients{GCA: &fakeVerifierClient{}},
			agent:   okAgent,
			method:  http.MethodGet,
			path:    gcaEndpoint,
			wantFields: map[string]any{
				"verifier": verifierGCA, "request_type": requestTypeDefault,
				"status": tokenRequestStatusOK, "http_status": http.StatusOK,
			},
		},
		{
			name:    "ITA default token",
			clients: AttestClients{ITA: &fakeVerifierClient{}},
			agent:   okAgent,
			method:  http.MethodGet,
			path:    itaEndpoint,
			wantFields: map[string]any{
				"verifier": verifierITA, "request_type": requestTypeDefault,
				"status": tokenRequestStatusOK, "http_status": http.StatusOK,
			},
		},
		{
			name:    "ITA custom token",
			clients: AttestClients{ITA: &fakeVerifierClient{}},
			agent:   okAgent,
			method:  http.MethodPost,
			path:    itaEndpoint,
			body:    `{"audience":"aud","token_type":"OIDC"}`,
			wantFields: map[string]any{
				"verifier": verifierITA, "request_type": requestTypeCustom,
				"status": tokenRequestStatusOK, "http_status": http.StatusOK,
			},
		},
		{
			name:    "ITA client missing",
			clients: AttestClients{GCA: &fakeVerifierClient{}},
			agent:   okAgent,
			method:  http.MethodGet,
			path:    itaEndpoint,
			wantFields: map[string]any{
				"verifier": verifierITA, "request_type": requestTypeDefault,
				"status": tokenRequestStatusError, "http_status": http.StatusInternalServerError,
			},
		},
		{
			name:    "ITA bad custom request",
			clients: AttestClients{ITA: &fakeVerifierClient{}},
			agent:   okAgent,
			method:  http.MethodPost,
			path:    itaEndpoint,
			body:    `{"unknown_field":true}`,
			wantFields: map[string]any{
				"verifier": verifierITA, "request_type": requestTypeCustom,
				"status": tokenRequestStatusError, "http_status": http.StatusBadRequest,
			},
		},
		{
			name:    "GCA verifier error",
			clients: AttestClients{GCA: &fakeVerifierClient{}},
			agent:   internalErrAgent,
			method:  http.MethodGet,
			path:    gcaEndpoint,
			wantFields: map[string]any{
				"verifier": verifierGCA, "request_type": requestTypeDefault,
				"status": tokenRequestStatusError, "http_status": http.StatusInternalServerError,
			},
		},
		{
			name:    "invalid method",
			clients: AttestClients{ITA: &fakeVerifierClient{}},
			agent:   okAgent,
			method:  http.MethodPut,
			path:    itaEndpoint,
			wantFields: map[string]any{
				"verifier": verifierITA, "request_type": requestTypeInvalid,
				"status": tokenRequestStatusError, "http_status": http.StatusBadRequest,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logger := &recordingLogger{}
			ah := attestHandler{
				ctx:         context.Background(),
				logger:      logger,
				clients:     tc.clients,
				attestAgent: tc.agent,
			}

			req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
			w := httptest.NewRecorder()
			ah.Handler().ServeHTTP(w, req)

			entries := logger.tokenRequestEntries()
			if len(entries) != 1 {
				t.Fatalf("got %d token request log entries, want 1: %+v", len(entries), logger.entries)
			}
			got := entries[0]
			if got.Severity != clogging.Info {
				t.Errorf("got severity %v, want %v", got.Severity, clogging.Info)
			}
			if _, ok := got.Fields["latency_ms"].(int64); !ok {
				t.Errorf("latency_ms = %#v, want an int64", got.Fields["latency_ms"])
			}
			if diff := cmp.Diff(tc.wantFields, got.Fields, cmpopts.IgnoreMapEntries(func(k string, _ any) bool { return k == "latency_ms" })); diff != "" {
				t.Errorf("token request log fields mismatch (-want +got):\n%s", diff)
			}
			if gotCode := got.Fields["http_status"]; gotCode != w.Code {
				t.Errorf("logged http_status %v, but the response code was %d", gotCode, w.Code)
			}
		})
	}
}

func TestTokenRequestLoggingDoesNotLogRequestContents(t *testing.T) {
	logger := &recordingLogger{}
	ah := attestHandler{
		ctx:     context.Background(),
		logger:  logger,
		clients: AttestClients{ITA: &fakeVerifierClient{}},
		attestAgent: fakeAttestationAgent{
			attestWithClientFunc: func(context.Context, agent.AttestAgentOpts, verifier.Client) ([]byte, error) {
				return []byte("secret-token"), nil
			},
		},
	}

	body := `{"audience":"https://secret-audience.example","nonces":["secret-nonce"],"token_type":"OIDC"}`
	req := httptest.NewRequest(http.MethodPost, itaEndpoint, bytes.NewBufferString(body))
	ah.Handler().ServeHTTP(httptest.NewRecorder(), req)

	for _, e := range logger.tokenRequestEntries() {
		for k, v := range e.Fields {
			s, ok := v.(string)
			if !ok {
				continue
			}
			for _, secret := range []string{"secret-audience", "secret-nonce", "secret-token"} {
				if bytes.Contains([]byte(s), []byte(secret)) {
					t.Errorf("token request log field %q contains %q", k, secret)
				}
			}
		}
	}
}
