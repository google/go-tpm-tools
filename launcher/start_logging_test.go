package launcher

import (
	"testing"

	clogging "cloud.google.com/go/logging"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tpm-tools/launcher/spec"
	"github.com/google/go-tpm-tools/launcher/teeserver"
	"github.com/google/go-tpm-tools/verifier"
	"github.com/google/go-tpm-tools/verifier/fake"
)

// fieldsLogger records the fields of each log entry, keyed by message.
type fieldsLogger struct {
	entries map[string]map[string]any
}

func (l *fieldsLogger) Log(_ clogging.Severity, msg string, args ...any) {
	if l.entries == nil {
		l.entries = map[string]map[string]any{}
	}
	fields := map[string]any{}
	for i := 0; i+1 < len(args); i += 2 {
		if key, ok := args[i].(string); ok {
			fields[key] = args[i+1]
		}
	}
	l.entries[msg] = fields
}

func (l *fieldsLogger) Info(msg string, args ...any)  { l.Log(clogging.Info, msg, args...) }
func (l *fieldsLogger) Warn(msg string, args ...any)  { l.Log(clogging.Warning, msg, args...) }
func (l *fieldsLogger) Error(msg string, args ...any) { l.Log(clogging.Error, msg, args...) }
func (l *fieldsLogger) Close()                        {}

func TestLogAttestClients(t *testing.T) {
	var fakeClient verifier.Client = fake.NewClient(nil)

	testCases := []struct {
		name       string
		launchSpec spec.LaunchSpec
		clients    teeserver.AttestClients
		want       map[string]any
	}{
		{
			name:       "GCA only",
			launchSpec: spec.LaunchSpec{},
			clients:    teeserver.AttestClients{GCA: fakeClient},
			want: map[string]any{
				"gca_enabled": true, "ita_enabled": false, "ita_region": "", "fake_verifier": false,
			},
		},
		{
			name:       "ITA only",
			launchSpec: spec.LaunchSpec{ITAConfig: verifier.ITAConfig{ITARegion: "US", ITAKey: "do-not-log"}},
			clients:    teeserver.AttestClients{ITA: fakeClient},
			want: map[string]any{
				"gca_enabled": false, "ita_enabled": true, "ita_region": "US", "fake_verifier": false,
			},
		},
		{
			name:       "no clients",
			launchSpec: spec.LaunchSpec{},
			clients:    teeserver.AttestClients{},
			want: map[string]any{
				"gca_enabled": false, "ita_enabled": false, "ita_region": "", "fake_verifier": false,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logger := &fieldsLogger{}
			logAttestClients(logger, tc.launchSpec, tc.clients)

			got, ok := logger.entries[AttestClientsLogMessage]
			if !ok {
				t.Fatalf("no %q log entry, got %v", AttestClientsLogMessage, logger.entries)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("logAttestClients() fields mismatch (-want +got):\n%s", diff)
			}
			for k, v := range got {
				if v == "do-not-log" {
					t.Errorf("field %q contains the ITA API key", k)
				}
			}
		})
	}
}
