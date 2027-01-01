package launcher

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"testing"

	attestationpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/attestation"
	"github.com/google/go-tpm-tools/agent/device"
	"github.com/google/go-tpm-tools/launcher/internal/experiments"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
	"github.com/google/go-tpm-tools/launcher/spec"
	"github.com/google/go-tpm-tools/verifier"
	"golang.org/x/oauth2"
)

func TestCreateAttestClients_Behaviors(t *testing.T) {
	certPool := x509.NewCertPool()
	pinnedTransport := http.DefaultTransport.(*http.Transport).Clone()
	pinnedTransport.TLSClientConfig = &tls.Config{RootCAs: certPool}
	validAuthenticatedAndPinnedClient := &http.Client{
		Transport: &oauth2.Transport{
			Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "fake-test-token"}),
			Base:   pinnedTransport,
		},
	}

	// Local hermetic mock HTTP server simulating GCA location endpoints
	gcaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, `{"name": "projects/test-project/locations/us-central1"}`)
	}))
	defer gcaServer.Close()

	// Local hermetic mock HTTP server simulating 401 Unauthorized GCA endpoint
	failingGcaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, `{"error": {"code": 401, "message": "Request is missing required authentication credential."}}`)
	}))
	defer failingGcaServer.Close()

	tests := []struct {
		name          string
		launchSpec    spec.LaunchSpec
		googleClient  *http.Client
		wantErr       bool
		errContains   string
		wantGCANotNil bool
		wantITANotNil bool
	}{
		{
			name: "Fake verifier mode sets fake GCA and ITA clients",
			launchSpec: spec.LaunchSpec{
				FakeVerifierEnabled: true,
			},
			googleClient:  validAuthenticatedAndPinnedClient,
			wantGCANotNil: true,
			wantITANotNil: true,
		},
		{
			name: "ITA mode returns error on invalid region/config",
			launchSpec: spec.LaunchSpec{
				ITAConfig: verifier.ITAConfig{
					ITARegion: "invalid-region-config",
				},
			},
			googleClient: validAuthenticatedAndPinnedClient,
			wantErr:      true,
			errContains:  "failed to create ITA client",
		},
		{
			name: "GCA REST mode succeeds when valid clientOpts passed",
			launchSpec: spec.LaunchSpec{
				GcaAddress: gcaServer.URL,
				ProjectID:  "test-project",
				Region:     "us-central1",
			},
			googleClient:  validAuthenticatedAndPinnedClient,
			wantGCANotNil: true,
		},
		{
			name: "GCA REST mode fails when DisableGcaRefresh is false and auth fails",
			launchSpec: spec.LaunchSpec{
				GcaAddress:        failingGcaServer.URL,
				ProjectID:         "test-project",
				Region:            "us-central1",
				DisableGcaRefresh: false,
			},
			googleClient: validAuthenticatedAndPinnedClient,
			wantErr:      true,
			errContains:  "failed to create REST verifier client",
		},
		{
			name: "GCA REST mode suppresses failure when DisableGcaRefresh is true",
			launchSpec: spec.LaunchSpec{
				GcaAddress:        failingGcaServer.URL,
				ProjectID:         "test-project",
				Region:            "us-central1",
				DisableGcaRefresh: true,
			},
			googleClient:  validAuthenticatedAndPinnedClient,
			wantErr:       false,
			wantGCANotNil: false, // GCA client set to nil gracefully
		},
		{
			name: "GCA REST mode fails when HTTP client is nil",
			launchSpec: spec.LaunchSpec{
				GcaAddress:        failingGcaServer.URL,
				ProjectID:         "test-project",
				Region:            "us-central1",
				DisableGcaRefresh: false,
			},
			googleClient: nil,
			wantErr:      true,
			errContains:  "googleClient must be non-nil",
		},
		{
			name: "GCA REST mode fails when HTTP client has nil transport",
			launchSpec: spec.LaunchSpec{
				GcaAddress:        failingGcaServer.URL,
				ProjectID:         "test-project",
				Region:            "us-central1",
				DisableGcaRefresh: false,
			},
			googleClient: &http.Client{Transport: nil},
			wantErr:      true,
			errContains:  "googleClient must be non-nil with a valid transport",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := &fakeLogger{}
			clients, err := createAttestClients(t.Context(), tc.launchSpec, logger, tc.googleClient)

			if (err != nil) != tc.wantErr {
				t.Fatalf("createAttestClients() error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && tc.errContains != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("createAttestClients() error = %v, want error containing %q", err, tc.errContains)
				}
			}
			if tc.wantGCANotNil && clients.GCA == nil {
				t.Error("expected GCA client to be non-nil")
			}
			if !tc.wantGCANotNil && clients.GCA != nil {
				t.Error("expected GCA client to be nil")
			}
			if tc.wantITANotNil && clients.ITA == nil {
				t.Error("expected ITA client to be non-nil")
			}
		})
	}
}

func TestListenUnixSocket(t *testing.T) {
	sockDir := t.TempDir()
	sockPath := path.Join(sockDir, "test.sock")

	nl, err := listenUnixSocket(sockPath)
	if err != nil {
		t.Fatalf("listenUnixSocket(%q) error = %v, want nil", sockPath, err)
	}
	defer nl.Close()

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("os.Stat(%q) error = %v, want nil", sockPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0777 {
		t.Errorf("socket %s has permissions %04o, want 0777", sockPath, perm)
	}
}

func TestInitTPMSkipsTPMInBCAndGB300CCMode(t *testing.T) {
	origOpenTPM := openTPM
	t.Cleanup(func() { openTPM = origOpenTPM })
	errNoTPM := errors.New("fake: no TPM")

	tests := []struct {
		name        string
		experiments experiments.Experiments
		wantOpened  bool
		wantOpenErr bool
	}{
		{
			// GB300 CC mode measures through bmsai-attestation-agent, so the
			// launcher must not open /dev/tpmrm0 or change its DA parameters.
			name:        "GB300 CC mode",
			experiments: experiments.Experiments{GB300CCMode: true},
		},
		{
			// BC mode also bypasses TPM initialization.
			name:        "BC mode",
			experiments: experiments.Experiments{BcMode: true},
		},
		{
			// Control case: shows the openTPM hook is on the default path.
			name:        "default mode",
			wantOpened:  true,
			wantOpenErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opened := false
			openTPM = func(...string) (io.ReadWriteCloser, error) {
				opened = true
				return nil, errNoTPM
			}

			tpm, err := initTPM(spec.LaunchSpec{Experiments: tc.experiments}, logging.SimpleLogger())
			if tpm != nil {
				t.Errorf("initTPM() returned a TPM, want nil")
			}
			if opened != tc.wantOpened {
				t.Errorf("initTPM() opened TPM = %v, want %v", opened, tc.wantOpened)
			}
			var openErr *TPMOpenError
			if tc.wantOpenErr {
				if !errors.As(err, &openErr) {
					t.Errorf("initTPM() error = %v, want a TPMOpenError", err)
				}
			} else if err != nil {
				t.Errorf("initTPM() error = %v, want nil", err)
			}
		})
	}
}

type fakeStage2NvidiaROT struct {
	attestFunc func([]byte) (any, error)
}

func (f fakeStage2NvidiaROT) Vendor() device.Vendor        { return device.NvidiaGPU }
func (f fakeStage2NvidiaROT) Attest(n []byte) (any, error) { return f.attestFunc(n) }

func TestCollectStage2GPUReport(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x44}, 32)
	want := &attestationpb.NvidiaAttestationReport{Nonce: nonce}

	var gotNonce []byte
	mgr := device.NewROTManager([]device.ROT{fakeStage2NvidiaROT{
		attestFunc: func(n []byte) (any, error) {
			gotNonce = append([]byte(nil), n...)
			return want, nil
		},
	}})

	got, err := collectStage2GPUReport(mgr, nonce)
	if err != nil {
		t.Fatalf("collectStage2GPUReport() = %v, want nil", err)
	}
	if !bytes.Equal(gotNonce, nonce) {
		t.Errorf("ROT received nonce %x, want %x", gotNonce, nonce)
	}
	if got != want {
		t.Errorf("collectStage2GPUReport() returned unexpected report pointer")
	}

	if _, err := collectStage2GPUReport(nil, nonce); err == nil {
		t.Errorf("collectStage2GPUReport(nil) = nil, want error")
	}
	if _, err := collectStage2GPUReport(device.NewROTManager(nil), nonce); err == nil {
		t.Errorf("collectStage2GPUReport(empty) = nil, want error")
	}
	badTypeMgr := device.NewROTManager([]device.ROT{fakeStage2NvidiaROT{
		attestFunc: func([]byte) (any, error) { return "wrong", nil },
	}})
	if _, err := collectStage2GPUReport(badTypeMgr, nonce); err == nil {
		t.Errorf("collectStage2GPUReport(wrong type) = nil, want error")
	}
}
