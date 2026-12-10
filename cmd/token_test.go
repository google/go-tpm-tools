package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloud.google.com/go/compute/metadata"
	"cloud.google.com/go/logging"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tpm-tools/client"
	"github.com/google/go-tpm-tools/internal/test"
	"github.com/google/go-tpm-tools/verifier/util"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
	"github.com/spf13/cobra"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestTokenWithGCEAK(t *testing.T) {
	rwc := test.GetTPM(t)
	defer client.CheckedClose(t, rwc)

	test.SkipForRealTPM(t)

	var template = map[string]tpm2.Public{
		"rsa": GCEAKTemplateRSA(),
		"ecc": GCEAKTemplateECC(),
	}
	for algo, pub := range template {
		gceAkTemplate, err := pub.Encode()
		if err != nil {
			t.Fatalf("failed to encode GCE AK template for %s: %v", algo, err)
		}
		if err := setGCEAKCertTemplate(t, rwc, algo, gceAkTemplate); err != nil {
			t.Fatalf("failed to set GCE AK cert template for %s: %v", algo, err)
		}
		defer tpm2.NVUndefineSpace(rwc, "", tpm2.HandlePlatform, tpmutil.Handle(getIndex[algo]))
		defer tpm2.NVUndefineSpace(rwc, "", tpm2.HandlePlatform, tpmutil.Handle(getCertIndex[algo]))
	}
	tests := []struct {
		name string
		algo tpm2.Algorithm
		fail bool
	}{
		{"gceAK:RSA", tpm2.AlgRSA, true},
		{"gceAK:RSA", tpm2.AlgRSA, false},
		{"gceAK:ECC", tpm2.AlgECC, false},
	}
	for _, op := range tests {
		t.Run(op.name, func(t *testing.T) {
			var dummyMetaInstance = util.Instance{ProjectID: "test-project", ProjectNumber: "1922337278274", Zone: "us-central-1a", InstanceID: "12345678", InstanceName: "default"}
			mockMdsServer, err := util.NewMetadataServer(dummyMetaInstance)
			if err != nil {
				t.Error(err)
			}
			defer mockMdsServer.Stop()

			mockAttestationServer, err := util.NewMockAttestationServer()
			if err != nil {
				t.Error(err)
			}
			defer mockAttestationServer.Stop()

			mockCloudLoggingServerAddress, err := newMockCloudLoggingServer()
			if err != nil {
				t.Error(err)
			}
			conn, err := grpc.NewClient(mockCloudLoggingServerAddress, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatalf("dialing %q: %v", mockCloudLoggingServerAddress, err)
			}
			defer conn.Close()

			opts := tokenOptions{
				keyAlgo:          op.algo,
				verifierEndpoint: mockAttestationServer.Server.URL,
				cloudLog:         true,
				audience:         util.FakeCustomAudience,
			}
			deps := tokenDeps{
				mdsClient:  metadata.NewClient(nil),
				httpClient: mockAttestationServer.Server.Client(),
				newCloudLogClient: func(ctx context.Context, _ string) (*logging.Client, error) {
					return logging.NewClient(ctx, TestProjectID, option.WithGRPCConn(conn))
				},
			}

			if op.fail {
				opts.customNonces = []string{"fail test"}
				_, err := runToken(context.Background(), rwc, opts, nil, deps)
				if err == nil || !strings.Contains(err.Error(), "googleapi: Error 400") {
					t.Errorf("runToken() = %v, want error containing %q", err, "googleapi: Error 400")
				}
			} else {
				opts.customNonces = []string{util.FakeCustomNonce[0], util.FakeCustomNonce[1]}
				token, err := runToken(context.Background(), rwc, opts, nil, deps)
				if err != nil {
					t.Errorf("runToken() failed: %v", err)
				}
				if len(token) == 0 {
					t.Errorf("expected token output, got empty")
				}
			}
		})
	}
}

func TestCopiedCustomEventLogFile(t *testing.T) {
	rwc, mockAttestationServer := setupTokenTestEnv(t)

	opts := tokenOptions{
		keyAlgo:          tpm2.AlgRSA,
		verifierEndpoint: mockAttestationServer.Server.URL,
	}
	deps := tokenDeps{
		mdsClient:  metadata.NewClient(nil),
		httpClient: mockAttestationServer.Server.Client(),
	}

	token, err := runToken(context.Background(), rwc, opts, test.Cos85AmdSevEventLog, deps)
	if err != nil {
		t.Errorf("runToken() failed with custom event log: %v", err)
	}
	if len(token) == 0 {
		t.Errorf("expected token output, got empty")
	}
}

func parseTokenFlags(args []string) (tokenOptions, error) {
	cmd := &cobra.Command{}
	parse := addTokenFlags(cmd)
	if err := cmd.ParseFlags(args); err != nil {
		return tokenOptions{}, err
	}
	return parse()
}

func TestParseTokenFlags(t *testing.T) {
	const defaultEndpoint = "https://confidentialcomputing.googleapis.com"
	tests := []struct {
		name string
		args []string
		want tokenOptions
	}{
		{
			name: "defaults",
			want: tokenOptions{keyAlgo: tpm2.AlgRSA, verifierEndpoint: defaultEndpoint},
		},
		{
			name: "ecc_algo",
			args: []string{"--algo", "ecc"},
			want: tokenOptions{keyAlgo: tpm2.AlgECC, verifierEndpoint: defaultEndpoint},
		},
		{
			name: "audience",
			args: []string{"--audience", "https://example.com"},
			want: tokenOptions{audience: "https://example.com", keyAlgo: tpm2.AlgRSA, verifierEndpoint: defaultEndpoint},
		},
		{
			name: "custom_nonces",
			args: []string{"--custom-nonce", "nonce-1", "--custom-nonce", "nonce-2"},
			want: tokenOptions{customNonces: []string{"nonce-1", "nonce-2"}, keyAlgo: tpm2.AlgRSA, verifierEndpoint: defaultEndpoint},
		},
		{
			name: "cloud_log",
			args: []string{"--audience", "https://example.com", "--cloud-log"},
			want: tokenOptions{audience: "https://example.com", cloudLog: true, keyAlgo: tpm2.AlgRSA, verifierEndpoint: defaultEndpoint},
		},
		{
			name: "sev_snp",
			args: []string{"--tee-technology", "sev-snp"},
			want: tokenOptions{keyAlgo: tpm2.AlgRSA, verifierEndpoint: defaultEndpoint, teeTech: teeTechSEVSNP},
		},
		{
			name: "tdx",
			args: []string{"--tee-technology", "tdx"},
			want: tokenOptions{keyAlgo: tpm2.AlgRSA, verifierEndpoint: defaultEndpoint, teeTech: teeTechTDX},
		},
		{
			name: "output_path",
			args: []string{"--output", "token.jwt"},
			want: tokenOptions{keyAlgo: tpm2.AlgRSA, verifierEndpoint: defaultEndpoint, outputPath: "token.jwt"},
		},
		{
			name: "verifier_endpoint",
			args: []string{"--verifier-endpoint", "https://verifier.example.com"},
			want: tokenOptions{keyAlgo: tpm2.AlgRSA, verifierEndpoint: "https://verifier.example.com"},
		},
		{
			name: "event_log_path",
			args: []string{"--event-log", "/tmp/custom_event_log"},
			want: tokenOptions{keyAlgo: tpm2.AlgRSA, verifierEndpoint: defaultEndpoint, eventLogPath: "/tmp/custom_event_log"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseTokenFlags(tc.args)
			if err != nil {
				t.Fatalf("parseTokenFlags(%q) = %v, want nil", tc.args, err)
			}
			if diff := cmp.Diff(tc.want, got, cmp.AllowUnexported(tokenOptions{})); diff != "" {
				t.Errorf("parseTokenFlags(%q) returned unexpected diff (-want +got):\n%s", tc.args, diff)
			}
		})
	}
}

func TestParseTokenFlagsValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr error
	}{
		{
			name:    "cloud_log_without_audience",
			args:    []string{"--cloud-log"},
			wantErr: errCloudLogRequiresAudience,
		},
		{
			name:    "unknown_tee_technology",
			args:    []string{"--tee-technology", "sev"},
			wantErr: errUnknownTEETechnology,
		},
		{
			name:    "empty_verifier_endpoint",
			args:    []string{"--verifier-endpoint", ""},
			wantErr: errEmptyVerifierEndpoint,
		},
		{
			name:    "empty_event_log_path",
			args:    []string{"--event-log", ""},
			wantErr: errEmptyEventLogPath,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseTokenFlags(tc.args); !errors.Is(err, tc.wantErr) {
				t.Errorf("parseTokenFlags(%q) = %v, want %v", tc.args, err, tc.wantErr)
			}
		})
	}
}

func TestTokenCmdErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr error
	}{
		{
			name:    "invalid_flags",
			args:    []string{"token", "--cloud-log"},
			wantErr: errCloudLogRequiresAudience,
		},
		{
			name:    "missing_event_log",
			args:    []string{"token", "--event-log", filepath.Join(t.TempDir(), "missing")},
			wantErr: os.ErrNotExist,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := execute(tc.args, nil); !errors.Is(err, tc.wantErr) {
				t.Errorf("execute(%q) = %v, want %v", tc.args, err, tc.wantErr)
			}
		})
	}
}

// Need to call tpm2.NVUndefinespace twice on the handle with authHandle tpm2.HandlePlatform.
// e.g defer tpm2.NVUndefineSpace(rwc, "", tpm2.HandlePlatform, tpmutil.Handle(client.GceAKTemplateNVIndexRSA))
// defer tpm2.NVUndefineSpace(rwc, "", tpm2.HandlePlatform, tpmutil.Handle(client.GceAKCertNVIndexRSA))
func setGCEAKCertTemplate(tb testing.TB, rwc io.ReadWriteCloser, algo string, akTemplate []byte) error {
	var err error
	// Write AK template to NV memory
	if err := tpm2.NVDefineSpace(rwc, tpm2.HandlePlatform, tpmutil.Handle(getIndex[algo]),
		"", "", nil,
		tpm2.AttrPPWrite|tpm2.AttrPPRead|tpm2.AttrWriteDefine|tpm2.AttrOwnerRead|tpm2.AttrAuthRead|tpm2.AttrPlatformCreate|tpm2.AttrNoDA,
		uint16(len(akTemplate))); err != nil {
		tb.Fatalf("NVDefineSpace failed: %v", err)
	}
	err = tpm2.NVWrite(rwc, tpm2.HandlePlatform, tpmutil.Handle(getIndex[algo]), "", akTemplate, 0)
	if err != nil {
		tb.Fatalf("failed to write NVIndex: %v", err)
	}

	// create self-signed AK cert
	getAttestationKeyFunc := getAttestationKey[algo]
	attestKey, err := getAttestationKeyFunc(rwc)
	if err != nil {
		tb.Fatalf("Unable to create key: %v", err)
	}
	defer attestKey.Close()
	akCert := test.GetTestCertForKey(tb, attestKey.PublicKey())
	if err = attestKey.SetCert(akCert); err != nil {
		tb.Errorf("SetCert() returned error: %v", err)
	}

	// write test AK cert.
	// size need to be less than 1024 (MAX_NV_BUFFER_SIZE). If not, split before write.
	certASN1 := akCert.Raw
	// write to gceAK slot in NV memory
	if err := tpm2.NVDefineSpace(rwc, tpm2.HandlePlatform, tpmutil.Handle(getCertIndex[algo]),
		"", "", nil,
		tpm2.AttrPPWrite|tpm2.AttrPPRead|tpm2.AttrWriteDefine|tpm2.AttrOwnerRead|tpm2.AttrAuthRead|tpm2.AttrPlatformCreate|tpm2.AttrNoDA,
		uint16(len(certASN1))); err != nil {
		tb.Fatalf("NVDefineSpace failed: %v", err)
	}
	err = tpm2.NVWrite(rwc, tpm2.HandlePlatform, tpmutil.Handle(getCertIndex[algo]), "", certASN1, 0)
	if err != nil {
		tb.Fatalf("failed to write NVIndex: %v", err)
	}

	return nil
}

var getCertIndex = map[string]uint32{
	"rsa": client.GceAKCertNVIndexRSA,
	"ecc": client.GceAKCertNVIndexECC,
}

var getAttestationKey = map[string]func(rw io.ReadWriter) (*client.Key, error){
	"rsa": client.GceAttestationKeyRSA,
	"ecc": client.GceAttestationKeyECC,
}

func TestTokenCmdInvalidAlgo(t *testing.T) {
	err := execute([]string{"token", "--algo", "invalid-algo"}, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown algorithm") {
		t.Errorf("expected unknown algorithm error, got: %v", err)
	}
}

func setupTokenTestEnv(t *testing.T) (io.ReadWriteCloser, *util.MockAttestationServer) {
	t.Helper()
	test.SkipForRealTPM(t)

	rwc := test.GetTPM(t)
	t.Cleanup(func() { client.CheckedClose(t, rwc) })

	gceAKTemplate, err := GCEAKTemplateRSA().Encode()
	if err != nil {
		t.Fatalf("failed to encode GCEAKTemplateRSA: %v", err)
	}
	if err := setGCEAKCertTemplate(t, rwc, "rsa", gceAKTemplate); err != nil {
		t.Fatalf("setGCEAKCertTemplate() failed: %v", err)
	}
	t.Cleanup(func() {
		tpm2.NVUndefineSpace(rwc, "", tpm2.HandlePlatform, tpmutil.Handle(getIndex["rsa"]))
		tpm2.NVUndefineSpace(rwc, "", tpm2.HandlePlatform, tpmutil.Handle(getCertIndex["rsa"]))
	})

	dummyMetaInstance := util.Instance{
		ProjectID:     "test-project",
		ProjectNumber: "1922337278274",
		Zone:          "us-central-1a",
		InstanceID:    "12345678",
		InstanceName:  "default",
	}
	mockMDSServer, err := util.NewMetadataServer(dummyMetaInstance)
	if err != nil {
		t.Fatalf("NewMetadataServer() failed: %v", err)
	}
	t.Cleanup(mockMDSServer.Stop)

	mockAttestationServer, err := util.NewMockAttestationServer()
	if err != nil {
		t.Fatalf("NewMockAttestationServer() failed: %v", err)
	}
	t.Cleanup(mockAttestationServer.Stop)

	return rwc, mockAttestationServer
}

func TestTokenCmdOutputPath(t *testing.T) {
	rwc, mockAttestationServer := setupTokenTestEnv(t)

	outPath := filepath.Join(t.TempDir(), "token.txt")
	root := newGotpmCmd(testTPM(rwc), testHTTPClient(mockAttestationServer.Server.Client()))
	args := []string{"token", "--verifier-endpoint", mockAttestationServer.Server.URL, "--output", outPath}
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		t.Fatalf("Execute(%q) = %v, want nil", args, err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read output file: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty output file")
	}
}

func TestTokenCmdWritesToStdoutByDefault(t *testing.T) {
	rwc, mockAttestationServer := setupTokenTestEnv(t)

	var out bytes.Buffer
	root := newGotpmCmd(testTPM(rwc), testHTTPClient(mockAttestationServer.Server.Client()))
	root.SetOut(&out)
	args := []string{"token", "--verifier-endpoint", mockAttestationServer.Server.URL}
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		t.Fatalf("Execute(%q) = %v, want nil", args, err)
	}
	if !strings.HasSuffix(out.String(), "\n") || len(strings.TrimSpace(out.String())) == 0 {
		t.Errorf("Execute(%q) wrote %q, want non-empty token line", args, out.String())
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTokenCmdEventLog(t *testing.T) {
	rwc, mockAttestationServer := setupTokenTestEnv(t)

	httpClient := *mockAttestationServer.Server.Client()
	baseTransport := httpClient.Transport
	var gotEventLog []byte
	httpClient.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, ":verifyAttestation") {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			var req struct {
				TPMAttestation struct {
					TCGEventLog []byte `json:"tcgEventLog"`
				} `json:"tpmAttestation"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, err
			}
			gotEventLog = req.TPMAttestation.TCGEventLog
		}
		return baseTransport.RoundTrip(r)
	})

	eventLogPath := filepath.Join(t.TempDir(), "binary_bios_measurements")
	if err := os.WriteFile(eventLogPath, test.Cos85AmdSevEventLog, 0644); err != nil {
		t.Fatalf("os.WriteFile() = %v, want nil", err)
	}

	root := newGotpmCmd(testTPM(rwc), testHTTPClient(&httpClient))
	args := []string{"token", "--quiet", "--verifier-endpoint", mockAttestationServer.Server.URL, "--event-log", eventLogPath}
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		t.Fatalf("Execute(%q) = %v, want nil", args, err)
	}
	if diff := cmp.Diff(test.Cos85AmdSevEventLog, gotEventLog); diff != "" {
		t.Errorf("VerifyAttestation TCGEventLog mismatch (-want +got):\n%s", diff)
	}
}
