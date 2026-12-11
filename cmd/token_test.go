package cmd

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func setupTokenTestEnv(t *testing.T, algo tpm2.Algorithm) (io.ReadWriteCloser, *util.MockAttestationServer) {
	t.Helper()
	test.SkipForRealTPM(t)

	rwc := test.GetTPM(t)
	t.Cleanup(func() { client.CheckedClose(t, rwc) })
	provisionGCEAK(t, rwc, algo)

	mockMDSServer, err := util.NewMetadataServer(util.Instance{
		ProjectID:     "test-project",
		ProjectNumber: "1922337278274",
		Zone:          "us-central-1a",
		InstanceID:    "12345678",
		InstanceName:  "default",
	})
	if err != nil {
		t.Fatalf("util.NewMetadataServer() failed: %v", err)
	}
	t.Cleanup(mockMDSServer.Stop)

	mockAttestationServer, err := util.NewMockAttestationServer()
	if err != nil {
		t.Fatalf("util.NewMockAttestationServer() failed: %v", err)
	}
	t.Cleanup(mockAttestationServer.Stop)

	return rwc, mockAttestationServer
}

func TestTokenWithGCEAK(t *testing.T) {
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
			rwc, mockAttestationServer := setupTokenTestEnv(t, op.algo)

			mockCloudLoggingServerAddress, err := newMockCloudLoggingServer()
			if err != nil {
				t.Error(err)
			}
			conn, err := grpc.NewClient(mockCloudLoggingServerAddress, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatalf("dialing %q: %v", mockCloudLoggingServerAddress, err)
			}
			defer conn.Close()
			cloudLogClient, err := logging.NewClient(context.Background(), TestProjectID, option.WithGRPCConn(conn))
			if err != nil {
				t.Fatalf("creating cloud logging client: %v", err)
			}
			defer cloudLogClient.Close()

			opts := tokenOptions{
				KeyAlgo:          op.algo,
				VerifierEndpoint: mockAttestationServer.Server.URL,
				CloudLog:         true,
				Audience:         util.FakeCustomAudience,
				HTTPClient:       mockAttestationServer.Server.Client(),
				CloudLogClient:   cloudLogClient,
			}

			if op.fail {
				opts.CustomNonces = []string{"fail test"}
				_, err := runToken(context.Background(), rwc, opts)
				if err == nil || !strings.Contains(err.Error(), "googleapi: Error 400") {
					t.Errorf("runToken() = %v, want error containing %q", err, "googleapi: Error 400")
				}
			} else {
				opts.CustomNonces = []string{util.FakeCustomNonce[0], util.FakeCustomNonce[1]}
				token, err := runToken(context.Background(), rwc, opts)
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
	rwc, mockAttestationServer := setupTokenTestEnv(t, tpm2.AlgRSA)

	opts := tokenOptions{
		KeyAlgo:          tpm2.AlgRSA,
		VerifierEndpoint: mockAttestationServer.Server.URL,
		EventLog:         test.Cos85AmdSevEventLog,
		HTTPClient:       mockAttestationServer.Server.Client(),
	}

	token, err := runToken(context.Background(), rwc, opts)
	if err != nil {
		t.Errorf("runToken() failed with custom event log: %v", err)
	}
	if len(token) == 0 {
		t.Errorf("expected token output, got empty")
	}
}

func TestParseTokenFlagsReadsEventLogFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "binary_bios_measurements")
	if err := os.WriteFile(path, test.Cos85AmdSevEventLog, 0644); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	addTokenFlags(cmd)
	if err := cmd.ParseFlags([]string{"--event-log", path}); err != nil {
		t.Fatalf("ParseFlags() failed: %v", err)
	}

	opts, err := parseTokenFlags(cmd)
	if err != nil {
		t.Fatalf("parseTokenFlags() failed: %v", err)
	}
	if diff := cmp.Diff(test.Cos85AmdSevEventLog, opts.EventLog); diff != "" {
		t.Errorf("parseTokenFlags() EventLog mismatch (-want +got):\n%s", diff)
	}
}

func provisionGCEAK(t *testing.T, rwc io.ReadWriter, algo tpm2.Algorithm) {
	t.Helper()

	var (
		pub         tpm2.Public
		templateIdx tpmutil.Handle
		certIdx     tpmutil.Handle
		getAK       func(io.ReadWriter) (*client.Key, error)
	)
	switch algo {
	case tpm2.AlgRSA:
		pub = GCEAKTemplateRSA()
		templateIdx = tpmutil.Handle(client.GceAKTemplateNVIndexRSA)
		certIdx = tpmutil.Handle(client.GceAKCertNVIndexRSA)
		getAK = client.GceAttestationKeyRSA
	case tpm2.AlgECC:
		pub = GCEAKTemplateECC()
		templateIdx = tpmutil.Handle(client.GceAKTemplateNVIndexECC)
		certIdx = tpmutil.Handle(client.GceAKCertNVIndexECC)
		getAK = client.GceAttestationKeyECC
	default:
		t.Fatalf("Unsupported GCE AK algorithm: %v", algo)
	}

	akTemplate, err := pub.Encode()
	if err != nil {
		t.Fatalf("pub.Encode() for %v failed: %v", algo, err)
	}
	nvAttrs := tpm2.AttrPPWrite | tpm2.AttrPPRead | tpm2.AttrWriteDefine |
		tpm2.AttrOwnerRead | tpm2.AttrAuthRead | tpm2.AttrPlatformCreate | tpm2.AttrNoDA
	if err := tpm2.NVDefineSpace(rwc, tpm2.HandlePlatform, templateIdx, "", "", nil, nvAttrs, uint16(len(akTemplate))); err != nil {
		t.Fatalf("tpm2.NVDefineSpace(%#x) failed: %v", templateIdx, err)
	}
	if err := tpm2.NVWrite(rwc, tpm2.HandlePlatform, templateIdx, "", akTemplate, 0); err != nil {
		t.Fatalf("tpm2.NVWrite(%#x) failed: %v", templateIdx, err)
	}

	attestKey, err := getAK(rwc)
	if err != nil {
		t.Fatalf("Creating GCE AK for %v failed: %v", algo, err)
	}
	defer attestKey.Close()
	akCert := test.GetTestCertForKey(t, attestKey.PublicKey())

	// Certificate must fit in a single MAX_NV_BUFFER_SIZE (1024-byte) write.
	certASN1 := akCert.Raw
	if err := tpm2.NVDefineSpace(rwc, tpm2.HandlePlatform, certIdx, "", "", nil, nvAttrs, uint16(len(certASN1))); err != nil {
		t.Fatalf("tpm2.NVDefineSpace(%#x) failed: %v", certIdx, err)
	}
	if err := tpm2.NVWrite(rwc, tpm2.HandlePlatform, certIdx, "", certASN1, 0); err != nil {
		t.Fatalf("tpm2.NVWrite(%#x) failed: %v", certIdx, err)
	}
}

func TestTokenCmdInvalidAlgo(t *testing.T) {
	err := execute([]string{"token", "--algo", "invalid-algo"}, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown algorithm") {
		t.Errorf("expected unknown algorithm error, got: %v", err)
	}
}

func TestTokenCmdOutputPath(t *testing.T) {
	rwc, mockAttestationServer := setupTokenTestEnv(t, tpm2.AlgRSA)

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
