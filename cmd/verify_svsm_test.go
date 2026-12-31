package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	sabi "github.com/google/go-sev-guest/abi"
	sevpb "github.com/google/go-sev-guest/proto/sevsnp"
	apb "github.com/google/go-tpm-tools/proto/attest"
	"google.golang.org/protobuf/proto"
)

func TestVerifySVSMOfflineDisablesCertFetching(t *testing.T) {
	att := &apb.SevSnpSvsmAttestation{
		VtpmServiceManifestVersion: "1",
		Attestation:                &apb.Attestation{AkPub: []byte("ak")},
		SevSnpAttestation: &sevpb.Attestation{
			Report: &sevpb.Report{
				Version: 3,
			},
		},
	}
	out, err := proto.Marshal(att)
	if err != nil {
		t.Fatalf("proto.Marshal() = %v, want nil", err)
	}
	path := filepath.Join(t.TempDir(), "attestation.binarypb")
	if err := os.WriteFile(path, out, 0600); err != nil {
		t.Fatalf("os.WriteFile() = %v, want nil", err)
	}

	err = execute([]string{
		"verify", "debug", "svsm",
		"--tee-technology", "sev-snp",
		"--tee-nonce", strings.Repeat("00", sabi.ReportDataSize),
		"--input", path,
		"--offline=true",
	}, nil)
	const want = "failed to verify snp svsm attestation: SNP attestation verification failed: missing VCEK certificate"
	if err == nil {
		t.Fatalf("execute() = nil, want %q", want)
	}
	if diff := cmp.Diff(want, err.Error()); diff != "" {
		t.Errorf("execute() error diff (-want +got):\n%s", diff)
	}
}
