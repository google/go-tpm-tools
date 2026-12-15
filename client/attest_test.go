package client

import (
	"bytes"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sevpb "github.com/google/go-sev-guest/proto/sevsnp"
	sgtest "github.com/google/go-sev-guest/testing"
	testclient "github.com/google/go-sev-guest/testing/client"
	tgtest "github.com/google/go-tdx-guest/testing"
	tgtestclient "github.com/google/go-tdx-guest/testing/client"
	tgtestdata "github.com/google/go-tdx-guest/testing/testdata"
	"github.com/google/go-tpm-tools/internal/test"
	pb "github.com/google/go-tpm-tools/proto/attest"
)

var localClient = http.DefaultClient

func TestKeyAttestSucceedsWithCertChainRetrieval(t *testing.T) {
	testCA := test.GetTestCert(t, test.RootCAKey, nil, nil, nil)

	caServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
		rw.Write(testCA.Raw)
	}))

	defer caServer.Close()

	leafCert := test.GetTestCert(t, test.LeafKey, []string{caServer.URL}, testCA, test.RootCAKey)

	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)

	ak, err := AttestationKeyRSA(rwc)
	if err != nil {
		t.Fatalf("Failed to generate test AK: %v", err)
	}

	ak.cert = leafCert

	attestation, err := ak.Attest(AttestOpts{Nonce: []byte("some nonce"), CertChainFetcher: localClient})
	if err != nil {
		t.Fatalf("Attest returned with error: %v", err)
	}

	// Expect one cert retrieved.
	if len(attestation.IntermediateCerts) != 1 {
		t.Fatalf("Got %v intermediate certs, want 1.", len(attestation.IntermediateCerts))
	}

	if !bytes.Equal(attestation.IntermediateCerts[0], testCA.Raw) {
		t.Errorf("Attestation does not contain the expected intermediate cert: got %v, want %v", attestation.IntermediateCerts[0], testCA.Raw)
	}
}

func TestKeyAttestGetCertificateChainConditions(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)

	ak, err := AttestationKeyRSA(rwc)
	if err != nil {
		t.Fatalf("Failed to generate test AK: %v", err)
	}

	akCert := test.GetTestCert(t, test.LeafKey, nil, nil, nil)

	testcases := []struct {
		name                 string
		fetchCertChainClient *http.Client
		cert                 *x509.Certificate
	}{
		{
			name:                 "CertChainFetcher is nil",
			fetchCertChainClient: nil,
			cert:                 nil,
		},
		{
			name:                 "CertChainFetcher is present, key.cert is nil",
			fetchCertChainClient: localClient,
			cert:                 nil,
		},
		{
			name:                 "CertChainFetcher is present, key.cert has nil IssuingCertificateURL",
			fetchCertChainClient: localClient,
			cert:                 akCert,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ak.cert = tc.cert

			att, err := ak.Attest(AttestOpts{Nonce: []byte("some nonce"), CertChainFetcher: tc.fetchCertChainClient})
			if err != nil {
				t.Fatalf("Attest returned error: %v", err)
			}

			if len(att.IntermediateCerts) != 0 {
				t.Errorf("Attest() returned with intermediate certs, expected no certs retrieved.")
			}
		})
	}
}

type stubTEEDevice struct {
	err error
}

func (s *stubTEEDevice) AddAttestation(att *pb.Attestation, opts AttestOpts) error {
	if s.err != nil {
		return s.err
	}
	att.TeeAttestation = &pb.Attestation_SevSnpAttestation{
		SevSnpAttestation: &sevpb.Attestation{
			Report: &sevpb.Report{ReportData: opts.TEENonce},
		},
	}
	return nil
}

func (s *stubTEEDevice) Close() error { return nil }

func TestKeyAttestTEE(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)

	ak, err := AttestationKeyRSA(rwc)
	if err != nil {
		t.Fatalf("Failed to generate test AK: %v", err)
	}

	t.Run("attaches TEE report", func(t *testing.T) {
		wantTEENonce := []byte("tee nonce")
		att, err := ak.Attest(AttestOpts{
			Nonce:     []byte("some nonce"),
			TEENonce:  wantTEENonce,
			TEEDevice: &stubTEEDevice{},
		})
		if err != nil {
			t.Fatalf("Attest() = %v, want nil", err)
		}
		got := att.GetSevSnpAttestation().GetReport().GetReportData()
		if !bytes.Equal(got, wantTEENonce) {
			t.Errorf("Attest() TEE report data = %q, want %q", got, wantTEENonce)
		}
	})

	t.Run("wraps TEEDevice error", func(t *testing.T) {
		wantErr := errors.New("tee failed")
		if _, err := ak.Attest(AttestOpts{Nonce: []byte("some nonce"), TEEDevice: &stubTEEDevice{err: wantErr}}); !errors.Is(err, wantErr) {
			t.Fatalf("Attest() = %v, want error wrapping %v", err, wantErr)
		}
	})

	t.Run("TEE nonce without TEE", func(t *testing.T) {
		var nonce64 [64]byte
		_, err := ak.Attest(AttestOpts{Nonce: []byte("some nonce"), TEENonce: nonce64[:]})
		const wantErr = "got non-nil TEENonce when TEEDevice is nil"
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("Attest() = %v, want error containing %q", err, wantErr)
		}
	})
}

func TestSevSnpQuoteProvider(t *testing.T) {
	someNonce := []byte("some nonce")
	var someNonce64 [64]byte
	copy(someNonce64[:], someNonce)
	var nonce64 [64]byte
	copy(nonce64[:], []byte("noncey business"))
	sevTestQp, _, _, _ := testclient.GetSevQuoteProvider([]sgtest.TestCase{
		{
			Input:  someNonce64,
			Output: sgtest.TestRawReport(someNonce64),
		},
		{
			Input:  nonce64,
			Output: sgtest.TestRawReport(nonce64),
		},
	}, &sgtest.DeviceOptions{Now: time.Now()}, t)
	provider := &SevSnpQuoteProvider{sevTestQp}

	testcases := []struct {
		name           string
		opts           AttestOpts
		wantReportData [64]byte
	}{
		{
			name:           "Happy case no nonce",
			opts:           AttestOpts{Nonce: someNonce},
			wantReportData: someNonce64,
		},
		{
			name:           "Happy case with nonce",
			opts:           AttestOpts{Nonce: someNonce, TEENonce: nonce64[:]},
			wantReportData: nonce64,
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			var att pb.Attestation
			if err := provider.AddAttestation(&att, tc.opts); err != nil {
				t.Fatalf("AddAttestation(%v) = %v, want nil", tc.opts, err)
			}
			snp, ok := att.GetTeeAttestation().(*pb.Attestation_SevSnpAttestation)
			if !ok {
				t.Fatalf("Attestation missing SEV-SNP attestation: %v", att.GetTeeAttestation())
			}
			report := snp.SevSnpAttestation.Report
			if !bytes.Equal(report.GetReportData(), tc.wantReportData[:]) {
				t.Fatalf("SEV-SNP nonces differ. Got %v, want %v", report.GetReportData(), tc.wantReportData)
			}
		})
	}

	t.Run("Short TEE nonce", func(t *testing.T) {
		var att pb.Attestation
		opts := AttestOpts{Nonce: someNonce, TEENonce: []byte{1, 2, 3, 4}}
		const wantErr = "SEV-SNP device requires 64"
		if err := provider.AddAttestation(&att, opts); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("AddAttestation(%v) = %v, want error containing %q", opts, err, wantErr)
		}
	})
}

func TestTdxDevice(t *testing.T) {
	someNonce := []byte("some nonce")
	var someNonce64 [64]byte
	copy(someNonce64[:], someNonce)
	var nonce64 [64]byte
	copy(nonce64[:], []byte("noncey business"))
	tdxTestDevice := tgtestclient.GetTdxGuest([]tgtest.TestCase{
		{
			Input: someNonce64,
			Quote: tgtestdata.RawQuote,
		},
		{
			Input: nonce64,
			Quote: tgtestdata.RawQuote,
		},
	}, t)
	defer tdxTestDevice.Close()
	dev := &TdxDevice{tdxTestDevice}

	testcases := []struct {
		name string
		opts AttestOpts
	}{
		{
			name: "Happy case no nonce",
			opts: AttestOpts{Nonce: someNonce},
		},
		{
			name: "Happy case with nonce",
			opts: AttestOpts{Nonce: someNonce, TEENonce: nonce64[:]},
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			var att pb.Attestation
			if err := dev.AddAttestation(&att, tc.opts); err != nil {
				t.Fatalf("AddAttestation(%v) = %v, want nil", tc.opts, err)
			}
			if _, ok := att.GetTeeAttestation().(*pb.Attestation_TdxAttestation); !ok {
				t.Fatalf("Attestation missing TDX attestation: %v", att.GetTeeAttestation())
			}
		})
	}
}

func TestTdxQuoteProvider(t *testing.T) {
	someNonce := []byte("some nonce")
	var someNonce64 [64]byte
	copy(someNonce64[:], someNonce)
	var nonce64 [64]byte
	copy(nonce64[:], []byte("noncey business"))
	mockTdxQuoteProvider := tgtestclient.GetMockTdxQuoteProvider([]tgtest.TestCase{
		{
			Input: someNonce64,
			Quote: tgtestdata.RawQuote,
		},
		{
			Input: nonce64,
			Quote: tgtestdata.RawQuote,
		},
	}, t)
	provider := &TdxQuoteProvider{mockTdxQuoteProvider}

	testcases := []struct {
		name string
		opts AttestOpts
	}{
		{
			name: "Happy case no nonce",
			opts: AttestOpts{Nonce: someNonce},
		},
		{
			name: "Happy case with nonce",
			opts: AttestOpts{Nonce: someNonce, TEENonce: nonce64[:]},
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			var att pb.Attestation
			if err := provider.AddAttestation(&att, tc.opts); err != nil {
				t.Fatalf("AddAttestation(%v) = %v, want nil", tc.opts, err)
			}
			if _, ok := att.GetTeeAttestation().(*pb.Attestation_TdxAttestation); !ok {
				t.Fatalf("Attestation missing TDX attestation: %v", att.GetTeeAttestation())
			}
		})
	}

	t.Run("Short TEE nonce", func(t *testing.T) {
		var att pb.Attestation
		opts := AttestOpts{Nonce: someNonce, TEENonce: []byte{1, 2, 3, 4}}
		const wantErr = "Intel TDX device requires 64"
		if err := provider.AddAttestation(&att, opts); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("AddAttestation(%v) = %v, want error containing %q", opts, err, wantErr)
		}
	})
}
