package client

import (
	"bytes"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

func TestKeyAttestCallsTEEDevice(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)

	ak, err := AttestationKeyECC(rwc)
	if err != nil {
		t.Fatalf("AttestationKeyECC() = %v, want nil", err)
	}
	defer ak.Close()

	var teeNonce [64]byte
	copy(teeNonce[:], "noncey business")
	// The fake only returns a quote for the expected TEE nonce.
	qp := tgtestclient.GetMockTdxQuoteProvider([]tgtest.TestCase{
		{
			Input: teeNonce,
			Quote: tgtestdata.RawQuote,
		},
	}, t)

	att, err := ak.Attest(AttestOpts{
		Nonce:     []byte("some nonce"),
		TEEDevice: &TdxQuoteProvider{qp},
		TEENonce:  teeNonce[:],
	})
	if err != nil {
		t.Fatalf("Attest() = %v, want nil", err)
	}
	if att.GetTdxAttestation() == nil {
		t.Errorf("Attest() TEE attestation = %v, want a TDX quote", att.GetTeeAttestation())
	}
}

func TestKeyAttestRejectsTEENonceWithoutDevice(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)

	ak, err := AttestationKeyECC(rwc)
	if err != nil {
		t.Fatalf("AttestationKeyECC() = %v, want nil", err)
	}
	defer ak.Close()

	var teeNonce [64]byte
	copy(teeNonce[:], "noncey business")

	const want = "got non-nil TEENonce when TEEDevice is nil"
	if _, err := ak.Attest(AttestOpts{Nonce: []byte("some nonce"), TEENonce: teeNonce[:]}); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Attest() = %v, want error containing %q", err, want)
	}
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
			att := &pb.Attestation{}
			if err := provider.AddAttestation(att, tc.opts); err != nil {
				t.Fatalf("AddAttestation() = %v, want nil", err)
			}
			got := att.GetSevSnpAttestation().GetReport().GetReportData()
			if !bytes.Equal(got, tc.wantReportData[:]) {
				t.Errorf("AddAttestation() report data = %x, want %x", got, tc.wantReportData)
			}
		})
	}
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
	device := &TdxDevice{tdxTestDevice}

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
			att := &pb.Attestation{}
			if err := device.AddAttestation(att, tc.opts); err != nil {
				t.Fatalf("AddAttestation() = %v, want nil", err)
			}
			if att.GetTdxAttestation() == nil {
				t.Errorf("AddAttestation() TEE attestation = %v, want a TDX quote", att.GetTeeAttestation())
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
			att := &pb.Attestation{}
			if err := provider.AddAttestation(att, tc.opts); err != nil {
				t.Fatalf("AddAttestation() = %v, want nil", err)
			}
			if att.GetTdxAttestation() == nil {
				t.Errorf("AddAttestation() TEE attestation = %v, want a TDX quote", att.GetTeeAttestation())
			}
		})
	}
}

func TestTEEDeviceRejectsInvalidTEENonceSize(t *testing.T) {
	shortNonce := []byte{1, 2, 3, 4}
	longNonce := make([]byte, 65)
	longNonce[0] = 1

	var short64, long64 [64]byte
	copy(short64[:], shortNonce)
	copy(long64[:], longNonce)

	// Each fake serves valid output for the zero-padded or truncated nonce so
	// only the 64-byte length check can reject the call.
	sevQp, err := sgtest.TcQuoteProvider([]sgtest.TestCase{
		{Input: short64, Output: sgtest.TestRawReport(short64)},
		{Input: long64, Output: sgtest.TestRawReport(long64)},
	}, &sgtest.DeviceOptions{Now: time.Now()})
	if err != nil {
		t.Fatalf("sgtest.TcQuoteProvider() = %v, want nil", err)
	}
	tdxCases := []tgtest.TestCase{
		{Input: short64, Quote: tgtestdata.RawQuote},
		{Input: long64, Quote: tgtestdata.RawQuote},
	}
	tdxDev, err := tgtest.TcDevice(tdxCases)
	if err != nil {
		t.Fatalf("tgtest.TcDevice() = %v, want nil", err)
	}
	tdxQp, err := tgtest.TcQuoteProvider(tdxCases)
	if err != nil {
		t.Fatalf("tgtest.TcQuoteProvider() = %v, want nil", err)
	}

	tests := []struct {
		name    string
		device  TEEDevice
		nonce   []byte
		wantErr string
	}{
		{
			name:    "sev_snp_quote_provider/short",
			device:  &SevSnpQuoteProvider{sevQp},
			nonce:   shortNonce,
			wantErr: "the TEENonce size is 4. SEV-SNP device requires 64",
		},
		{
			name:    "sev_snp_quote_provider/long",
			device:  &SevSnpQuoteProvider{sevQp},
			nonce:   longNonce,
			wantErr: "the TEENonce size is 65. SEV-SNP device requires 64",
		},
		{
			name:    "tdx_device/short",
			device:  &TdxDevice{tdxDev},
			nonce:   shortNonce,
			wantErr: "the TEENonce size is 4. Intel TDX device requires 64",
		},
		{
			name:    "tdx_device/long",
			device:  &TdxDevice{tdxDev},
			nonce:   longNonce,
			wantErr: "the TEENonce size is 65. Intel TDX device requires 64",
		},
		{
			name:    "tdx_quote_provider/short",
			device:  &TdxQuoteProvider{tdxQp},
			nonce:   shortNonce,
			wantErr: "the TEENonce size is 4. Intel TDX device requires 64",
		},
		{
			name:    "tdx_quote_provider/long",
			device:  &TdxQuoteProvider{tdxQp},
			nonce:   longNonce,
			wantErr: "the TEENonce size is 65. Intel TDX device requires 64",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			att := &pb.Attestation{}
			opts := AttestOpts{Nonce: []byte("some nonce"), TEENonce: tc.nonce}
			if err := tc.device.AddAttestation(att, opts); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("AddAttestation() = %v, want error containing %q", err, tc.wantErr)
			}
			if att.GetTeeAttestation() != nil {
				t.Errorf("AddAttestation() set TEE attestation on error: %v", att.GetTeeAttestation())
			}
		})
	}
}
