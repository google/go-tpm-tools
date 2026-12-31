package client

import (
	"bytes"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	sgtest "github.com/google/go-sev-guest/testing"
	testclient "github.com/google/go-sev-guest/testing/client"
	tgabi "github.com/google/go-tdx-guest/abi"
	tpb "github.com/google/go-tdx-guest/proto/tdx"
	tgtest "github.com/google/go-tdx-guest/testing"
	tgtestclient "github.com/google/go-tdx-guest/testing/client"
	tgtestdata "github.com/google/go-tdx-guest/testing/testdata"
	"github.com/google/go-tpm-tools/internal/test"
	pb "github.com/google/go-tpm-tools/proto/attest"
	"google.golang.org/protobuf/testing/protocmp"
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

func tdxQuoteFixture(t *testing.T, reportData [64]byte) ([]byte, *tpb.QuoteV4) {
	t.Helper()
	parsed, err := tgabi.QuoteToProto(tgtestdata.RawQuote)
	if err != nil {
		t.Fatalf("tgabi.QuoteToProto(tgtestdata.RawQuote) = %v, want nil", err)
	}
	quote, ok := parsed.(*tpb.QuoteV4)
	if !ok {
		t.Fatalf("tgabi.QuoteToProto(tgtestdata.RawQuote) type = %T, want *tpb.QuoteV4", parsed)
	}
	quote.TdQuoteBody.ReportData = append([]byte(nil), reportData[:]...)
	raw, err := tgabi.QuoteToAbiBytes(quote)
	if err != nil {
		t.Fatalf("tgabi.QuoteToAbiBytes() = %v, want nil", err)
	}
	return raw, quote
}

func TestTdxAddAttestationUsesExpectedReportData(t *testing.T) {
	nonce := []byte("some nonce")
	var paddedNonce [64]byte
	copy(paddedNonce[:], nonce)
	var teeNonce [64]byte
	copy(teeNonce[:], "noncey business")

	defaultRawQuote, defaultWantQuote := tdxQuoteFixture(t, paddedNonce)
	defaultCases := []tgtest.TestCase{{Input: paddedNonce, Quote: defaultRawQuote}}
	defaultDevice, err := tgtest.TcDevice(defaultCases)
	if err != nil {
		t.Fatalf("tgtest.TcDevice() = %v, want nil", err)
	}
	defaultProvider, err := tgtest.TcQuoteProvider(defaultCases)
	if err != nil {
		t.Fatalf("tgtest.TcQuoteProvider() = %v, want nil", err)
	}

	explicitRawQuote, explicitWantQuote := tdxQuoteFixture(t, teeNonce)
	explicitCases := []tgtest.TestCase{{Input: teeNonce, Quote: explicitRawQuote}}
	explicitDevice, err := tgtest.TcDevice(explicitCases)
	if err != nil {
		t.Fatalf("tgtest.TcDevice() = %v, want nil", err)
	}
	explicitProvider, err := tgtest.TcQuoteProvider(explicitCases)
	if err != nil {
		t.Fatalf("tgtest.TcQuoteProvider() = %v, want nil", err)
	}

	tests := []struct {
		name      string
		device    TEEDevice
		opts      AttestOpts
		wantQuote *tpb.QuoteV4
	}{
		{
			name:      "device_defaults_to_padded_nonce",
			device:    &TdxDevice{Device: defaultDevice},
			opts:      AttestOpts{Nonce: nonce},
			wantQuote: defaultWantQuote,
		},
		{
			name:      "device_uses_explicit_tee_nonce",
			device:    &TdxDevice{Device: explicitDevice},
			opts:      AttestOpts{Nonce: nonce, TEENonce: teeNonce[:]},
			wantQuote: explicitWantQuote,
		},
		{
			name:      "quote_provider_defaults_to_padded_nonce",
			device:    &TdxQuoteProvider{QuoteProvider: defaultProvider},
			opts:      AttestOpts{Nonce: nonce},
			wantQuote: defaultWantQuote,
		},
		{
			name:      "quote_provider_uses_explicit_tee_nonce",
			device:    &TdxQuoteProvider{QuoteProvider: explicitProvider},
			opts:      AttestOpts{Nonce: nonce, TEENonce: teeNonce[:]},
			wantQuote: explicitWantQuote,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			att := &pb.Attestation{}
			if err := tc.device.AddAttestation(att, tc.opts); err != nil {
				t.Fatalf("AddAttestation(Nonce=%q, TEENonce=%q) = %v, want nil", tc.opts.Nonce, tc.opts.TEENonce, err)
			}
			if diff := cmp.Diff(tc.wantQuote, att.GetTdxAttestation(), protocmp.Transform()); diff != "" {
				t.Errorf("AddAttestation(Nonce=%q, TEENonce=%q) TDX quote diff (-want +got):\n%s", tc.opts.Nonce, tc.opts.TEENonce, diff)
			}
		})
	}
}
