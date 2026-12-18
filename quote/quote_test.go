package quote

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/google/go-tpm-tools/internal/test"
	attestpb "github.com/google/go-tpm-tools/proto/attest"
	tpmpb "github.com/google/go-tpm-tools/proto/tpm"
	"github.com/google/go-tpm/legacy/tpm2"
	"google.golang.org/protobuf/proto"
)

// FuzzVerifySignature fuzzes RawSig decoding before signature verification.
func FuzzVerifySignature(f *testing.F) {
	ak := newFuzzKey(f)
	for _, rawAtt := range [][]byte{test.COS85Nonce9009, test.COS85NoNonce} {
		att := unmarshalAttestation(f, rawAtt)
		if len(att.GetQuotes()) == 0 {
			f.Fatal("attestation seed has no quotes")
		}
		for _, q := range att.GetQuotes() {
			f.Add(q.GetRawSig())
		}
	}

	f.Fuzz(func(_ *testing.T, rawSig []byte) {
		q := &tpmpb.Quote{RawSig: rawSig}
		_ = Verify(q, &ak.PublicKey, nil)
		_ = Verify(q, &test.LeafKey.PublicKey, nil)
	})
}

// FuzzVerify re-signs fuzzed quotes to reach quote decoding and PCR verification.
func FuzzVerify(f *testing.F) {
	ak := newFuzzKey(f)
	seeds := []struct {
		rawAtt []byte
		nonce  []byte
	}{
		{test.COS85Nonce9009, []byte{0x90, 0x09}},
		{test.COS85NoNonce, nil},
	}
	for _, seed := range seeds {
		att := unmarshalAttestation(f, seed.rawAtt)
		if len(att.GetQuotes()) == 0 {
			f.Fatal("attestation seed has no quotes")
		}
		for _, q := range att.GetQuotes() {
			// Clear RawSig so seeds do not carry bytes overwritten by signQuote.
			q.RawSig = nil
			rawQuote, err := proto.Marshal(q)
			if err != nil {
				f.Fatalf("proto.Marshal() failed: %v", err)
			}
			f.Add(rawQuote, seed.nonce)
		}
	}

	f.Fuzz(func(t *testing.T, data, extraData []byte) {
		q := &tpmpb.Quote{}
		// Verify must reject partly decoded messages too.
		_ = proto.Unmarshal(data, q)
		rawSig, err := signQuote(ak, q.GetQuote())
		if err != nil {
			t.Fatalf("signQuote() failed: %v", err)
		}
		q.RawSig = rawSig
		_ = Verify(q, &ak.PublicKey, extraData)
	})
}

func TestFuzzQuoteVerifies(t *testing.T) {
	ak := newFuzzKey(t)
	seeds := []struct {
		name   string
		rawAtt []byte
		nonce  []byte
	}{
		{"COS85Nonce9009", test.COS85Nonce9009, []byte{0x90, 0x09}},
		{"COS85NoNonce", test.COS85NoNonce, nil},
	}
	for _, seed := range seeds {
		t.Run(seed.name, func(t *testing.T) {
			att := unmarshalAttestation(t, seed.rawAtt)
			if len(att.GetQuotes()) == 0 {
				t.Fatal("attestation seed has no quotes")
			}
			for i, q := range att.GetQuotes() {
				if err := Verify(q, &ak.PublicKey, seed.nonce); err == nil {
					t.Fatalf("quote[%d]: Verify() succeeded before re-signing with ephemeral key", i)
				}
				rawSig, err := signQuote(ak, q.GetQuote())
				if err != nil {
					t.Fatalf("quote[%d]: signQuote() failed: %v", i, err)
				}
				q.RawSig = rawSig
				if err := Verify(q, &ak.PublicKey, seed.nonce); err != nil {
					t.Fatalf("quote[%d]: Verify() failed after signQuote: %v", i, err)
				}
			}
		})
	}
}

func newFuzzKey(tb testing.TB) *ecdsa.PrivateKey {
	tb.Helper()
	ak, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return ak
}

func unmarshalAttestation(tb testing.TB, data []byte) *attestpb.Attestation {
	tb.Helper()
	att := &attestpb.Attestation{}
	if err := proto.Unmarshal(data, att); err != nil {
		tb.Fatal(err)
	}
	return att
}

// signQuote produces a TPMT_SIGNATURE over quote using ak.
func signQuote(ak *ecdsa.PrivateKey, quote []byte) ([]byte, error) {
	digest := sha256.Sum256(quote)
	r, s, err := ecdsa.Sign(rand.Reader, ak, digest[:])
	if err != nil {
		return nil, err
	}
	return tpm2.Signature{
		Alg: tpm2.AlgECDSA,
		ECC: &tpm2.SignatureECC{
			HashAlg: tpm2.AlgSHA256,
			R:       r,
			S:       s,
		},
	}.Encode()
}
