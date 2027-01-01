package quote

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/google/go-tpm-tools/internal/test"
	attestpb "github.com/google/go-tpm-tools/proto/attest"
	tpmpb "github.com/google/go-tpm-tools/proto/tpm"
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
