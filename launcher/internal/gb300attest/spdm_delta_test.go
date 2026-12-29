package gb300attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	attestationpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/attestation"
	"github.com/google/go-tpm-tools/agent/device"
	"google.golang.org/protobuf/proto"
)

type testGPUIdentity struct {
	uuid    string
	privKey *ecdsa.PrivateKey
	certPEM []byte
}

func newTestGPUIdentities(t *testing.T, count int) []testGPUIdentity {
	t.Helper()
	out := make([]testGPUIdentity, 0, count)
	for i := range count {
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: fmt.Sprintf("test-gpu-%d", i)},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		out = append(out, testGPUIdentity{
			uuid:    fmt.Sprintf("GPU-11111111-2222-3333-4444-00000000000%d", i),
			privKey: priv,
			certPEM: certPEM,
		})
	}
	return out
}

func buildSignedSPDMReport(t *testing.T, key *ecdsa.PrivateKey, reqNonce, respNonce, measRecord, opaqueData []byte) []byte {
	t.Helper()
	if len(reqNonce) != spdmNonceSize || len(respNonce) != spdmNonceSize {
		t.Fatalf("reqNonce (%d) and respNonce (%d) must be %d bytes", len(reqNonce), len(respNonce), spdmNonceSize)
	}
	var buf bytes.Buffer
	// SPDM 1.1 GET_MEASUREMENTS request (37 bytes).
	buf.Write([]byte{0x11, 0xE0, 0x01, 0xFF})
	buf.Write(reqNonce)
	buf.WriteByte(0x00) // SlotIDParam

	// SPDM 1.1 MEASUREMENTS response header (8 bytes).
	buf.Write([]byte{0x11, 0x60, 0x00, 0x00})
	buf.WriteByte(0x01) // NumberOfBlocks
	var lenLE [4]byte
	binary.LittleEndian.PutUint32(lenLE[:], uint32(len(measRecord)))
	buf.Write(lenLE[:3])

	// Measurement record, responder nonce, opaque length + data.
	buf.Write(measRecord)
	buf.Write(respNonce)
	var opLen [2]byte
	binary.LittleEndian.PutUint16(opLen[:], uint16(len(opaqueData)))
	buf.Write(opLen[:])
	buf.Write(opaqueData)

	// Sign everything before signature with ECDSA P-384 over SHA-384.
	digest := sha512.Sum384(buf.Bytes())
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	var sig [spdmGPUSignatureSize]byte
	r.FillBytes(sig[:spdmGPUSignatureSize/2])
	s.FillBytes(sig[spdmGPUSignatureSize/2:])
	buf.Write(sig[:])
	return buf.Bytes()
}

func buildSignedFourGPUReport(t *testing.T, gpus []testGPUIdentity, rawNonce []byte, respSalt byte, measOverride map[int][]byte, opaqueOverride map[int][]byte) *attestationpb.NvidiaAttestationReport {
	t.Helper()
	nvNonce := sha256.Sum256(rawNonce)
	var quotes []*attestationpb.GpuInfo
	for i, g := range gpus {
		meas := []byte(fmt.Sprintf("gpu-%d-dmtf-measurements-firmware-and-mode", i))
		if m, ok := measOverride[i]; ok {
			meas = m
		}
		// Include NVDAOD v3 magic header to confirm GB300 Opaque Data v3 is supported.
		opaque := append([]byte("NVDAOD\x00\x00\x03\x00\x00\x00"), []byte(fmt.Sprintf("gpu-%d-opaque-v3", i))...)
		if o, ok := opaqueOverride[i]; ok {
			opaque = o
		}
		respNonce := bytes.Repeat([]byte{respSalt ^ byte(i+1)}, spdmNonceSize)
		raw := buildSignedSPDMReport(t, g.privKey, nvNonce[:], respNonce, meas, opaque)
		quotes = append(quotes, &attestationpb.GpuInfo{
			Uuid:                        g.uuid,
			DriverVersion:               "580.167.08",
			VbiosVersion:                "96.00.01.00.01",
			GpuArchitectureType:         attestationpb.GpuArchitectureType_GPU_ARCHITECTURE_TYPE_BLACKWELL,
			AttestationReport:           raw,
			AttestationCertificateChain: g.certPEM,
		})
	}
	return &attestationpb.NvidiaAttestationReport{
		CcFeature: &attestationpb.NvidiaAttestationReport_Mpt{
			Mpt: &attestationpb.NvidiaAttestationReport_MultiGpuSecurePassthroughAttestation{
				GpuQuotes: quotes,
			},
		},
		Nonce: nvNonce[:],
	}
}

func TestVerifyZeroDelta_SuccessAndReorderedGPUs(t *testing.T) {
	gpus := newTestGPUIdentities(t, expectedGPUCount)
	r1Nonce := bytes.Repeat([]byte{0x10}, stage2NonceSize)
	r2Nonce := bytes.Repeat([]byte{0x20}, stage2NonceSize)

	r1 := buildSignedFourGPUReport(t, gpus, r1Nonce, 0xA0, nil, nil)
	r2 := buildSignedFourGPUReport(t, gpus, r2Nonce, 0xB0, nil, nil)

	if err := VerifyZeroDelta(r1, r2, r2Nonce); err != nil {
		t.Fatalf("VerifyZeroDelta() = %v, want nil", err)
	}

	// Reorder GPU entries in R2: matching by UUID should still succeed.
	reordered := proto.Clone(r2).(*attestationpb.NvidiaAttestationReport)
	qs := reordered.GetMpt().GetGpuQuotes()
	qs[0], qs[3] = qs[3], qs[0]
	qs[1], qs[2] = qs[2], qs[1]
	if err := VerifyZeroDelta(r1, reordered, r2Nonce); err != nil {
		t.Fatalf("VerifyZeroDelta(reordered) = %v, want nil", err)
	}
}

func TestVerifyZeroDelta_Failures(t *testing.T) {
	gpus := newTestGPUIdentities(t, expectedGPUCount)
	r1Nonce := bytes.Repeat([]byte{0x10}, stage2NonceSize)
	r2Nonce := bytes.Repeat([]byte{0x20}, stage2NonceSize)
	r1 := buildSignedFourGPUReport(t, gpus, r1Nonce, 0xA0, nil, nil)

	tests := []struct {
		name    string
		buildR2 func(t *testing.T) *attestationpb.NvidiaAttestationReport
		nonce   []byte
		wantErr string
	}{
		{
			name: "measurement drift re-signed by valid GPU key",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				return buildSignedFourGPUReport(t, gpus, r2Nonce, 0xB0, map[int][]byte{
					2: []byte("gpu-2-dmtf-measurements-TAMPERED-and-mode"),
				}, nil)
			},
			nonce:   r2Nonce,
			wantErr: "differs from stage 1 report",
		},
		{
			name: "opaque data drift re-signed by valid GPU key",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				return buildSignedFourGPUReport(t, gpus, r2Nonce, 0xB0, nil, map[int][]byte{
					1: []byte("NVDAOD\x00\x00\x03\x00\x00\x00gpu-1-opaque-DRIFT"),
				})
			},
			nonce:   r2Nonce,
			wantErr: "differs from stage 1 report",
		},
		{
			name: "wrong R2 SPDM request nonce",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				wrongNonce := bytes.Repeat([]byte{0x33}, stage2NonceSize)
				r2 := buildSignedFourGPUReport(t, gpus, wrongNonce, 0xB0, nil, nil)
				wantOuter := sha256.Sum256(r2Nonce)
				r2.Nonce = wantOuter[:]
				return r2
			},
			nonce:   r2Nonce,
			wantErr: "request nonce does not match",
		},
		{
			name: "replayed R1 report submitted as R2",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				return proto.Clone(r1).(*attestationpb.NvidiaAttestationReport)
			},
			nonce:   r1Nonce,
			wantErr: "replayed report",
		},
		{
			name: "R2 signed by different GPU key",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				otherGPUs := append([]testGPUIdentity(nil), gpus...)
				rogue := newTestGPUIdentities(t, 1)[0]
				otherGPUs[0].privKey = rogue.privKey
				return buildSignedFourGPUReport(t, otherGPUs, r2Nonce, 0xB0, nil, nil)
			},
			nonce:   r2Nonce,
			wantErr: "ecdsa P-384 signature verification failed",
		},
		{
			name: "corrupted R2 signature byte",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				r2 := buildSignedFourGPUReport(t, gpus, r2Nonce, 0xB0, nil, nil)
				raw := r2.GetMpt().GetGpuQuotes()[3].AttestationReport
				raw[len(raw)-1] ^= 0xFF
				return r2
			},
			nonce:   r2Nonce,
			wantErr: "ecdsa P-384 signature verification failed",
		},
		{
			name: "certificate chain changed",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				r2 := buildSignedFourGPUReport(t, gpus, r2Nonce, 0xB0, nil, nil)
				rogue := newTestGPUIdentities(t, 1)[0]
				r2.GetMpt().GetGpuQuotes()[0].AttestationCertificateChain = rogue.certPEM
				return r2
			},
			nonce:   r2Nonce,
			wantErr: "certificate chain changed",
		},
		{
			name: "driver version changed",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				r2 := buildSignedFourGPUReport(t, gpus, r2Nonce, 0xB0, nil, nil)
				r2.GetMpt().GetGpuQuotes()[0].DriverVersion = "580.999.00"
				return r2
			},
			nonce:   r2Nonce,
			wantErr: "driver version changed",
		},
		{
			name: "missing GPU (only 3 GPUs in R2)",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				r2 := buildSignedFourGPUReport(t, gpus, r2Nonce, 0xB0, nil, nil)
				r2.GetMpt().GpuQuotes = r2.GetMpt().GpuQuotes[:3]
				return r2
			},
			nonce:   r2Nonce,
			wantErr: "has 3 GPUs, want 4",
		},
		{
			name: "trailing garbage in R2 SPDM frame",
			buildR2: func(t *testing.T) *attestationpb.NvidiaAttestationReport {
				r2 := buildSignedFourGPUReport(t, gpus, r2Nonce, 0xB0, nil, nil)
				r2.GetMpt().GetGpuQuotes()[0].AttestationReport = append(r2.GetMpt().GetGpuQuotes()[0].AttestationReport, 0x00)
				return r2
			},
			nonce:   r2Nonce,
			wantErr: "does not match parsed fields",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r2 := tc.buildR2(t)
			if err := VerifyZeroDelta(r1, r2, tc.nonce); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("VerifyZeroDelta() err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

type fakeNvidiaROT struct {
	attestFunc func(nonce []byte) (any, error)
}

func (f fakeNvidiaROT) Vendor() device.Vendor            { return device.NvidiaGPU }
func (f fakeNvidiaROT) Attest(nonce []byte) (any, error) { return f.attestFunc(nonce) }

func TestCollectStage2GPUReport(t *testing.T) {
	gpus := newTestGPUIdentities(t, expectedGPUCount)
	nonce := bytes.Repeat([]byte{0x44}, stage2NonceSize)
	want := buildSignedFourGPUReport(t, gpus, nonce, 0xC0, nil, nil)

	var gotNonce []byte
	mgr := device.NewROTManager([]device.ROT{fakeNvidiaROT{
		attestFunc: func(n []byte) (any, error) {
			gotNonce = append([]byte(nil), n...)
			return want, nil
		},
	}})

	got, err := CollectStage2GPUReport(mgr, nonce)
	if err != nil {
		t.Fatalf("CollectStage2GPUReport() = %v, want nil", err)
	}
	if !bytes.Equal(gotNonce, nonce) {
		t.Errorf("ROT received nonce %x, want %x", gotNonce, nonce)
	}
	if !proto.Equal(got, want) {
		t.Errorf("CollectStage2GPUReport() returned unexpected report")
	}

	if _, err := CollectStage2GPUReport(nil, nonce); err == nil {
		t.Errorf("CollectStage2GPUReport(nil) = nil, want error")
	}
	if _, err := CollectStage2GPUReport(mgr, []byte("short")); err == nil {
		t.Errorf("CollectStage2GPUReport(short nonce) = nil, want error")
	}
}
