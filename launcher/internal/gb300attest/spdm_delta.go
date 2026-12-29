package gb300attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	attestationpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/attestation"
	"github.com/google/go-tpm-tools/agent/device"
)

const (
	// SPDM 1.1 GET_MEASUREMENTS request layout (37 bytes total):
	//   [0:4]   SPDMVersion (1), RequestResponseCode (1), Param1 (1), Param2 (1)
	//   [4:36]  Nonce (32)
	//   [36]    SlotIDParam (1)
	spdmRequestHeaderSize = 4
	spdmNonceSize         = 32
	spdmSlotIDSize        = 1
	spdmRequestSize       = spdmRequestHeaderSize + spdmNonceSize + spdmSlotIDSize

	// SPDM 1.1 MEASUREMENTS response fixed header (8 bytes):
	//   [0:4] SPDMVersion (1), RequestResponseCode (1), Param1 (1), Param2 (1)
	//   [4]   NumberOfBlocks (1)
	//   [5:8] MeasurementRecordLength (3, little-endian)
	spdmResponseHeaderSize = 8
	spdmOpaqueLengthSize   = 2

	// NVIDIA GPU SPDM reports end with a raw 96-byte ECDSA P-384 signature (r || s).
	spdmGPUSignatureSize = 96

	// Stage 2 caller nonce size before SHA-256 hashing for SPDM.
	stage2NonceSize = 32
)

// spdmFrameLoc holds validated byte offsets of the variable fields within a
// raw GPU SPDM attestation report (request + response).
type spdmFrameLoc struct {
	reqNonceStart  int
	reqNonceEnd    int
	respNonceStart int
	respNonceEnd   int
	sigStart       int
	sigEnd         int
}

// CollectStage2GPUReport collects a fresh 4-GPU SPDM attestation report (R2)
// through rotManager using nonce. NvidiaAttester hashes nonce with SHA-256
// before submitting it to the GPUs.
func CollectStage2GPUReport(rotManager *device.ROTManager, nonce []byte) (*attestationpb.NvidiaAttestationReport, error) {
	if rotManager == nil {
		return nil, errors.New("nil device ROT manager")
	}
	if len(nonce) != stage2NonceSize {
		return nil, fmt.Errorf("stage 2 nonce has %d bytes, want %d", len(nonce), stage2NonceSize)
	}
	rots := rotManager.Lookup(device.NvidiaGPU)
	if len(rots) != 1 {
		return nil, fmt.Errorf("found %d Nvidia GPU ROTs, want 1", len(rots))
	}
	ev, err := rots[0].Attest(nonce)
	if err != nil {
		return nil, fmt.Errorf("collecting stage 2 GPU SPDM attestation: %w", err)
	}
	report, ok := ev.(*attestationpb.NvidiaAttestationReport)
	if !ok {
		return nil, fmt.Errorf("unexpected GPU attestation type %T", ev)
	}
	if err := validateFourGPUReport(report, "stage 2"); err != nil {
		return nil, err
	}
	return report, nil
}

// VerifyZeroDelta verifies that every GPU in Stage 2 report r2 carries a fresh
// SPDM report bound to SHA-256(r2Nonce), is signed by the exact GPU leaf key
// anchored in Stage 1 report r1, and has zero byte delta against r1 once only
// the SPDM nonces and signature are masked out.
func VerifyZeroDelta(r1, r2 *attestationpb.NvidiaAttestationReport, r2Nonce []byte) error {
	if len(r2Nonce) != stage2NonceSize {
		return fmt.Errorf("stage 2 nonce has %d bytes, want %d", len(r2Nonce), stage2NonceSize)
	}
	if err := validateFourGPUReport(r1, "stage 1"); err != nil {
		return err
	}
	if err := validateFourGPUReport(r2, "stage 2"); err != nil {
		return err
	}

	wantNVNonce := sha256.Sum256(r2Nonce)
	if subtle.ConstantTimeCompare(r2.GetNonce(), wantNVNonce[:]) != 1 {
		return errors.New("stage 2 report outer nonce does not match SHA-256(r2Nonce)")
	}

	r1ByUUID := make(map[string]*attestationpb.GpuInfo, expectedGPUCount)
	for _, g1 := range r1.GetMpt().GetGpuQuotes() {
		r1ByUUID[g1.GetUuid()] = g1
	}

	for _, g2 := range r2.GetMpt().GetGpuQuotes() {
		uuid := g2.GetUuid()
		g1, ok := r1ByUUID[uuid]
		if !ok {
			return fmt.Errorf("stage 2 GPU %q was not present in stage 1 report", uuid)
		}
		if err := verifySingleGPUZeroDelta(g1, g2, wantNVNonce[:]); err != nil {
			return fmt.Errorf("gpu %s: %w", uuid, err)
		}
	}
	return nil
}

func verifySingleGPUZeroDelta(g1, g2 *attestationpb.GpuInfo, wantR2SPDMNonce []byte) error {
	if g1.GetDriverVersion() != g2.GetDriverVersion() {
		return fmt.Errorf("driver version changed from %q to %q", g1.GetDriverVersion(), g2.GetDriverVersion())
	}
	if g1.GetVbiosVersion() != g2.GetVbiosVersion() {
		return fmt.Errorf("vbios version changed from %q to %q", g1.GetVbiosVersion(), g2.GetVbiosVersion())
	}
	if g1.GetGpuArchitectureType() != g2.GetGpuArchitectureType() {
		return fmt.Errorf("architecture changed from %v to %v", g1.GetGpuArchitectureType(), g2.GetGpuArchitectureType())
	}
	if !bytes.Equal(g1.GetAttestationCertificateChain(), g2.GetAttestationCertificateChain()) {
		return errors.New("attestation certificate chain changed between stage 1 and stage 2")
	}

	leafCert, err := parseLeafCertificate(g1.GetAttestationCertificateChain())
	if err != nil {
		return fmt.Errorf("parsing stage 1 GPU leaf certificate: %w", err)
	}

	raw1 := g1.GetAttestationReport()
	raw2 := g2.GetAttestationReport()

	loc1, err := parseSPDMFrame(raw1)
	if err != nil {
		return fmt.Errorf("parsing stage 1 SPDM report: %w", err)
	}
	loc2, err := parseSPDMFrame(raw2)
	if err != nil {
		return fmt.Errorf("parsing stage 2 SPDM report: %w", err)
	}

	r1ReqNonce := raw1[loc1.reqNonceStart:loc1.reqNonceEnd]
	r2ReqNonce := raw2[loc2.reqNonceStart:loc2.reqNonceEnd]
	if subtle.ConstantTimeCompare(r2ReqNonce, wantR2SPDMNonce) != 1 {
		return errors.New("stage 2 SPDM request nonce does not match expected challenge")
	}
	if subtle.ConstantTimeCompare(r1ReqNonce, r2ReqNonce) == 1 {
		return errors.New("stage 2 SPDM request nonce matches stage 1 nonce (replayed report)")
	}

	if err := verifySPDMReportSignature(leafCert, raw2, loc2); err != nil {
		return fmt.Errorf("verifying stage 2 SPDM signature with stage 1 GPU key: %w", err)
	}

	masked1 := maskSPDMVariableFields(raw1, loc1)
	masked2 := maskSPDMVariableFields(raw2, loc2)
	if !bytes.Equal(masked1, masked2) {
		return errors.New("stage 2 SPDM report differs from stage 1 report outside nonces and signature")
	}
	return nil
}

// parseSPDMFrame locates the request nonce, responder nonce, and trailing
// signature in a raw NVIDIA GPU SPDM report without interpreting opaque data
// schema versions (so it supports GB300 Opaque Data v3 as well as v1/v2).
func parseSPDMFrame(raw []byte) (spdmFrameLoc, error) {
	minLen := spdmRequestSize + spdmResponseHeaderSize + spdmNonceSize + spdmOpaqueLengthSize + spdmGPUSignatureSize
	if len(raw) < minLen {
		return spdmFrameLoc{}, fmt.Errorf("spdm report length %d smaller than minimum %d", len(raw), minLen)
	}

	resp := raw[spdmRequestSize:]
	numBlocks := resp[4]
	if numBlocks == 0 {
		return spdmFrameLoc{}, errors.New("spdm response contains 0 measurement blocks")
	}
	measLen := int(binary.LittleEndian.Uint32([]byte{resp[5], resp[6], resp[7], 0}))
	respNonceOff := spdmResponseHeaderSize + measLen
	if len(resp)-respNonceOff < spdmNonceSize+spdmOpaqueLengthSize+spdmGPUSignatureSize {
		return spdmFrameLoc{}, fmt.Errorf("spdm measurement record length %d exceeds report length %d", measLen, len(raw))
	}

	opaqueLenOff := respNonceOff + spdmNonceSize
	opaqueLen := int(binary.LittleEndian.Uint16(resp[opaqueLenOff : opaqueLenOff+spdmOpaqueLengthSize]))
	sigOffInResp := opaqueLenOff + spdmOpaqueLengthSize + opaqueLen
	if sigOffInResp+spdmGPUSignatureSize != len(resp) {
		return spdmFrameLoc{}, fmt.Errorf("spdm report length %d does not match parsed fields %d", len(raw), spdmRequestSize+sigOffInResp+spdmGPUSignatureSize)
	}

	return spdmFrameLoc{
		reqNonceStart:  spdmRequestHeaderSize,
		reqNonceEnd:    spdmRequestHeaderSize + spdmNonceSize,
		respNonceStart: spdmRequestSize + respNonceOff,
		respNonceEnd:   spdmRequestSize + respNonceOff + spdmNonceSize,
		sigStart:       spdmRequestSize + sigOffInResp,
		sigEnd:         len(raw),
	}, nil
}

func maskSPDMVariableFields(raw []byte, loc spdmFrameLoc) []byte {
	masked := append([]byte(nil), raw...)
	clear(masked[loc.reqNonceStart:loc.reqNonceEnd])
	clear(masked[loc.respNonceStart:loc.respNonceEnd])
	clear(masked[loc.sigStart:loc.sigEnd])
	return masked
}

func parseLeafCertificate(pemChain []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemChain)
	if block == nil {
		return nil, errors.New("no PEM certificate block found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing X.509 certificate: %w", err)
	}
	return cert, nil
}

func verifySPDMReportSignature(leafCert *x509.Certificate, raw []byte, loc spdmFrameLoc) error {
	pubKey, ok := leafCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("gpu leaf public key has type %T, want *ecdsa.PublicKey", leafCert.PublicKey)
	}
	if pubKey.Curve != elliptic.P384() {
		return fmt.Errorf("gpu leaf key curve is %s, want P-384", pubKey.Curve.Params().Name)
	}

	sig := raw[loc.sigStart:loc.sigEnd]
	digest := sha512.Sum384(raw[:loc.sigStart])
	r := new(big.Int).SetBytes(sig[:spdmGPUSignatureSize/2])
	s := new(big.Int).SetBytes(sig[spdmGPUSignatureSize/2:])
	if !ecdsa.Verify(pubKey, digest[:], r, s) {
		return errors.New("ecdsa P-384 signature verification failed")
	}
	return nil
}
