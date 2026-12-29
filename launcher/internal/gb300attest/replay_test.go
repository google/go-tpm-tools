package gb300attest

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	attestationpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/attestation"
	bmsaiagentpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/bmsaiagent"
	gecel "github.com/google/go-eventlog/cel"
	"github.com/google/go-tpm-tools/cel"
	"github.com/google/go-tpm/legacy/tpm2"
	"google.golang.org/protobuf/proto"
)

// Minimal deterministic CBOR encoder helpers for constructing test CMW tokens.

func cborEncodeHead(major byte, arg uint64) []byte {
	prefix := major << 5
	switch {
	case arg < 24:
		return []byte{prefix | byte(arg)}
	case arg <= 0xff:
		return []byte{prefix | 24, byte(arg)}
	case arg <= 0xffff:
		var out [3]byte
		out[0] = prefix | 25
		binary.BigEndian.PutUint16(out[1:], uint16(arg))
		return out[:]
	case arg <= 0xffffffff:
		var out [5]byte
		out[0] = prefix | 26
		binary.BigEndian.PutUint32(out[1:], uint32(arg))
		return out[:]
	default:
		var out [9]byte
		out[0] = prefix | 27
		binary.BigEndian.PutUint64(out[1:], arg)
		return out[:]
	}
}

func cborInt(v int64) []byte {
	if v >= 0 {
		return cborEncodeHead(cborMajorUint, uint64(v))
	}
	return cborEncodeHead(cborMajorNint, uint64(-1-v))
}

func cborBstr(b []byte) []byte {
	return append(cborEncodeHead(cborMajorBstr, uint64(len(b))), b...)
}

func cborTag(tag uint64, content []byte) []byte {
	return append(cborEncodeHead(cborMajorTag, tag), content...)
}

func cborArray(items ...[]byte) []byte {
	out := cborEncodeHead(cborMajorArray, uint64(len(items)))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

type cborKV struct {
	k int64
	v []byte
}

func cborMap(kvs ...cborKV) []byte {
	out := cborEncodeHead(cborMajorMap, uint64(len(kvs)))
	for _, kv := range kvs {
		out = append(out, cborInt(kv.k)...)
		out = append(out, kv.v...)
	}
	return out
}

func buildTestCMW(platNonce, tenantNonce, rem1 []byte) []byte {
	zero48 := make([]byte, cmwTEMDigestLen)
	platPayload := cborMap(cborKV{k: claimNonce, v: cborBstr(platNonce)})
	platCOSE := cborTag(tagCOSESign1, cborArray(
		cborBstr([]byte{0xa0}),
		cborMap(),
		cborBstr(platPayload),
		cborBstr([]byte{0x01}),
	))

	tenantPayload := cborMap(
		cborKV{k: claimNonce, v: cborBstr(tenantNonce)},
		cborKV{k: claimExtMeasurements, v: cborArray(
			cborBstr(zero48),
			cborBstr(rem1),
			cborBstr(zero48),
			cborBstr(zero48),
		)},
	)
	tenantCOSE := cborTag(tagCOSESign1, cborArray(
		cborBstr([]byte{0xa0}),
		cborMap(),
		cborBstr(tenantPayload),
		cborBstr([]byte{0x02}),
	))

	return cborTag(tagCCATokenCMW, cborMap(
		cborKV{k: cmwPlatformLabel, v: cborArray(cborInt(int64(coapCFEATCWTCOSE)), cborBstr(platCOSE))},
		cborKV{k: cmwTenantLabel, v: cborArray(cborInt(int64(coapCFEATCWTCOSE)), cborBstr(tenantCOSE))},
	))
}

func buildTestFourGPUReport(t *testing.T) *attestationpb.NvidiaAttestationReport {
	t.Helper()
	var quotes []*attestationpb.GpuInfo
	for i := range expectedGPUCount {
		quotes = append(quotes, &attestationpb.GpuInfo{
			Uuid:                        fmt.Sprintf("GPU-00000000-0000-0000-0000-00000000000%d", i),
			DriverVersion:               "580.167.08",
			VbiosVersion:                "96.00.01.00.01",
			GpuArchitectureType:         attestationpb.GpuArchitectureType_GPU_ARCHITECTURE_TYPE_BLACKWELL,
			AttestationReport:           []byte(fmt.Sprintf("spdm-report-gpu-%d", i)),
			AttestationCertificateChain: []byte(fmt.Sprintf("cert-chain-gpu-%d", i)),
		})
	}
	return &attestationpb.NvidiaAttestationReport{
		CcFeature: &attestationpb.NvidiaAttestationReport_Mpt{
			Mpt: &attestationpb.NvidiaAttestationReport_MultiGpuSecurePassthroughAttestation{
				GpuQuotes: quotes,
			},
		},
		Nonce: bytes.Repeat([]byte{0xAA}, 32),
	}
}

type rawHostContent struct {
	tlv gecel.TLV
}

func (r rawHostContent) TLV() (gecel.TLV, error) { return r.tlv, nil }
func (r rawHostContent) GenerateDigest(h crypto.Hash) ([]byte, error) {
	b, err := r.tlv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	hasher := h.New()
	hasher.Write(b)
	return hasher.Sum(nil), nil
}

func encodePSCLaunchLog(t *testing.T, events []cel.CosTlv) ([]byte, []byte) {
	t.Helper()
	c := gecel.NewConfComputeMR()
	rem1 := make([]byte, sha512.Size384)
	for _, ev := range events {
		if err := c.AppendEvent(ev, []crypto.Hash{crypto.SHA384}, eventTEMSlotIndex, func(_ crypto.Hash, _ int, digest []byte) error {
			h := sha512.New384()
			h.Write(rem1)
			h.Write(digest)
			rem1 = h.Sum(nil)
			return nil
		}); err != nil {
			t.Fatalf("AppendEvent PSC: %v", err)
		}
	}
	var buf bytes.Buffer
	if err := c.EncodeCEL(&buf); err != nil {
		t.Fatalf("EncodeCEL PSC: %v", err)
	}
	return buf.Bytes(), rem1
}

func encodeDTPMLaunchLog(t *testing.T, pcrHash crypto.Hash, includeHostRecord bool, events []cel.CosTlv) ([]byte, []byte) {
	t.Helper()
	c := gecel.NewPCR()
	pcr19 := bytes.Repeat([]byte{0xFF}, pcrHash.Size())
	extend := func(_ crypto.Hash, _ int, digest []byte) error {
		h := pcrHash.New()
		h.Write(pcr19)
		h.Write(digest)
		pcr19 = h.Sum(nil)
		return nil
	}
	if includeHostRecord {
		inner, err := (gecel.TLV{Type: 0, Value: []byte("fake-cpu-piid")}).MarshalBinary()
		if err != nil {
			t.Fatalf("marshal inner host TLV: %v", err)
		}
		if err := c.AppendEvent(rawHostContent{tlv: gecel.TLV{Type: hostEventType, Value: inner}}, []crypto.Hash{pcrHash}, launchPCR, extend); err != nil {
			t.Fatalf("AppendEvent host: %v", err)
		}
	}
	for _, ev := range events {
		if err := c.AppendEvent(ev, []crypto.Hash{pcrHash}, launchPCR, extend); err != nil {
			t.Fatalf("AppendEvent dTPM: %v", err)
		}
	}
	var buf bytes.Buffer
	if err := c.EncodeCEL(&buf); err != nil {
		t.Fatalf("EncodeCEL dTPM: %v", err)
	}
	return buf.Bytes(), pcr19
}

func buildTPMSAttest(t *testing.T, extraData []byte) []byte {
	t.Helper()
	ad := tpm2.AttestationData{
		Magic:     0xff544347,
		Type:      tpm2.TagAttestQuote,
		ExtraData: extraData,
		AttestedQuoteInfo: &tpm2.QuoteInfo{
			PCRSelection: tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: []int{launchPCR}},
			PCRDigest:    bytes.Repeat([]byte{0x11}, 32),
		},
	}
	b, err := ad.Encode()
	if err != nil {
		t.Fatalf("AttestationData.Encode: %v", err)
	}
	return b
}

func buildValidEvidence(t *testing.T, challenge []byte, pcrHash crypto.Hash, report *attestationpb.NvidiaAttestationReport) *bmsaiagentpb.Gb300Evidence {
	t.Helper()
	reportBytes, err := proto.Marshal(report)
	if err != nil {
		t.Fatalf("proto.Marshal report: %v", err)
	}
	events := []cel.CosTlv{
		{EventType: cel.ImageRefType, EventContent: []byte("gcr.io/example/pcc@sha256:deadbeef")},
		{EventType: cel.GPUDeviceAttestationBindingType, EventContent: reportBytes},
		{EventType: cel.LaunchSeparatorType},
	}
	pscRaw, rem1 := encodePSCLaunchLog(t, events)
	dtpmRaw, pcr19 := encodeDTPMLaunchLog(t, pcrHash, true, events)

	digest := sha256.Sum256(challenge)
	cmwNonce := make([]byte, cmwNonceLen)
	copy(cmwNonce, digest[:])

	var alg uint32 = tpmAlgSHA256
	if pcrHash == crypto.SHA384 {
		alg = tpmAlgSHA384
	}
	return &bmsaiagentpb.Gb300Evidence{
		BmsaiEvidence: &bmsaiagentpb.BmsaiEvidence{
			BmCmwToken:        buildTestCMW(cmwNonce, cmwNonce, rem1),
			CelLaunchEventLog: pscRaw,
		},
		TpmQuote: &attestationpb.TpmQuote{
			Quotes: []*attestationpb.TpmQuote_SignedQuote{
				{
					HashAlgorithm: alg,
					TpmsAttest:    buildTPMSAttest(t, digest[:]),
					PcrValues:     map[uint32][]byte{launchPCR: pcr19},
				},
			},
			CelLaunchEventLog: dtpmRaw,
		},
	}
}

func TestAnchorStage1GPUReport_Success(t *testing.T) {
	challenge := []byte("0123456789abcdef")
	wantReport := buildTestFourGPUReport(t)

	for _, tc := range []struct {
		name    string
		pcrHash crypto.Hash
	}{
		{name: "SHA-256 PCR 19", pcrHash: crypto.SHA256},
		{name: "SHA-384 PCR 19", pcrHash: crypto.SHA384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := buildValidEvidence(t, challenge, tc.pcrHash, wantReport)
			got, err := AnchorStage1GPUReport(ev, challenge, AnchorOptions{})
			if err != nil {
				t.Fatalf("AnchorStage1GPUReport() = %v, want nil", err)
			}
			if !proto.Equal(got, wantReport) {
				t.Errorf("extracted report does not match expected Stage 1 report")
			}
		})
	}
}

func TestAnchorStage1GPUReport_Errors(t *testing.T) {
	challenge := []byte("0123456789abcdef")
	baseReport := buildTestFourGPUReport(t)

	tests := []struct {
		name    string
		mutate  func(t *testing.T) *bmsaiagentpb.Gb300Evidence
		opts    AnchorOptions
		wantErr string
	}{
		{
			name:    "nil evidence",
			mutate:  func(t *testing.T) *bmsaiagentpb.Gb300Evidence { return nil },
			wantErr: "nil GB300 evidence",
		},
		{
			name: "wrong Grace tenant nonce",
			mutate: func(t *testing.T) *bmsaiagentpb.Gb300Evidence {
				ev := buildValidEvidence(t, challenge, crypto.SHA384, baseReport)
				cmw, _ := parseCMWClaims(ev.BmsaiEvidence.BmCmwToken)
				badNonce := bytes.Repeat([]byte{0x99}, cmwNonceLen)
				ev.BmsaiEvidence.BmCmwToken = buildTestCMW(cmw.platformNonce, badNonce, cmw.rem1)
				return ev
			},
			wantErr: "tenant CMW nonce mismatch",
		},
		{
			name: "wrong dTPM quote nonce",
			mutate: func(t *testing.T) *bmsaiagentpb.Gb300Evidence {
				ev := buildValidEvidence(t, challenge, crypto.SHA384, baseReport)
				ev.TpmQuote.Quotes[0].TpmsAttest = buildTPMSAttest(t, bytes.Repeat([]byte{0x55}, 32))
				return ev
			},
			wantErr: "dTPM quote nonce",
		},
		{
			name: "PSC rem1 replay mismatch",
			mutate: func(t *testing.T) *bmsaiagentpb.Gb300Evidence {
				ev := buildValidEvidence(t, challenge, crypto.SHA384, baseReport)
				cmw, _ := parseCMWClaims(ev.BmsaiEvidence.BmCmwToken)
				badREM1 := append([]byte(nil), cmw.rem1...)
				badREM1[0] ^= 0xff
				ev.BmsaiEvidence.BmCmwToken = buildTestCMW(cmw.platformNonce, cmw.tenantNonce, badREM1)
				return ev
			},
			wantErr: "replayed rem1",
		},
		{
			name: "dTPM PCR 19 replay mismatch",
			mutate: func(t *testing.T) *bmsaiagentpb.Gb300Evidence {
				ev := buildValidEvidence(t, challenge, crypto.SHA384, baseReport)
				ev.TpmQuote.Quotes[0].PcrValues[launchPCR][0] ^= 0xff
				return ev
			},
			wantErr: "replayed PCR 19",
		},
		{
			name: "missing LaunchSeparatorType",
			mutate: func(t *testing.T) *bmsaiagentpb.Gb300Evidence {
				reportBytes, _ := proto.Marshal(baseReport)
				events := []cel.CosTlv{{EventType: cel.GPUDeviceAttestationBindingType, EventContent: reportBytes}}
				pscRaw, rem1 := encodePSCLaunchLog(t, events)
				dtpmRaw, pcr19 := encodeDTPMLaunchLog(t, crypto.SHA384, true, events)
				ev := buildValidEvidence(t, challenge, crypto.SHA384, baseReport)
				cmw, _ := parseCMWClaims(ev.BmsaiEvidence.BmCmwToken)
				ev.BmsaiEvidence.BmCmwToken = buildTestCMW(cmw.platformNonce, cmw.tenantNonce, rem1)
				ev.BmsaiEvidence.CelLaunchEventLog = pscRaw
				ev.TpmQuote.CelLaunchEventLog = dtpmRaw
				ev.TpmQuote.Quotes[0].PcrValues[launchPCR] = pcr19
				return ev
			},
			wantErr: "missing LaunchSeparatorType",
		},
		{
			name: "duplicate Stage 1 GPU report",
			mutate: func(t *testing.T) *bmsaiagentpb.Gb300Evidence {
				reportBytes, _ := proto.Marshal(baseReport)
				events := []cel.CosTlv{
					{EventType: cel.GPUDeviceAttestationBindingType, EventContent: reportBytes},
					{EventType: cel.GPUDeviceAttestationBindingType, EventContent: reportBytes},
					{EventType: cel.LaunchSeparatorType},
				}
				pscRaw, rem1 := encodePSCLaunchLog(t, events)
				dtpmRaw, pcr19 := encodeDTPMLaunchLog(t, crypto.SHA384, true, events)
				ev := buildValidEvidence(t, challenge, crypto.SHA384, baseReport)
				cmw, _ := parseCMWClaims(ev.BmsaiEvidence.BmCmwToken)
				ev.BmsaiEvidence.BmCmwToken = buildTestCMW(cmw.platformNonce, cmw.tenantNonce, rem1)
				ev.BmsaiEvidence.CelLaunchEventLog = pscRaw
				ev.TpmQuote.CelLaunchEventLog = dtpmRaw
				ev.TpmQuote.Quotes[0].PcrValues[launchPCR] = pcr19
				return ev
			},
			wantErr: "found 2 stage 1 GPU attestation events",
		},
		{
			name: "PSC and dTPM logs disagree on R1",
			mutate: func(t *testing.T) *bmsaiagentpb.Gb300Evidence {
				ev := buildValidEvidence(t, challenge, crypto.SHA384, baseReport)
				altReport := proto.Clone(baseReport).(*attestationpb.NvidiaAttestationReport)
				altReport.GetMpt().GetGpuQuotes()[0].DriverVersion = "999.00"
				altBytes, _ := proto.Marshal(altReport)
				dtpmRaw, pcr19 := encodeDTPMLaunchLog(t, crypto.SHA384, true, []cel.CosTlv{
					{EventType: cel.ImageRefType, EventContent: []byte("gcr.io/example/pcc@sha256:deadbeef")},
					{EventType: cel.GPUDeviceAttestationBindingType, EventContent: altBytes},
					{EventType: cel.LaunchSeparatorType},
				})
				ev.TpmQuote.CelLaunchEventLog = dtpmRaw
				ev.TpmQuote.Quotes[0].PcrValues[launchPCR] = pcr19
				return ev
			},
			wantErr: "differs between PSC and dTPM",
		},
		{
			name: "wrong GPU count (3 GPUs)",
			mutate: func(t *testing.T) *bmsaiagentpb.Gb300Evidence {
				shortReport := proto.Clone(baseReport).(*attestationpb.NvidiaAttestationReport)
				shortReport.GetMpt().GpuQuotes = shortReport.GetMpt().GpuQuotes[:3]
				return buildValidEvidence(t, challenge, crypto.SHA384, shortReport)
			},
			wantErr: "has 3 GPUs, want 4",
		},
		{
			name: "hardened image rejects missing host record 0",
			mutate: func(t *testing.T) *bmsaiagentpb.Gb300Evidence {
				reportBytes, _ := proto.Marshal(baseReport)
				events := []cel.CosTlv{
					{EventType: cel.ImageRefType, EventContent: []byte("gcr.io/example/pcc@sha256:deadbeef")},
					{EventType: cel.GPUDeviceAttestationBindingType, EventContent: reportBytes},
					{EventType: cel.LaunchSeparatorType},
				}
				dtpmRaw, pcr19 := encodeDTPMLaunchLog(t, crypto.SHA384, false, events)
				ev := buildValidEvidence(t, challenge, crypto.SHA384, baseReport)
				ev.TpmQuote.CelLaunchEventLog = dtpmRaw
				ev.TpmQuote.Quotes[0].PcrValues[launchPCR] = pcr19
				return ev
			},
			opts:    AnchorOptions{DebugMode: false},
			wantErr: "want host event type 82",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev := tc.mutate(t)
			if _, err := AnchorStage1GPUReport(ev, challenge, tc.opts); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("AnchorStage1GPUReport() err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestAnchorStage1GPUReport_DebugContainerSwapSkipsOnlyReplay(t *testing.T) {
	challenge := []byte("0123456789abcdef")
	wantReport := buildTestFourGPUReport(t)
	reportBytes, err := proto.Marshal(wantReport)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}
	events := []cel.CosTlv{
		{EventType: cel.ImageRefType, EventContent: []byte("gcr.io/example/pcc@sha256:deadbeef")},
		{EventType: cel.GPUDeviceAttestationBindingType, EventContent: reportBytes},
		{EventType: cel.LaunchSeparatorType},
	}
	// Simulate container restart on debug image: agent log was cleared so dTPM
	// log no longer starts with host record 82, and hardware registers hold
	// values from prior container launch (so replay would not match).
	pscRaw, _ := encodePSCLaunchLog(t, events)
	dtpmRaw, _ := encodeDTPMLaunchLog(t, crypto.SHA384, false, events)
	digest := sha256.Sum256(challenge)
	cmwNonce := make([]byte, cmwNonceLen)
	copy(cmwNonce, digest[:])
	staleReg := bytes.Repeat([]byte{0x42}, sha512.Size384)

	ev := &bmsaiagentpb.Gb300Evidence{
		BmsaiEvidence: &bmsaiagentpb.BmsaiEvidence{
			BmCmwToken:        buildTestCMW(cmwNonce, cmwNonce, staleReg),
			CelLaunchEventLog: pscRaw,
		},
		TpmQuote: &attestationpb.TpmQuote{
			Quotes: []*attestationpb.TpmQuote_SignedQuote{
				{
					HashAlgorithm: tpmAlgSHA384,
					TpmsAttest:    buildTPMSAttest(t, digest[:]),
					PcrValues:     map[uint32][]byte{launchPCR: staleReg},
				},
			},
			CelLaunchEventLog: dtpmRaw,
		},
	}

	// Debug mode: replay is skipped, but R1 is still extracted and validated.
	got, err := AnchorStage1GPUReport(ev, challenge, AnchorOptions{DebugMode: true})
	if err != nil {
		t.Fatalf("AnchorStage1GPUReport(DebugMode=true) = %v, want nil", err)
	}
	if !proto.Equal(got, wantReport) {
		t.Errorf("extracted report does not match expected Stage 1 report")
	}

	// Hardened mode must still fail on the exact same evidence.
	if _, err := AnchorStage1GPUReport(ev, challenge, AnchorOptions{DebugMode: false}); err == nil {
		t.Errorf("AnchorStage1GPUReport(DebugMode=false) = nil, want error")
	}
}

func TestParseCMWClaims_MalformedInputs(t *testing.T) {
	valid := buildTestCMW(bytes.Repeat([]byte{1}, cmwNonceLen), bytes.Repeat([]byte{2}, cmwNonceLen), bytes.Repeat([]byte{3}, cmwTEMDigestLen))
	tests := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"trailing bytes", append(append([]byte(nil), valid...), 0x00)},
		{"self-described tag 55799", cborTag(tagSelfDescribed, valid)},
		{"indefinite-length map", cborTag(tagCCATokenCMW, []byte{0xbf, 0xff})},
		{"duplicate map keys", cborTag(tagCCATokenCMW, cborMap(
			cborKV{k: cmwPlatformLabel, v: cborBstr([]byte{1})},
			cborKV{k: cmwPlatformLabel, v: cborBstr([]byte{2})},
		))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseCMWClaims(tc.raw); err == nil {
				t.Errorf("parseCMWClaims(%s) = nil, want error", tc.name)
			}
		})
	}
}
