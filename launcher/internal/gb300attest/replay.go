package gb300attest

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	attestationpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/attestation"
	bmsaiagentpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/bmsaiagent"
	gecel "github.com/google/go-eventlog/cel"
	"github.com/google/go-tpm-tools/cel"
	"github.com/google/go-tpm/legacy/tpm2"
	"google.golang.org/protobuf/proto"
)

const (
	expectedGPUCount  = 4
	minChallengeLen   = 8
	maxChallengeLen   = 32
	launchPCR         = 19
	eventTEMSlotIndex = 2
	hostEventType     = uint8(82) // Host record (e.g. CPU-PIID) at dTPM record 0.
	tpmAlgSHA256      = 0x000B
	tpmAlgSHA384      = 0x000C
)

// AnchorOptions configures Stage 1 evidence anchoring.
type AnchorOptions struct {
	// DebugMode must be populated strictly from the kernel command line (for
	// example, !launchSpec.Hardened), never inferred from event logs. On debug
	// images where a container restart resets agent logs (causing the dTPM log
	// to no longer begin with the host record), only the hardware register
	// replay is skipped while Stage 1 GPU report extraction still runs.
	DebugMode bool
}

// AnchorStage1GPUReport validates the freshness of ev against challenge,
// replays the PSC (rem1) and dTPM (PCR 19) launch logs against their hardware
// register values, and extracts the Stage 1 4-GPU SPDM attestation report (R1)
// recorded before LaunchSeparatorType.
func AnchorStage1GPUReport(ev *bmsaiagentpb.Gb300Evidence, challenge []byte, opts AnchorOptions) (*attestationpb.NvidiaAttestationReport, error) {
	if ev == nil {
		return nil, errors.New("nil GB300 evidence")
	}
	if len(challenge) < minChallengeLen || len(challenge) > maxChallengeLen {
		return nil, fmt.Errorf("challenge length %d out of range [%d, %d]", len(challenge), minChallengeLen, maxChallengeLen)
	}

	wantDigest := sha256.Sum256(challenge)
	wantCMWNonce := make([]byte, cmwNonceLen)
	copy(wantCMWNonce, wantDigest[:])

	claims, err := parseCMWClaims(ev.GetBmsaiEvidence().GetBmCmwToken())
	if err != nil {
		return nil, fmt.Errorf("parsing Grace CMW token: %w", err)
	}
	if subtle.ConstantTimeCompare(claims.platformNonce, wantCMWNonce) != 1 {
		return nil, errors.New("platform CMW nonce mismatch")
	}
	if subtle.ConstantTimeCompare(claims.tenantNonce, wantCMWNonce) != 1 {
		return nil, errors.New("tenant CMW nonce mismatch")
	}

	pcr19, pcrHash, err := extractDTPMPCR19(ev.GetTpmQuote(), wantDigest[:])
	if err != nil {
		return nil, fmt.Errorf("validating dTPM quote: %w", err)
	}

	pscLog, err := decodeLaunchLog(ev.GetBmsaiEvidence().GetCelLaunchEventLog(), "PSC")
	if err != nil {
		return nil, err
	}
	dtpmLog, err := decodeLaunchLog(ev.GetTpmQuote().GetCelLaunchEventLog(), "dTPM")
	if err != nil {
		return nil, err
	}

	dtpmRecords := dtpmLog.Records()
	skipReplay := opts.DebugMode && (len(dtpmRecords) == 0 || dtpmRecords[0].Content.Type != hostEventType)

	pscR1, err := verifyLaunchLog(pscLog.Records(), launchLogSpec{
		name:      "rem1",
		indexType: gecel.CCMRType,
		index:     eventTEMSlotIndex,
		hashAlg:   crypto.SHA384,
		initByte:  0x00,
		wantReg:   claims.rem1,
	}, skipReplay)
	if err != nil {
		return nil, fmt.Errorf("verifying PSC launch log: %w", err)
	}

	dtpmR1, err := verifyLaunchLog(dtpmRecords, launchLogSpec{
		name:              fmt.Sprintf("PCR %d", launchPCR),
		indexType:         gecel.PCRType,
		index:             launchPCR,
		hashAlg:           pcrHash,
		initByte:          0xFF,
		wantReg:           pcr19,
		expectHostRecord0: true,
	}, skipReplay)
	if err != nil {
		return nil, fmt.Errorf("verifying dTPM launch log: %w", err)
	}

	if !bytes.Equal(pscR1, dtpmR1) {
		return nil, errors.New("stage 1 GPU report differs between PSC and dTPM launch logs")
	}

	report := &attestationpb.NvidiaAttestationReport{}
	if err := proto.Unmarshal(pscR1, report); err != nil {
		return nil, fmt.Errorf("unmarshaling stage 1 NvidiaAttestationReport: %w", err)
	}
	if err := validateFourGPUReport(report, "stage 1"); err != nil {
		return nil, err
	}
	return report, nil
}

func decodeLaunchLog(raw []byte, name string) (gecel.CEL, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty %s launch event log", name)
	}
	log, err := gecel.DecodeToCEL(bytes.NewBuffer(raw))
	if err != nil {
		return nil, fmt.Errorf("decoding %s launch event log: %w", name, err)
	}
	return log, nil
}

func extractDTPMPCR19(q *attestationpb.TpmQuote, wantExtraData []byte) ([]byte, crypto.Hash, error) {
	if q == nil {
		return nil, 0, errors.New("missing tpm_quote")
	}
	quotes := q.GetQuotes()
	if len(quotes) != 1 {
		return nil, 0, fmt.Errorf("found %d dTPM quotes, want 1", len(quotes))
	}
	sq := quotes[0]

	var pcrHash crypto.Hash
	switch sq.GetHashAlgorithm() {
	case tpmAlgSHA256:
		pcrHash = crypto.SHA256
	case tpmAlgSHA384:
		pcrHash = crypto.SHA384
	default:
		return nil, 0, fmt.Errorf("unsupported dTPM PCR bank hash algorithm %#04x", sq.GetHashAlgorithm())
	}

	attestData, err := tpm2.DecodeAttestationData(sq.GetTpmsAttest())
	if err != nil {
		return nil, 0, fmt.Errorf("decoding TPMS_ATTEST: %w", err)
	}
	if subtle.ConstantTimeCompare(attestData.ExtraData, wantExtraData) != 1 {
		return nil, 0, errors.New("dTPM quote nonce (extraData) mismatch")
	}

	pcr19, ok := sq.GetPcrValues()[launchPCR]
	if !ok {
		return nil, 0, fmt.Errorf("dTPM quote missing PCR %d", launchPCR)
	}
	if len(pcr19) != pcrHash.Size() {
		return nil, 0, fmt.Errorf("dTPM PCR %d has %d bytes, want %d", launchPCR, len(pcr19), pcrHash.Size())
	}
	return pcr19, pcrHash, nil
}

type launchLogSpec struct {
	name              string
	indexType         gecel.MRType
	index             uint8
	hashAlg           crypto.Hash
	initByte          byte
	wantReg           []byte
	expectHostRecord0 bool
}

func verifyLaunchLog(records []gecel.Record, spec launchLogSpec, skipReplay bool) ([]byte, error) {
	if len(records) == 0 {
		return nil, errors.New("launch log has no records")
	}
	reg := bytes.Repeat([]byte{spec.initByte}, spec.hashAlg.Size())
	var (
		seenSeparator bool
		gpuReport     []byte
		gpuCount      int
	)
	for i, r := range records {
		if r.IndexType != spec.indexType || r.Index != spec.index {
			return nil, fmt.Errorf("record %d targets register type %d index %d, want type %d index %d", i, r.IndexType, r.Index, spec.indexType, spec.index)
		}
		digest, ok := r.Digests[spec.hashAlg]
		if !ok || len(digest) != spec.hashAlg.Size() {
			return nil, fmt.Errorf("record %d missing valid %s digest", i, spec.hashAlg)
		}
		if !skipReplay {
			h := spec.hashAlg.New()
			h.Write(reg)
			h.Write(digest)
			reg = h.Sum(nil)
		}

		if spec.expectHostRecord0 {
			if r.Content.Type == hostEventType {
				if i != 0 {
					return nil, fmt.Errorf("unexpected host event at record %d", i)
				}
				if err := verifyRawTLVDigests(r.Content, r.Digests); err != nil {
					return nil, fmt.Errorf("host record 0 digest verification failed: %w", err)
				}
				continue
			}
			if i == 0 && !skipReplay {
				return nil, fmt.Errorf("record 0 has content type %d, want host event type %d", r.Content.Type, hostEventType)
			}
		}

		cosTlv, err := cel.ParseToCosTlv(r.Content)
		if err != nil {
			return nil, fmt.Errorf("record %d is not a valid COS TLV: %w", i, err)
		}
		if err := gecel.VerifyDigests(cosTlv, r.Digests); err != nil {
			return nil, fmt.Errorf("record %d digest verification failed: %w", i, err)
		}

		switch cosTlv.EventType {
		case cel.LaunchSeparatorType:
			if seenSeparator {
				return nil, fmt.Errorf("duplicate LaunchSeparatorType at record %d", i)
			}
			seenSeparator = true
		case cel.GPUDeviceAttestationBindingType:
			if seenSeparator {
				return nil, fmt.Errorf("gpu attestation event at record %d appears after LaunchSeparatorType", i)
			}
			gpuCount++
			gpuReport = cosTlv.EventContent
		}
	}

	if !skipReplay && !bytes.Equal(reg, spec.wantReg) {
		return nil, fmt.Errorf("replayed %s (%x) does not match register (%x)", spec.name, reg, spec.wantReg)
	}
	if !seenSeparator {
		return nil, errors.New("missing LaunchSeparatorType")
	}
	if gpuCount != 1 {
		return nil, fmt.Errorf("found %d stage 1 GPU attestation events before LaunchSeparatorType, want 1", gpuCount)
	}
	return gpuReport, nil
}

func verifyRawTLVDigests(content gecel.TLV, digests map[crypto.Hash][]byte) error {
	raw, err := content.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshaling TLV: %w", err)
	}
	if len(digests) == 0 {
		return errors.New("record has no digests")
	}
	for alg, want := range digests {
		if !alg.Available() {
			return fmt.Errorf("hash algorithm %v unavailable", alg)
		}
		h := alg.New()
		h.Write(raw)
		if !bytes.Equal(h.Sum(nil), want) {
			return fmt.Errorf("%s digest mismatch", alg)
		}
	}
	return nil
}

func validateFourGPUReport(report *attestationpb.NvidiaAttestationReport, label string) error {
	if report == nil {
		return fmt.Errorf("%s GPU report is nil", label)
	}
	mpt := report.GetMpt()
	if mpt == nil {
		return fmt.Errorf("%s GPU report is not MPT", label)
	}
	quotes := mpt.GetGpuQuotes()
	if len(quotes) != expectedGPUCount {
		return fmt.Errorf("%s GPU report has %d GPUs, want %d", label, len(quotes), expectedGPUCount)
	}
	seen := make(map[string]struct{}, expectedGPUCount)
	for i, q := range quotes {
		uuid := q.GetUuid()
		if uuid == "" {
			return fmt.Errorf("%s GPU[%d] has empty UUID", label, i)
		}
		if _, dup := seen[uuid]; dup {
			return fmt.Errorf("%s GPU report has duplicate UUID %q", label, uuid)
		}
		seen[uuid] = struct{}{}
		if len(q.GetAttestationReport()) == 0 {
			return fmt.Errorf("%s GPU %q has empty attestation report", label, uuid)
		}
		if len(q.GetAttestationCertificateChain()) == 0 {
			return fmt.Errorf("%s GPU %q has empty certificate chain", label, uuid)
		}
	}
	return nil
}
