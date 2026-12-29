// Package gb300attest implements deferred GPU attestation checks for GB300
// multi-node Confidential Computing hosts.
package gb300attest

import (
	"errors"
	"fmt"
	"math"
)

const (
	tagCCATokenCMW       uint64 = 907
	tagCOSESign1         uint64 = 18
	tagSelfDescribed     uint64 = 55799
	coapCFEATCWTCOSE     int64  = 263
	cmwPlatformLabel     int64  = 44234
	cmwTenantLabel       int64  = 44241
	claimNonce           int64  = 10
	claimExtMeasurements int64  = 44239
	cmwNonceLen                 = 64
	cmwTEMDigestLen             = 48
	cmwTEMSlotCount             = 4
	cmwREM1SlotIndex            = 1 // Tenant claim 44239[1] (rem1:sha384).
	maxCMWTokenSize             = 32 * 1024
	maxCBORDepth                = 32
	maxCBORElements             = 1024
)

const (
	cborMajorUint   byte = 0
	cborMajorNint   byte = 1
	cborMajorBstr   byte = 2
	cborMajorTstr   byte = 3
	cborMajorArray  byte = 4
	cborMajorMap    byte = 5
	cborMajorTag    byte = 6
	cborMajorSimple byte = 7
)

type cmwClaims struct {
	platformNonce []byte // 64-byte nonce from platform lane (44234), claim 10.
	tenantNonce   []byte // 64-byte nonce from tenant lane (44241), claim 10.
	rem1          []byte // 48-byte SHA-384 digest from tenant claim 44239[1].
}

// parseCMWClaims parses a raw GB300 Tag 907 CMW token using a strict
// definite-length CBOR decoder and extracts the platform nonce, tenant nonce,
// and TEM slot 1 (rem1) digest.
func parseCMWClaims(raw []byte) (*cmwClaims, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty CMW token")
	}
	if len(raw) > maxCMWTokenSize {
		return nil, fmt.Errorf("cmw token size %d exceeds maximum %d", len(raw), maxCMWTokenSize)
	}

	tagNum, body, err := decodeExactTag(raw)
	if err != nil {
		return nil, fmt.Errorf("decoding outer CMW tag: %w", err)
	}
	if tagNum != tagCCATokenCMW {
		return nil, fmt.Errorf("outer CBOR tag %d, want %d", tagNum, tagCCATokenCMW)
	}

	lanes, err := decodeExactIntMap(body)
	if err != nil {
		return nil, fmt.Errorf("decoding CMW lane map: %w", err)
	}

	_, platNonce, err := decodeLaneClaims(lanes, cmwPlatformLabel)
	if err != nil {
		return nil, fmt.Errorf("platform lane (%d): %w", cmwPlatformLabel, err)
	}
	tenantClaims, tenantNonce, err := decodeLaneClaims(lanes, cmwTenantLabel)
	if err != nil {
		return nil, fmt.Errorf("tenant lane (%d): %w", cmwTenantLabel, err)
	}

	extMeasRaw, ok := tenantClaims[claimExtMeasurements]
	if !ok {
		return nil, fmt.Errorf("tenant lane missing extensible measurements claim (%d)", claimExtMeasurements)
	}
	slots, err := decodeExactArray(extMeasRaw)
	if err != nil {
		return nil, fmt.Errorf("tenant extensible measurements: %w", err)
	}
	if len(slots) != cmwTEMSlotCount {
		return nil, fmt.Errorf("tenant extensible measurements has %d slots, want %d", len(slots), cmwTEMSlotCount)
	}
	rem1, err := decodeExactBstr(slots[cmwREM1SlotIndex])
	if err != nil || len(rem1) != cmwTEMDigestLen {
		return nil, fmt.Errorf("tenant TEM slot %d (rem1) invalid (len=%d, err=%v)", cmwREM1SlotIndex, len(rem1), err)
	}

	return &cmwClaims{
		platformNonce: append([]byte(nil), platNonce...),
		tenantNonce:   append([]byte(nil), tenantNonce...),
		rem1:          append([]byte(nil), rem1...),
	}, nil
}

func decodeLaneClaims(lanes map[int64][]byte, label int64) (map[int64][]byte, []byte, error) {
	raw, ok := lanes[label]
	if !ok {
		return nil, nil, errors.New("lane missing")
	}
	laneItems, err := decodeExactArray(raw)
	if err != nil || len(laneItems) != 2 {
		return nil, nil, fmt.Errorf("lane array invalid (len=%d, err=%v)", len(laneItems), err)
	}
	cf, err := decodeExactInt(laneItems[0])
	if err != nil || cf != coapCFEATCWTCOSE {
		return nil, nil, fmt.Errorf("lane content-format %d (err=%v), want %d", cf, err, coapCFEATCWTCOSE)
	}
	coseRaw, err := decodeExactBstr(laneItems[1])
	if err != nil || len(coseRaw) == 0 {
		return nil, nil, fmt.Errorf("lane body invalid: %v", err)
	}

	tagNum, coseBody, err := decodeExactTag(coseRaw)
	if err != nil || tagNum != tagCOSESign1 {
		return nil, nil, fmt.Errorf("expected COSE_Sign1 tag %d (got %d, err=%v)", tagCOSESign1, tagNum, err)
	}
	coseItems, err := decodeExactArray(coseBody)
	if err != nil || len(coseItems) != 4 {
		return nil, nil, fmt.Errorf("COSE_Sign1 array invalid (len=%d, err=%v)", len(coseItems), err)
	}
	payload, err := decodeExactBstr(coseItems[2])
	if err != nil || len(payload) == 0 {
		return nil, nil, fmt.Errorf("COSE_Sign1 payload invalid: %v", err)
	}
	claims, err := decodeExactIntMap(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("payload map: %w", err)
	}
	nonceRaw, ok := claims[claimNonce]
	if !ok {
		return nil, nil, fmt.Errorf("missing nonce claim (%d)", claimNonce)
	}
	nonce, err := decodeExactBstr(nonceRaw)
	if err != nil || len(nonce) != cmwNonceLen {
		return nil, nil, fmt.Errorf("nonce invalid (len=%d, err=%v)", len(nonce), err)
	}
	return claims, nonce, nil
}

// Strict definite-length CBOR primitives.

func cborHead(b []byte) (major byte, arg uint64, headLen int, err error) {
	if len(b) == 0 {
		return 0, 0, 0, errors.New("truncated CBOR item")
	}
	major = b[0] >> 5
	info := b[0] & 0x1f
	if info < 24 {
		return major, uint64(info), 1, nil
	}
	if info > 27 {
		return 0, 0, 0, fmt.Errorf("unsupported or indefinite-length CBOR additional info %d", info)
	}
	n := 1 << (info - 24)
	if len(b) < 1+n {
		return 0, 0, 0, errors.New("truncated CBOR argument")
	}
	for _, c := range b[1 : 1+n] {
		arg = (arg << 8) | uint64(c)
	}
	return major, arg, 1 + n, nil
}

func cborSkipItem(b []byte, depth int) (int, error) {
	if depth > maxCBORDepth {
		return 0, fmt.Errorf("cbor nesting exceeds %d levels", maxCBORDepth)
	}
	major, arg, n, err := cborHead(b)
	if err != nil {
		return 0, err
	}
	switch major {
	case cborMajorUint, cborMajorNint, cborMajorSimple:
		return n, nil
	case cborMajorBstr, cborMajorTstr:
		if arg > uint64(len(b)-n) {
			return 0, errors.New("truncated CBOR string")
		}
		return n + int(arg), nil
	case cborMajorTag:
		if arg == tagSelfDescribed {
			return 0, errors.New("self-described CBOR tag 55799 is not allowed")
		}
		m, err := cborSkipItem(b[n:], depth+1)
		if err != nil {
			return 0, err
		}
		return n + m, nil
	case cborMajorArray, cborMajorMap:
		mult := uint64(1)
		if major == cborMajorMap {
			mult = 2
		}
		if arg > maxCBORElements || arg > uint64(len(b)-n)/mult {
			return 0, fmt.Errorf("invalid CBOR container length %d", arg)
		}
		for range arg * mult {
			m, err := cborSkipItem(b[n:], depth+1)
			if err != nil {
				return 0, err
			}
			n += m
		}
		return n, nil
	default:
		return 0, fmt.Errorf("unknown CBOR major type %d", major)
	}
}

func decodeExactTag(b []byte) (uint64, []byte, error) {
	major, arg, headLen, err := cborHead(b)
	if err != nil {
		return 0, nil, err
	}
	if major != cborMajorTag {
		return 0, nil, fmt.Errorf("cbor major type %d, want tag (%d)", major, cborMajorTag)
	}
	if arg == tagSelfDescribed {
		return 0, nil, errors.New("self-described CBOR tag 55799 is not allowed")
	}
	innerLen, err := cborSkipItem(b[headLen:], 1)
	if err != nil {
		return 0, nil, err
	}
	if headLen+innerLen != len(b) {
		return 0, nil, fmt.Errorf("trailing bytes (%d) after CBOR tag", len(b)-headLen-innerLen)
	}
	return arg, b[headLen:], nil
}

func decodeExactInt(b []byte) (int64, error) {
	major, arg, headLen, err := cborHead(b)
	if err != nil {
		return 0, err
	}
	if headLen != len(b) {
		return 0, fmt.Errorf("trailing bytes (%d) after CBOR int", len(b)-headLen)
	}
	if arg > math.MaxInt64 {
		return 0, fmt.Errorf("cbor integer %d overflows int64", arg)
	}
	switch major {
	case cborMajorUint:
		return int64(arg), nil
	case cborMajorNint:
		return -1 - int64(arg), nil
	default:
		return 0, fmt.Errorf("cbor major type %d, want integer", major)
	}
}

func decodeExactBstr(b []byte) ([]byte, error) {
	major, arg, headLen, err := cborHead(b)
	if err != nil {
		return nil, err
	}
	if major != cborMajorBstr {
		return nil, fmt.Errorf("cbor major type %d, want bstr (%d)", major, cborMajorBstr)
	}
	if arg > uint64(len(b)-headLen) || headLen+int(arg) != len(b) {
		return nil, fmt.Errorf("cbor bstr length %d does not match buffer (%d)", arg, len(b)-headLen)
	}
	return b[headLen:], nil
}

func decodeExactArray(b []byte) ([][]byte, error) {
	major, count, offset, err := cborHead(b)
	if err != nil {
		return nil, err
	}
	if major != cborMajorArray {
		return nil, fmt.Errorf("cbor major type %d, want array (%d)", major, cborMajorArray)
	}
	if count > maxCBORElements || count > uint64(len(b)-offset) {
		return nil, fmt.Errorf("invalid CBOR array length %d", count)
	}
	items := make([][]byte, 0, count)
	for range count {
		m, err := cborSkipItem(b[offset:], 1)
		if err != nil {
			return nil, err
		}
		items = append(items, b[offset:offset+m])
		offset += m
	}
	if offset != len(b) {
		return nil, fmt.Errorf("trailing bytes (%d) after CBOR array", len(b)-offset)
	}
	return items, nil
}

func decodeExactIntMap(b []byte) (map[int64][]byte, error) {
	major, count, offset, err := cborHead(b)
	if err != nil {
		return nil, err
	}
	if major != cborMajorMap {
		return nil, fmt.Errorf("cbor major type %d, want map (%d)", major, cborMajorMap)
	}
	if count > maxCBORElements || count > uint64(len(b)-offset)/2 {
		return nil, fmt.Errorf("invalid CBOR map length %d", count)
	}
	out := make(map[int64][]byte, count)
	for range count {
		km, err := cborSkipItem(b[offset:], 1)
		if err != nil {
			return nil, err
		}
		k, err := decodeExactInt(b[offset : offset+km])
		if err != nil {
			return nil, fmt.Errorf("map key: %w", err)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate CBOR map key %d", k)
		}
		offset += km

		vm, err := cborSkipItem(b[offset:], 1)
		if err != nil {
			return nil, err
		}
		out[k] = b[offset : offset+vm]
		offset += vm
	}
	if offset != len(b) {
		return nil, fmt.Errorf("trailing bytes (%d) after CBOR map", len(b)-offset)
	}
	return out, nil
}
