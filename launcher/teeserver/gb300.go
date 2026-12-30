package teeserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"

	attestationpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/attestation"
	"github.com/google/go-tpm-tools/cel"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	gpuSetReadyStateEndpoint = "/v1/gpu:setReadyState"
	eventsEndpoint           = "/v1/events"
	maxSetReadyStateBodySize = 4 * 1024
	challengeSize            = 32

	// maxWorkloadEventBytes caps the decoded workload event payload accepted by
	// POST /v1/events. It reserves 10 bytes for the two 5-byte CEL and CosTlv
	// headers so the encoded event stays within the attestation agent's 64 KiB
	// workload event limit.
	maxWorkloadEventBytes      = 64*1024 - 10
	eventsJSONEnvelopeOverhead = 4 * 1024
)

// GB300Config carries explicit GB300 Confidential Computing dependencies for
// TeeServer. When nil (all non-GB300 VMs), GB300-only endpoints are not
// registered and return 404.
type GB300Config struct {
	// SetGPUReadyState calls gpu-manager's SetReadyState RPC to transition GPUs
	// to SRS = 1.
	SetGPUReadyState func(ctx context.Context) error
	// CollectStage2GPU collects a fresh GPU SPDM attestation report (R2) bound
	// to SHA-256(nonce).
	CollectStage2GPU func(nonce []byte) (*attestationpb.NvidiaAttestationReport, error)
	// VerifyStage2GPU asks bmsai-attestation-agent to replay Stage 1 launch logs
	// and verify that R2 matches the anchored Stage 1 report with zero delta.
	VerifyStage2GPU func(ctx context.Context, report *attestationpb.NvidiaAttestationReport, nonce []byte) error
}

type readyLatchState int

const (
	latchUnset readyLatchState = iota
	latchReady
	latchConflict
)

type gb300State struct {
	cfg               *GB300Config
	separatorMeasured atomic.Bool

	mu         sync.Mutex
	latch      readyLatchState
	latchError string
}

func newGB300State(cfg *GB300Config) *gb300State {
	if cfg == nil {
		return nil
	}
	return &gb300State{cfg: cfg}
}

func (s *gb300State) markSeparatorMeasured() {
	if s != nil {
		s.separatorMeasured.Store(true)
	}
}

func (s *gb300State) isConflicted() (bool, string) {
	if s == nil {
		return false, ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.latch == latchConflict {
		return true, s.latchError
	}
	return false, ""
}

func writeEmptyJSONOK(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("{}"))
}

// setGPUReadyState handles POST /v1/gpu:setReadyState on GB300 CC hosts.
func (a *attestHandler) setGPUReadyState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		a.logAndWriteHTTPError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}

	if err := validateEmptyJSONBody(r.Body, maxSetReadyStateBodySize); err != nil {
		a.logAndWriteHTTPError(w, http.StatusBadRequest, err)
		return
	}

	a.logger.Info(fmt.Sprintf("%s called", gpuSetReadyStateEndpoint))

	state := a.gb300
	state.mu.Lock()
	defer state.mu.Unlock()

	switch state.latch {
	case latchReady:
		writeEmptyJSONOK(w)
		return
	case latchConflict:
		a.logAndWriteHTTPError(w, http.StatusConflict, fmt.Errorf("gpu ready-state verification previously failed: %s", state.latchError))
		return
	}

	if !state.separatorMeasured.Load() {
		a.logAndWriteHTTPError(w, http.StatusPreconditionFailed, errors.New("launch separator has not been measured yet"))
		return
	}

	if state.cfg.SetGPUReadyState == nil || state.cfg.CollectStage2GPU == nil || state.cfg.VerifyStage2GPU == nil {
		a.logAndWriteHTTPError(w, http.StatusInternalServerError, errors.New("gb300 ready-state dependencies are not configured"))
		return
	}

	// Step 1: Ask gpu-manager to verify NVLink/NVLE readiness and set SRS = 1.
	if err := state.cfg.SetGPUReadyState(r.Context()); err != nil {
		a.logAndWriteHTTPError(w, mapSetReadyStateGRPCError(err), fmt.Errorf("gpu-manager SetReadyState failed: %w", err))
		return
	}

	// Step 2: Collect fresh Stage 2 GPU SPDM report (R2) with a new random nonce.
	r2Nonce := make([]byte, challengeSize)
	_, _ = rand.Read(r2Nonce)
	r2, err := state.cfg.CollectStage2GPU(r2Nonce)
	if err != nil {
		a.logAndWriteHTTPError(w, http.StatusServiceUnavailable, fmt.Errorf("collecting stage 2 GPU SPDM report: %w", err))
		return
	}

	// Step 3: Ask bmsai-attestation-agent to replay Stage 1 logs and compare R1 vs R2.
	if err := state.cfg.VerifyStage2GPU(r.Context(), r2, r2Nonce); err != nil {
		httpCode, latch := mapVerifyStage2GRPCError(err)
		if latch {
			state.latch = latchConflict
			state.latchError = err.Error()
		}
		a.logAndWriteHTTPError(w, httpCode, fmt.Errorf("verifying stage 2 GPU report: %w", err))
		return
	}

	state.latch = latchReady
	writeEmptyJSONOK(w)
}

func mapSetReadyStateGRPCError(err error) int {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return http.StatusServiceUnavailable
	}
	st, ok := status.FromError(err)
	if !ok {
		return http.StatusInternalServerError
	}
	switch st.Code() {
	case codes.FailedPrecondition:
		return http.StatusPreconditionFailed
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
		return http.StatusServiceUnavailable
	case codes.Unimplemented:
		return http.StatusNotImplemented
	default:
		// Includes codes.Aborted and codes.Internal.
		return http.StatusInternalServerError
	}
}

func mapVerifyStage2GRPCError(err error) (httpCode int, latchConflict bool) {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return http.StatusServiceUnavailable, false
	}
	st, ok := status.FromError(err)
	if !ok {
		return http.StatusInternalServerError, false
	}
	switch st.Code() {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
		return http.StatusServiceUnavailable, false
	case codes.FailedPrecondition, codes.DataLoss:
		return http.StatusConflict, true
	default:
		// Includes codes.InvalidArgument (caller error) and codes.Internal.
		return http.StatusInternalServerError, false
	}
}

func validateEmptyJSONBody(body io.Reader, maxBytes int64) error {
	if body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("reading request body: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return fmt.Errorf("request body exceeds %d bytes", maxBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var obj struct{}
	return decodeStrictJSON(trimmed, &obj)
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

type recordWorkloadEventRequest struct {
	Payload string `json:"payload"`
}

// recordWorkloadEvent handles POST /v1/events on GB300 CC hosts. It decodes a
// base64 workload payload and measures it as cel.WorkloadEventType (12) once
// LaunchSeparator has been measured and POST /v1/gpu:setReadyState has
// succeeded.
func (a *attestHandler) recordWorkloadEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		a.logAndWriteHTTPError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if r.Body == nil {
		a.logAndWriteHTTPError(w, http.StatusBadRequest, errors.New("request body is required"))
		return
	}

	maxBody := int64(base64.StdEncoding.EncodedLen(maxWorkloadEventBytes)) + eventsJSONEnvelopeOverhead
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		a.logAndWriteHTTPError(w, http.StatusBadRequest, fmt.Errorf("reading request body: %w", err))
		return
	}
	if int64(len(raw)) > maxBody {
		a.logAndWriteHTTPError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("request body exceeds maximum size of %d bytes", maxBody))
		return
	}

	var req recordWorkloadEventRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		a.logAndWriteHTTPError(w, http.StatusBadRequest, err)
		return
	}
	if req.Payload == "" {
		a.logAndWriteHTTPError(w, http.StatusBadRequest, errors.New("payload is required"))
		return
	}

	decoded, err := base64.StdEncoding.DecodeString(req.Payload)
	if err != nil {
		a.logAndWriteHTTPError(w, http.StatusBadRequest, fmt.Errorf("payload must be valid base64: %w", err))
		return
	}
	if len(decoded) == 0 {
		a.logAndWriteHTTPError(w, http.StatusBadRequest, errors.New("payload must not be empty"))
		return
	}
	if len(decoded) > maxWorkloadEventBytes {
		a.logAndWriteHTTPError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("decoded payload size %d exceeds maximum %d bytes", len(decoded), maxWorkloadEventBytes))
		return
	}

	a.logger.Info(fmt.Sprintf("%s called", eventsEndpoint))

	state := a.gb300

	state.mu.Lock()
	defer state.mu.Unlock()

	if !state.separatorMeasured.Load() {
		a.logAndWriteHTTPError(w, http.StatusPreconditionFailed, errors.New("launch separator has not been measured yet"))
		return
	}
	switch state.latch {
	case latchConflict:
		a.logAndWriteHTTPError(w, http.StatusConflict, fmt.Errorf("gpu ready-state verification previously failed: %s", state.latchError))
		return
	case latchUnset:
		a.logAndWriteHTTPError(w, http.StatusPreconditionFailed, errors.New("gpu ready state must succeed before recording workload events"))
		return
	}

	ev := cel.CosTlv{
		EventType:    cel.WorkloadEventType,
		EventContent: decoded,
	}
	if err := a.attestAgent.MeasureEvent(ev); err != nil {
		if st, ok := status.FromError(err); ok && st.Code() == codes.AlreadyExists {
			a.logAndWriteHTTPError(w, http.StatusTooManyRequests, fmt.Errorf("workload event already recorded: %w", err))
			return
		}
		a.logAndWriteHTTPError(w, http.StatusInternalServerError, fmt.Errorf("measuring workload event: %w", err))
		return
	}

	writeEmptyJSONOK(w)
}
