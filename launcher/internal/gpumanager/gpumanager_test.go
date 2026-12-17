package gpumanager

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	gpumanagerpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/gpumanager"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const nonFatalReadyMsg = "gpu-manager is ready with non-fatal errors"

// logRecord is one call to testLogger.
type logRecord struct {
	At    time.Time
	Level string
	Msg   string
	Args  []any
}

func info(msg string, args ...any) logRecord {
	return logRecord{Level: "INFO", Msg: msg, Args: args}
}

func warn(msg string, args ...any) logRecord {
	return logRecord{Level: "WARN", Msg: msg, Args: args}
}

// testLogger records every log call. The zero value is ready to use.
type testLogger struct {
	records []logRecord
}

// newTestLogger returns a testLogger that fails t at cleanup if any log
// argument is not a string.
func newTestLogger(t *testing.T) *testLogger {
	t.Helper()
	l := &testLogger{}
	t.Cleanup(func() { l.checkArgs(t) })
	return l
}

func (l *testLogger) Info(msg string, args ...any) { l.log("INFO", msg, args) }
func (l *testLogger) Warn(msg string, args ...any) { l.log("WARN", msg, args) }

func (l *testLogger) log(level, msg string, args []any) {
	l.records = append(l.records, logRecord{At: time.Now(), Level: level, Msg: msg, Args: args})
}

// logged reports whether a record with the given level and message exists.
func (l *testLogger) logged(level, msg string) bool {
	for _, r := range l.records {
		if r.Level == level && r.Msg == msg {
			return true
		}
	}
	return false
}

// checkArgs fails t if any record has a key or a value that is not a string.
// The launcher encodes log arguments as JSON. An error encodes as {} and a
// time.Duration as nanoseconds.
func (l *testLogger) checkArgs(t *testing.T) {
	t.Helper()
	for _, r := range l.records {
		if len(r.Args)%2 != 0 {
			t.Errorf("%s(%q) got %d args, want key-value pairs", r.Level, r.Msg, len(r.Args))
		}
		for i := 0; i+1 < len(r.Args); i += 2 {
			key, ok := r.Args[i].(string)
			if !ok {
				t.Errorf("%s(%q) arg %d is a key of type %T, want string", r.Level, r.Msg, i, r.Args[i])
			}
			if _, ok := r.Args[i+1].(string); !ok {
				t.Errorf("%s(%q) value for %q has type %T, want string", r.Level, r.Msg, key, r.Args[i+1])
			}
		}
	}
}

// step is one scripted GetHealthz result.
type step struct {
	resp *gpumanagerpb.GetHealthzResponse
	err  error
}

// scripted returns a healthzFunc that returns each step in turn and repeats
// the last one, plus a pointer to the number of calls made.
func scripted(steps ...step) (healthzFunc, *int) {
	calls := 0
	return func(context.Context) (*gpumanagerpb.GetHealthzResponse, error) {
		s := steps[min(calls, len(steps)-1)]
		calls++
		return s.resp, s.err
	}, &calls
}

func healthStep(s gpumanagerpb.HealthState, msg string) step {
	return step{resp: &gpumanagerpb.GetHealthzResponse{HealthState: s, ErrorMessage: msg}}
}

func TestWaitForReady(t *testing.T) {
	unavailable := step{err: errors.New("connection refused")}
	testCases := []struct {
		name       string
		steps      []step
		wantErr    string
		wantErrIs  error
		wantCalls  int
		wantWarned bool
	}{
		{
			name:      "ready immediately",
			steps:     []step{healthStep(gpumanagerpb.HealthState_HEALTH_STATE_READY, "")},
			wantCalls: 1,
		},
		{
			name: "socket not up, then pending, then ready",
			steps: []step{
				unavailable,
				unavailable,
				healthStep(gpumanagerpb.HealthState_HEALTH_STATE_PENDING, ""),
				healthStep(gpumanagerpb.HealthState_HEALTH_STATE_READY, ""),
			},
			wantCalls: 4,
		},
		{
			name:       "ready with non-fatal errors",
			steps:      []step{healthStep(gpumanagerpb.HealthState_HEALTH_STATE_READY, "ECC errors on GPU 2")},
			wantCalls:  1,
			wantWarned: true,
		},
		{
			name: "bmsai failed",
			steps: []step{
				healthStep(gpumanagerpb.HealthState_HEALTH_STATE_PENDING, ""),
				healthStep(gpumanagerpb.HealthState_HEALTH_STATE_BMSAI_FAILED, "PRC knob 0x8 is 0"),
			},
			wantErr:   "PRC knob 0x8 is 0",
			wantCalls: 2,
		},
		{
			name:      "pending forever times out",
			steps:     []step{healthStep(gpumanagerpb.HealthState_HEALTH_STATE_PENDING, "")},
			wantErrIs: context.DeadlineExceeded,
		},
		{
			name:      "unavailable forever times out with last error",
			steps:     []step{unavailable},
			wantErr:   "connection refused",
			wantErrIs: context.DeadlineExceeded,
		},
		{
			name:      "unspecified is not final",
			steps:     []step{healthStep(gpumanagerpb.HealthState_HEALTH_STATE_UNSPECIFIED, "")},
			wantErrIs: context.DeadlineExceeded,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				healthz, calls := scripted(tc.steps...)
				logger := newTestLogger(t)
				err := waitForReady(t.Context(), healthz, 200*time.Millisecond, time.Millisecond, logger)
				if tc.wantErr == "" && tc.wantErrIs == nil {
					if err != nil {
						t.Errorf("waitForReady() = %v, want nil", err)
					}
				} else {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("waitForReady() = %v, want error containing %q", err, tc.wantErr)
					}
					if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
						t.Errorf("waitForReady() = %v, want error wrapping %v", err, tc.wantErrIs)
					}
				}
				if tc.wantCalls != 0 && *calls != tc.wantCalls {
					t.Errorf("waitForReady() called GetHealthz %d times, want %d", *calls, tc.wantCalls)
				}
				if got := logger.logged("WARN", nonFatalReadyMsg); got != tc.wantWarned {
					t.Errorf("waitForReady() warned %q = %v, want %v", nonFatalReadyMsg, got, tc.wantWarned)
				}
			})
		})
	}
}

type fakeServer struct {
	gpumanagerpb.UnimplementedGpuManagerServiceServer
}

func (fakeServer) GetHealthz(context.Context, *gpumanagerpb.GetHealthzRequest) (*gpumanagerpb.GetHealthzResponse, error) {
	return &gpumanagerpb.GetHealthzResponse{HealthState: gpumanagerpb.HealthState_HEALTH_STATE_READY}, nil
}

// TestWaitForReadyOverSocket starts gpu-manager's socket after the launcher
// starts waiting, as happens at boot.
func TestWaitForReadyOverSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "gpu-manager.sock")
	gs := grpc.NewServer()
	gpumanagerpb.RegisterGpuManagerServiceServer(gs, fakeServer{})
	t.Cleanup(gs.Stop)

	done := make(chan struct{})
	t.Cleanup(func() { <-done }) // Runs before gs.Stop (cleanups are LIFO).
	go func() {
		defer close(done)
		time.Sleep(50 * time.Millisecond)
		lis, err := net.Listen("unix", sock)
		if err != nil {
			t.Errorf("net.Listen(%q) failed: %v", sock, err)
			return
		}
		go gs.Serve(lis)
	}()

	if err := WaitForReady(t.Context(), sock, 10*time.Second, 10*time.Millisecond, newTestLogger(t)); err != nil {
		t.Fatalf("WaitForReady() = %v, want nil", err)
	}
}

func TestWaitForReadyContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	healthz, _ := scripted(healthStep(gpumanagerpb.HealthState_HEALTH_STATE_PENDING, ""))
	if err := waitForReady(ctx, healthz, time.Minute, time.Millisecond, newTestLogger(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitForReady() with cancelled context = %v, want error wrapping %v", err, context.Canceled)
	}
}

// phase is a scripted GetHealthz result that applies from an offset on the
// fake clock until the next phase starts.
type phase struct {
	from time.Duration
	step
}

func from(d time.Duration, s step) phase { return phase{from: d, step: s} }

// timeline returns a healthzFunc that plays phases, ordered by from, against
// the clock. Call it inside the synctest bubble so that the clock is fake.
func timeline(phases ...phase) healthzFunc {
	start := time.Now()
	return func(context.Context) (*gpumanagerpb.GetHealthzResponse, error) {
		cur := phases[0]
		for _, p := range phases[1:] {
			if time.Since(start) >= p.from {
				cur = p
			}
		}
		return cur.resp, cur.err
	}
}

// always is a healthzFunc that returns s on every call.
func always(s step) healthzFunc {
	return func(context.Context) (*gpumanagerpb.GetHealthzResponse, error) {
		return s.resp, s.err
	}
}

// hanging is a healthzFunc for a server that accepts the call but never
// answers. Every call lasts until the per-call timeout.
func hanging(ctx context.Context) (*gpumanagerpb.GetHealthzResponse, error) {
	<-ctx.Done()
	return nil, status.FromContextError(ctx.Err()).Err()
}

func TestWaitForReadyLogs(t *testing.T) {
	const (
		failed    = "gpu-manager GetHealthz failed; retrying"
		waiting   = "still waiting for gpu-manager"
		changed   = "gpu-manager health state changed"
		refused   = "rpc error: code = Unavailable desc = connection refused"
		unspec    = "HEALTH_STATE_UNSPECIFIED"
		pendingSt = "HEALTH_STATE_PENDING"
		readySt   = "HEALTH_STATE_READY"
	)
	unavailable := step{err: status.Error(codes.Unavailable, "connection refused")}
	unspecified := healthStep(gpumanagerpb.HealthState_HEALTH_STATE_UNSPECIFIED, "")
	pending := healthStep(gpumanagerpb.HealthState_HEALTH_STATE_PENDING, "")
	ready := healthStep(gpumanagerpb.HealthState_HEALTH_STATE_READY, "")
	s := time.Second
	testCases := []struct {
		name     string
		phases   []phase
		wantErr  bool
		wantLogs []logRecord
	}{
		{
			name:   "connected after startup errors",
			phases: []phase{from(0, unavailable), from(3*s, ready)},
			wantLogs: []logRecord{
				info(failed, "code", "Unavailable", "error", refused, "elapsed", "0s"),
				info("connected to gpu-manager", "elapsed", "3s", "unavailable_for", "3s"),
				info(changed, "state", readySt, "elapsed", "3s"),
			},
		},
		{
			name:   "reconnected after losing connection",
			phases: []phase{from(0, pending), from(5*s, unavailable), from(8*s, ready)},
			wantLogs: []logRecord{
				info(changed, "state", pendingSt, "elapsed", "0s"),
				warn(failed, "code", "Unavailable", "error", refused, "elapsed", "5s"),
				info("reconnected to gpu-manager", "elapsed", "8s", "unavailable_for", "3s"),
				info(changed, "state", readySt, "elapsed", "8s"),
			},
		},
		{
			name:   "error heartbeat every minute",
			phases: []phase{from(0, unavailable), from(150*s, ready)},
			wantLogs: []logRecord{
				info(failed, "code", "Unavailable", "error", refused, "elapsed", "0s"),
				warn(waiting, "last_state", unspec, "code", "Unavailable", "error", refused, "elapsed", "1m0s", "unavailable_for", "1m0s"),
				warn(waiting, "last_state", unspec, "code", "Unavailable", "error", refused, "elapsed", "2m0s", "unavailable_for", "2m0s"),
				info("connected to gpu-manager", "elapsed", "2m30s", "unavailable_for", "2m30s"),
				info(changed, "state", readySt, "elapsed", "2m30s"),
			},
		},
		{
			name:   "pending heartbeat every minute",
			phases: []phase{from(0, pending), from(130*s, ready)},
			wantLogs: []logRecord{
				info(changed, "state", pendingSt, "elapsed", "0s"),
				info(waiting, "state", pendingSt, "elapsed", "1m0s"),
				info(waiting, "state", pendingSt, "elapsed", "2m0s"),
				info(changed, "state", readySt, "elapsed", "2m10s"),
			},
		},
		{
			name:   "unspecified first heartbeat is a minute after start",
			phases: []phase{from(0, unspecified), from(70*s, ready)},
			wantLogs: []logRecord{
				info(waiting, "state", unspec, "elapsed", "1m0s"),
				info(changed, "state", readySt, "elapsed", "1m10s"),
			},
		},
		{
			name:   "state change resets heartbeat",
			phases: []phase{from(0, unspecified), from(30*s, pending), from(100*s, ready)},
			wantLogs: []logRecord{
				info(changed, "state", pendingSt, "elapsed", "30s"),
				info(waiting, "state", pendingSt, "elapsed", "1m30s"),
				info(changed, "state", readySt, "elapsed", "1m40s"),
			},
		},
		{
			name:   "failure log resets heartbeat",
			phases: []phase{from(0, pending), from(50*s, unavailable), from(115*s, ready)},
			wantLogs: []logRecord{
				info(changed, "state", pendingSt, "elapsed", "0s"),
				warn(failed, "code", "Unavailable", "error", refused, "elapsed", "50s"),
				warn(waiting, "last_state", pendingSt, "code", "Unavailable", "error", refused, "elapsed", "1m50s", "unavailable_for", "1m0s"),
				info("reconnected to gpu-manager", "elapsed", "1m55s", "unavailable_for", "1m5s"),
				info(changed, "state", readySt, "elapsed", "1m55s"),
			},
		},
		{
			name:   "reconnect log resets heartbeat",
			phases: []phase{from(0, pending), from(50*s, unavailable), from(55*s, pending), from(120*s, ready)},
			wantLogs: []logRecord{
				info(changed, "state", pendingSt, "elapsed", "0s"),
				warn(failed, "code", "Unavailable", "error", refused, "elapsed", "50s"),
				info("reconnected to gpu-manager", "elapsed", "55s", "unavailable_for", "5s"),
				info(waiting, "state", pendingSt, "elapsed", "1m55s"),
				info(changed, "state", readySt, "elapsed", "2m0s"),
			},
		},
		{
			name:    "bmsai failed after startup errors",
			phases:  []phase{from(0, unavailable), from(2*s, healthStep(gpumanagerpb.HealthState_HEALTH_STATE_BMSAI_FAILED, "PRC knob 0x8 is 0"))},
			wantErr: true,
			wantLogs: []logRecord{
				info(failed, "code", "Unavailable", "error", refused, "elapsed", "0s"),
				info("connected to gpu-manager", "elapsed", "2s", "unavailable_for", "2s"),
				info(changed, "state", "HEALTH_STATE_BMSAI_FAILED", "elapsed", "2s"),
			},
		},
		{
			name:   "ready with non-fatal errors",
			phases: []phase{from(0, healthStep(gpumanagerpb.HealthState_HEALTH_STATE_READY, "ECC errors on GPU 2"))},
			wantLogs: []logRecord{
				info(changed, "state", readySt, "elapsed", "0s"),
				warn(nonFatalReadyMsg, "error_message", "ECC errors on GPU 2"),
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				logger := newTestLogger(t)
				err := waitForReady(t.Context(), timeline(tc.phases...), 10*time.Minute, time.Second, logger)
				if gotErr := err != nil; gotErr != tc.wantErr {
					t.Errorf("waitForReady() = %v, want error = %v", err, tc.wantErr)
				}
				if diff := cmp.Diff(tc.wantLogs, logger.records, cmpopts.IgnoreFields(logRecord{}, "At")); diff != "" {
					t.Errorf("waitForReady() logs mismatch (-want +got):\n%s", diff)
				}
			})
		})
	}
}

// TestWaitForReadyDoesNotLogRetryAtTimeout checks that a call cut off by the
// end of the wait is not logged as a failure that the wait retries.
func TestWaitForReadyDoesNotLogRetryAtTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logger := newTestLogger(t)
		err := waitForReady(t.Context(), hanging, rpcTimeout/2, time.Second, logger)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("waitForReady() = %v, want error wrapping %v", err, context.DeadlineExceeded)
		}
		if len(logger.records) != 0 {
			t.Errorf("waitForReady() logged %v, want no logs", logger.records)
		}
	})
}

// TestWaitForReadyLogsProgress checks that a wait that never finishes never
// goes quiet for much longer than progressLogInterval.
func TestWaitForReadyLogsProgress(t *testing.T) {
	testCases := []struct {
		name    string
		healthz healthzFunc
		maxGap  time.Duration
	}{
		{
			name:    "pending",
			healthz: always(healthStep(gpumanagerpb.HealthState_HEALTH_STATE_PENDING, "")),
			maxGap:  61 * time.Second,
		},
		{
			name:    "unavailable",
			healthz: always(step{err: status.Error(codes.Unavailable, "connection refused")}),
			maxGap:  61 * time.Second,
		},
		{
			// Each poll takes rpcTimeout plus the poll interval.
			name:    "server hangs",
			healthz: hanging,
			maxGap:  71 * time.Second,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				logger := newTestLogger(t)
				start := time.Now()
				err := waitForReady(t.Context(), tc.healthz, 10*time.Minute, time.Second, logger)
				end := time.Now()
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("waitForReady() = %v, want error wrapping %v", err, context.DeadlineExceeded)
				}
				prev := start
				for _, r := range logger.records {
					if gap := r.At.Sub(prev); gap > tc.maxGap {
						t.Errorf("%s(%q) at %v came %v after the previous log, want at most %v", r.Level, r.Msg, r.At.Sub(start), gap, tc.maxGap)
					}
					prev = r.At
				}
				if gap := end.Sub(prev); gap > tc.maxGap {
					t.Errorf("waitForReady() returned %v after the last log, want at most %v", gap, tc.maxGap)
				}
			})
		})
	}
}
