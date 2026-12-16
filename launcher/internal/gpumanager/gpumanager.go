// Package gpumanager waits for the GB300 gpu-manager sidecar to finish
// preparing the GPUs before the launcher touches them.
package gpumanager

import (
	"context"
	"fmt"
	"time"

	gpumanagerpb "github.com/GoogleCloudPlatform/confidential-space/server/proto/gen/gpumanager"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const (
	// DefaultSocketPath is where gpu-manager serves GpuManagerService.
	DefaultSocketPath = "/run/gpu-manager/gpu-manager.sock"
	// DefaultTimeout bounds how long the launcher waits for a final state.
	// GPU setup unloads the driver, switches BMSAI mode, resets the GPUs and
	// reloads the driver, which takes a few minutes.
	DefaultTimeout = 20 * time.Minute
	// DefaultPollInterval is how often GetHealthz is called.
	DefaultPollInterval = 5 * time.Second

	rpcTimeout = 10 * time.Second
	// progressLogInterval is how long the wait stays quiet before the next
	// completed poll logs progress.
	progressLogInterval = 60 * time.Second
)

// Logger is the subset of the launcher logger used here.
type Logger interface {
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
}

// healthzFunc returns the current gpu-manager health.
type healthzFunc func(ctx context.Context) (*gpumanagerpb.GetHealthzResponse, error)

// WaitForReady polls gpu-manager over socketPath until it reports a final
// state. It returns nil for HEALTH_STATE_READY and an error for
// HEALTH_STATE_BMSAI_FAILED, or if no final state arrives before timeout. It
// fails closed: the GPUs must not be used unless this returns nil.
//
// The socket may not exist yet when this is called, since gpu-manager starts
// in parallel with the launcher; connection errors are retried until timeout.
func WaitForReady(ctx context.Context, socketPath string, timeout, pollInterval time.Duration, logger Logger) error {
	conn, err := grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("failed to create gpu-manager client for %s: %w", socketPath, err)
	}
	defer conn.Close()
	client := gpumanagerpb.NewGpuManagerServiceClient(conn)
	healthz := func(ctx context.Context) (*gpumanagerpb.GetHealthzResponse, error) {
		return client.GetHealthz(ctx, &gpumanagerpb.GetHealthzRequest{})
	}
	return waitForReady(ctx, healthz, timeout, pollInterval, logger)
}

func waitForReady(ctx context.Context, healthz healthzFunc, timeout, pollInterval time.Duration, logger Logger) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Log arguments are all strings. The launcher logger encodes them with
	// encoding/json. That package writes an error as {} and a time.Duration
	// as a number of nanoseconds.
	start := time.Now()
	lastLog := start // When the last log line was written.
	var (
		lastErr  error
		seenOK   bool      // Whether any GetHealthz call has succeeded.
		errSince time.Time // Start of the current run of failures, or zero.
	)
	lastState := gpumanagerpb.HealthState_HEALTH_STATE_UNSPECIFIED
	for {
		rpcCtx, rpcCancel := context.WithTimeout(ctx, rpcTimeout)
		resp, err := healthz(rpcCtx)
		rpcCancel()
		lastErr = err
		now := time.Now()
		elapsed := now.Sub(start).Round(time.Second).String()
		if err != nil {
			code := status.Code(err).String()
			switch {
			case ctx.Err() != nil:
				// The wait is over. The error returned below reports err.
			case errSince.IsZero():
				errSince = now
				// A failure before the first success is expected while
				// gpu-manager starts. A failure after it is not.
				log := logger.Info
				if seenOK {
					log = logger.Warn
				}
				log("gpu-manager GetHealthz failed; retrying", "code", code, "error", err.Error(), "elapsed", elapsed)
				lastLog = time.Now()
			case now.Sub(lastLog) >= progressLogInterval:
				logger.Warn("still waiting for gpu-manager", "last_state", lastState.String(), "code", code, "error", err.Error(), "elapsed", elapsed, "unavailable_for", now.Sub(errSince).Round(time.Second).String())
				lastLog = time.Now()
			}
		} else {
			if !errSince.IsZero() {
				msg := "connected to gpu-manager"
				if seenOK {
					msg = "reconnected to gpu-manager"
				}
				logger.Info(msg, "elapsed", elapsed, "unavailable_for", now.Sub(errSince).Round(time.Second).String())
				lastLog = time.Now()
				errSince = time.Time{}
			}
			seenOK = true
			state := resp.GetHealthState()
			if state != lastState {
				logger.Info("gpu-manager health state changed", "state", state.String(), "elapsed", elapsed)
				lastLog = time.Now()
				lastState = state
			}
			switch state {
			case gpumanagerpb.HealthState_HEALTH_STATE_READY:
				if msg := resp.GetErrorMessage(); msg != "" {
					// Non-fatal: BMSAI is enabled, but a diagnostic failed.
					logger.Warn("gpu-manager is ready with non-fatal errors", "error_message", msg)
				}
				return nil
			case gpumanagerpb.HealthState_HEALTH_STATE_BMSAI_FAILED:
				return fmt.Errorf("gpu-manager failed to enable BMSAI on the GPUs: %q", resp.GetErrorMessage())
			}
			// PENDING (or UNSPECIFIED from a misbehaving server): keep polling.
			if ctx.Err() == nil && now.Sub(lastLog) >= progressLogInterval {
				logger.Info("still waiting for gpu-manager", "state", state.String(), "elapsed", elapsed)
				lastLog = time.Now()
			}
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("gpu-manager reported no final health state after %v (last state %v, last GetHealthz error: %v): %w", time.Since(start).Round(time.Second), lastState, lastErr, ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}
