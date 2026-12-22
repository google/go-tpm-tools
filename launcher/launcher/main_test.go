package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	clogging "cloud.google.com/go/logging"
	"github.com/google/go-tpm-tools/launcher"
	"github.com/google/go-tpm-tools/launcher/internal/experiments"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
	"github.com/google/go-tpm-tools/launcher/spec"
)

func TestGetExitCode(t *testing.T) {
	testcases := []struct {
		name               string
		isHardened         bool
		restartPolicy      spec.RestartPolicy
		err                error
		expectedReturnCode int
	}{
		// no error, debug image
		{
			"debug, always restart, nil error",
			false, spec.Always, nil, holdRC,
		},
		{
			"debug, never restart, nil error",
			false, spec.Never, nil, holdRC,
		},
		{
			"debug, onfailure restart, nil error",
			false, spec.OnFailure, nil, holdRC,
		},
		// no error, hardened image
		{
			"hardened, always restart, nil error",
			true, spec.Always, nil, rebootRC,
		},
		{
			"hardened, never restart, nil error",
			true, spec.Never, nil, successRC,
		},
		{
			"hardened, onfailure restart, nil error",
			true, spec.OnFailure, nil, successRC,
		},
		// retryable error, debug image
		{
			"debug, always restart, retryable error",
			false, spec.Always, &launcher.RetryableError{}, holdRC,
		},
		{
			"debug, never restart, retryable error",
			false, spec.Never, &launcher.RetryableError{}, holdRC,
		},
		{
			"debug, onfailure restart, retryable error",
			false, spec.OnFailure, &launcher.RetryableError{}, holdRC,
		},
		// workload error, debug image (same as retryable error)
		{
			"debug, always restart, workload error",
			false, spec.Always, &launcher.WorkloadError{}, holdRC,
		},
		{
			"debug, never restart, workload error",
			false, spec.Never, &launcher.WorkloadError{}, holdRC,
		},
		{
			"debug, onfailure restart, workload error",
			false, spec.OnFailure, &launcher.WorkloadError{}, holdRC,
		},
		// retryable error, hardened image
		{
			"hardened, always restart, retryable error",
			true, spec.Always, &launcher.RetryableError{}, rebootRC,
		},
		{
			"hardened, never restart, retryable error",
			true, spec.Never, &launcher.RetryableError{}, failRC,
		},
		{
			"hardened, onfailure restart, retryable error",
			true, spec.OnFailure, &launcher.RetryableError{}, rebootRC,
		},
		// workload error, hardened image (same as retryable error)
		{
			"hardened, always restart, workload error",
			true, spec.Always, &launcher.WorkloadError{}, rebootRC,
		},
		{
			"hardened, never restart, workload error",
			true, spec.Never, &launcher.WorkloadError{}, failRC,
		},
		{
			"hardened, onfailure restart, workload error",
			true, spec.OnFailure, &launcher.WorkloadError{}, rebootRC,
		},
		// non-retryable error, debug image
		{
			"debug, always restart, non-retryable error",
			false, spec.Always, errors.New(""), holdRC,
		},
		{
			"debug, never restart, non-retryable error",
			false, spec.Never, errors.New(""), holdRC,
		},
		{
			"debug, onfailure restart, non-retryable error",
			false, spec.OnFailure, errors.New(""), holdRC,
		},
		// non-retryable error, hardened image
		{
			"hardened, always restart, non-retryable error",
			true, spec.Always, errors.New(""), failRC,
		},
		{
			"hardened, never restart, non-retryable error",
			true, spec.Never, errors.New(""), failRC,
		},
		{
			"hardened, onfailure restart, non-retryable error",
			true, spec.OnFailure, errors.New(""), failRC,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if rc := getExitCode(tc.isHardened, tc.restartPolicy, tc.err); rc != tc.expectedReturnCode {
				t.Errorf("got %d, wanted %d", rc, tc.expectedReturnCode)
			}
		})
	}
}

type fakeIntegrityVerifier struct {
	dmsetupLsOut    string
	dmsetupLsErr    error
	dmsetupTableOut map[string]string
	dmsetupTableErr map[string]error
	cryptsetupOut   map[string]string
	cryptsetupErr   map[string]error
}

func (f fakeIntegrityVerifier) DmsetupLs() (string, error) {
	return f.dmsetupLsOut, f.dmsetupLsErr
}

func (f fakeIntegrityVerifier) DmsetupTable(name string) (string, error) {
	if f.dmsetupTableErr != nil {
		if err := f.dmsetupTableErr[name]; err != nil {
			return "", err
		}
	}
	return f.dmsetupTableOut[name], nil
}

func (f fakeIntegrityVerifier) CryptsetupStatus(name string) (string, error) {
	if f.cryptsetupErr != nil {
		if err := f.cryptsetupErr[name]; err != nil {
			return "", err
		}
	}
	return f.cryptsetupOut[name], nil
}

type fakeMountVerifier struct {
	findmntOut map[string]string
	findmntErr map[string]error
}

func (f fakeMountVerifier) Findmnt(target string) (string, error) {
	if f.findmntErr != nil {
		if err := f.findmntErr[target]; err != nil {
			return "", err
		}
	}
	return f.findmntOut[target], nil
}

func TestVerifyDiskIntegrity(t *testing.T) {
	tests := []struct {
		name          string
		verifier      fakeIntegrityVerifier
		expectedError string
	}{
		{
			name: "success path",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition":       "0 20971520 clone 254:99 254:1 254:2 8",
					"/dev/mapper/protected_stateful_partition_crypt": "0 20971520 integrity:28:aead capi:gcm(aes)-random",
				},
				cryptsetupOut: map[string]string{
					"vroot":   "/dev/mapper/vroot is active and is in use.",
					"oemroot": "/dev/mapper/oemroot is active and is in use.",
				},
			},
			expectedError: "",
		},
		{
			name: "dmsetup ls fails",
			verifier: fakeIntegrityVerifier{
				dmsetupLsErr: errors.New("command failed"),
			},
			expectedError: "failed to call `dmsetup ls`: command failed",
		},
		{
			name: "missing protected_stateful_partition",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
			},
			expectedError: "failed to find /dev/mapper/protected_stateful_partition",
		},
		{
			name: "missing crypt partition",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_zero (254:2)`,
			},
			expectedError: "failed to find /dev/mapper/protected_stateful_partition_crypt",
		},
		{
			name: "missing zero partition",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)`,
			},
			expectedError: "failed to find /dev/mapper/protected_stateful_partition_zero",
		},
		{
			name: "dmsetup table clone fails",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableErr: map[string]error{
					"/dev/mapper/protected_stateful_partition": errors.New("table error"),
				},
			},
			expectedError: "failed to check /dev/mapper/protected_stateful_partition status: table error",
		},
		{
			name: "clone table wrong format",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": "0 20971520 clone",
				},
			},
			expectedError: "clone table does not match expected format",
		},
		{
			name: "not a dm-clone device",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": "0 20971520 linear 254:99 254:1 254:2 8",
				},
			},
			expectedError: "protected_stateful_partition is not a dm-clone device",
		},
		{
			name: "wrong destination device",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": "0 20971520 clone 254:99 254:99 254:2 8",
				},
			},
			expectedError: "does not have protected_stateful_partition_crypt as a destination device",
		},
		{
			name: "wrong source device",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": "0 20971520 clone 254:99 254:1 254:99 8",
				},
			},
			expectedError: "protected_stateful_partition protected_stateful_partition_zero as a source device",
		},
		{
			name: "crypt partition missing integrity",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition":       "0 20971520 clone 254:99 254:1 254:2 8",
					"/dev/mapper/protected_stateful_partition_crypt": "0 20971520 crypt aes-gcm-random",
				},
			},
			expectedError: "stateful partition is not integrity protected",
		},
		{
			name: "crypt partition wrong cipher",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition":       "0 20971520 clone 254:99 254:1 254:2 8",
					"/dev/mapper/protected_stateful_partition_crypt": "0 20971520 integrity:28:aead aes-gcm-random",
				},
			},
			expectedError: "stateful partition is not using the aes-gcm-random cipher",
		},
		{
			name: "vroot status fails",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition":       "0 20971520 clone 254:99 254:1 254:2 8",
					"/dev/mapper/protected_stateful_partition_crypt": "0 20971520 integrity:28:aead capi:gcm(aes)-random",
				},
				cryptsetupErr: map[string]error{
					"vroot": errors.New("cryptsetup error"),
				},
			},
			expectedError: "failed to check vroot status: cryptsetup error",
		},
		{
			name: "vroot not active",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition":       "0 20971520 clone 254:99 254:1 254:2 8",
					"/dev/mapper/protected_stateful_partition_crypt": "0 20971520 integrity:28:aead capi:gcm(aes)-random",
				},
				cryptsetupOut: map[string]string{
					"vroot":   "Device vroot is not active.",
					"oemroot": "/dev/mapper/oemroot is active and is in use.",
				},
			},
			expectedError: "/dev/mapper/vroot was not mounted correctly",
		},
		{
			name: "oemroot not active",
			verifier: fakeIntegrityVerifier{
				dmsetupLsOut: `protected_stateful_partition (254:0)
protected_stateful_partition_crypt (254:1)
protected_stateful_partition_zero (254:2)`,
				dmsetupTableOut: map[string]string{
					"/dev/mapper/protected_stateful_partition":       "0 20971520 clone 254:99 254:1 254:2 8",
					"/dev/mapper/protected_stateful_partition_crypt": "0 20971520 integrity:28:aead capi:gcm(aes)-random",
				},
				cryptsetupOut: map[string]string{
					"vroot":   "/dev/mapper/vroot is active and is in use.",
					"oemroot": "Device oemroot is inactive.",
				},
			},
			expectedError: "/dev/mapper/oemroot was not mounted correctly",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyDiskIntegrity(tc.verifier)
			if tc.expectedError == "" {
				if err != nil {
					t.Errorf("expected no error, got %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tc.expectedError)
				} else if !strings.Contains(err.Error(), tc.expectedError) {
					t.Errorf("expected error containing %q, got %v", tc.expectedError, err)
				}
			}
		})
	}
}

func TestVerifyMounts(t *testing.T) {
	tests := []struct {
		name          string
		launchSpec    spec.LaunchSpec
		verifier      fakeMountVerifier
		expectedError string
	}{
		{
			name:       "success path",
			launchSpec: spec.LaunchSpec{},
			verifier: fakeMountVerifier{
				findmntOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": `/var/lib/containerd /dev/mapper/protected_stateful_partition[/var/lib/containerd] ext4 rw,nosuid,nodev,relatime,commit=30
/var/lib/google     /dev/mapper/protected_stateful_partition[/var/lib/google]     ext4 rw,nosuid,nodev,relatime,commit=30`,
					"tmpfs": "/tmp tmpfs tmpfs rw,nosuid,nodev",
				},
			},
			expectedError: "",
		},
		{
			name: "success path BC mode",
			launchSpec: spec.LaunchSpec{
				Experiments: experiments.Experiments{
					BcMode: true,
				},
			},
			verifier: fakeMountVerifier{
				findmntOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": "/var/lib/containerd /dev/mapper/protected_stateful_partition[/var/lib/containerd] ext4 rw,nosuid,nodev,relatime,commit=30",
					"tmpfs": "/tmp tmpfs tmpfs rw,nosuid,nodev",
				},
			},
			expectedError: "",
		},
		{
			name: "success path GB300 CC mode",
			launchSpec: spec.LaunchSpec{
				Experiments: experiments.Experiments{
					GB300CCMode: true,
				},
			},
			verifier: fakeMountVerifier{
				findmntOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": "/var/lib/containerd /dev/mapper/protected_stateful_partition[/var/lib/containerd] ext4 rw,nosuid,nodev,relatime,commit=30",
					"tmpfs": "/tmp tmpfs tmpfs rw,nosuid,nodev",
				},
			},
			expectedError: "",
		},
		{
			name: "containerd missing GB300 CC mode",
			launchSpec: spec.LaunchSpec{
				Experiments: experiments.Experiments{
					GB300CCMode: true,
				},
			},
			verifier: fakeMountVerifier{
				findmntOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": "",
					"tmpfs": "/tmp tmpfs tmpfs rw,nosuid,nodev",
				},
			},
			expectedError: "/var/lib/containerd was not mounted on the protected_stateful_partition",
		},
		{
			name:       "findmnt stateful fails",
			launchSpec: spec.LaunchSpec{},
			verifier: fakeMountVerifier{
				findmntErr: map[string]error{
					"/dev/mapper/protected_stateful_partition": errors.New("findmnt error"),
				},
			},
			expectedError: "failed to findmnt /dev/mapper/protected_stateful_partition: findmnt error",
		},
		{
			name:       "containerd missing",
			launchSpec: spec.LaunchSpec{},
			verifier: fakeMountVerifier{
				findmntOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": "/var/lib/google     /dev/mapper/protected_stateful_partition[/var/lib/google]     ext4 rw,nosuid,nodev,relatime,commit=30",
					"tmpfs": "/tmp tmpfs tmpfs rw,nosuid,nodev",
				},
			},
			expectedError: "/var/lib/containerd was not mounted on the protected_stateful_partition",
		},
		{
			name:       "google missing (non-BC mode)",
			launchSpec: spec.LaunchSpec{},
			verifier: fakeMountVerifier{
				findmntOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": "/var/lib/containerd /dev/mapper/protected_stateful_partition[/var/lib/containerd] ext4 rw,nosuid,nodev,relatime,commit=30",
					"tmpfs": "/tmp tmpfs tmpfs rw,nosuid,nodev",
				},
			},
			expectedError: "/var/lib/google was not mounted on the protected_stateful_partition",
		},
		{
			name:       "findmnt tmpfs fails",
			launchSpec: spec.LaunchSpec{},
			verifier: fakeMountVerifier{
				findmntOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": `/var/lib/containerd /dev/mapper/protected_stateful_partition[/var/lib/containerd] ext4 rw,nosuid,nodev,relatime,commit=30
/var/lib/google     /dev/mapper/protected_stateful_partition[/var/lib/google]     ext4 rw,nosuid,nodev,relatime,commit=30`,
				},
				findmntErr: map[string]error{
					"tmpfs": errors.New("tmpfs error"),
				},
			},
			expectedError: "failed to findmnt tmpfs: tmpfs error",
		},
		{
			name:       "tmp missing on tmpfs",
			launchSpec: spec.LaunchSpec{},
			verifier: fakeMountVerifier{
				findmntOut: map[string]string{
					"/dev/mapper/protected_stateful_partition": `/var/lib/containerd /dev/mapper/protected_stateful_partition[/var/lib/containerd] ext4 rw,nosuid,nodev,relatime,commit=30
/var/lib/google     /dev/mapper/protected_stateful_partition[/var/lib/google]     ext4 rw,nosuid,nodev,relatime,commit=30`,
					"tmpfs": "",
				},
			},
			expectedError: "/tmp was not mounted on the tmpfs",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyMounts(tc.launchSpec, tc.verifier)
			if tc.expectedError == "" {
				if err != nil {
					t.Errorf("expected no error, got %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tc.expectedError)
				} else if !strings.Contains(err.Error(), tc.expectedError) {
					t.Errorf("expected error containing %q, got %v", tc.expectedError, err)
				}
			}
		})
	}
}

func strPtr(s string) *string { return &s }

func TestShouldDisableSerial(t *testing.T) {
	const (
		hardenedCmd    = "cros_efi confidential-space.hardened=true"
		debugCmd       = "cros_efi confidential-space.hardened=false"
		gb300Exp       = `{"GB300CCMode": true}`
		nonGB300Exp    = `{"BcMode": true, "GB300CCMode": false}`
		corruptExpJSON = "{invalid json"
	)
	tests := []struct {
		name           string
		cmdline        *string // nil means missing file
		experimentJSON *string // nil means missing file
		want           bool
	}{
		{"gb300_hardened_disables_serial", strPtr(hardenedCmd), strPtr(gb300Exp), true},
		{"gb300_debug_keeps_serial", strPtr(debugCmd), strPtr(gb300Exp), false},
		{"gb300_missing_cmdline_fails_closed", nil, strPtr(gb300Exp), true},
		{"gb300_missing_hardened_flag_fails_closed", strPtr("cros_efi console=ttyAMA0,115200"), strPtr(gb300Exp), true},
		{"gb300_conflicting_hardened_flags_fails_closed", strPtr("confidential-space.hardened=false confidential-space.hardened=true"), strPtr(gb300Exp), true},
		{"non_gb300_hardened_keeps_serial", strPtr(hardenedCmd), strPtr(nonGB300Exp), false},
		{"no_preloaded_experiments_keeps_serial", strPtr(hardenedCmd), nil, false},
		{"corrupt_experiments_hardened_fails_closed", strPtr(hardenedCmd), strPtr(corruptExpJSON), true},
		{"corrupt_experiments_missing_cmdline_fails_closed", nil, strPtr(corruptExpJSON), true},
		{"corrupt_experiments_debug_keeps_serial", strPtr(debugCmd), strPtr(corruptExpJSON), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cmdlinePath := filepath.Join(dir, "cmdline")
			if tc.cmdline != nil {
				if err := os.WriteFile(cmdlinePath, []byte(*tc.cmdline), 0644); err != nil {
					t.Fatal(err)
				}
			}
			expPath := filepath.Join(dir, "experiment_data")
			if tc.experimentJSON != nil {
				if err := os.WriteFile(expPath, []byte(*tc.experimentJSON), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if got := shouldDisableSerial(cmdlinePath, expPath); got != tc.want {
				t.Errorf("shouldDisableSerial(%q, %q) = %v, want %v", cmdlinePath, expPath, got, tc.want)
			}
		})
	}
}

type recordingLogger struct {
	messages []string
}

func (r *recordingLogger) Log(_ clogging.Severity, msg string, _ ...any) {
	r.messages = append(r.messages, msg)
}
func (r *recordingLogger) Info(msg string, _ ...any)  { r.messages = append(r.messages, msg) }
func (r *recordingLogger) Warn(msg string, _ ...any)  { r.messages = append(r.messages, msg) }
func (r *recordingLogger) Error(msg string, _ ...any) { r.messages = append(r.messages, msg) }
func (r *recordingLogger) Close()                     {}

type wantJSONLog struct {
	severity string
	msg      string
}

func checkFallbackJSONLogs(t *testing.T, raw string, want []wantJSONLog) {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) != len(want) {
		t.Errorf("fallback log line count = %d, want %d (raw=%q)", len(lines), len(want), raw)
		return
	}
	for i, line := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Errorf("json.Unmarshal(%q) = %v, want valid JSON", line, err)
			continue
		}
		if _, hasLevel := rec["level"]; hasLevel {
			t.Errorf("fallback log[%d] = %q has unexpected %q key", i, line, "level")
		}
		if gotSev, gotMsg := rec["severity"], rec["msg"]; gotSev != want[i].severity || gotMsg != want[i].msg {
			t.Errorf("fallback log[%d] = (severity=%v, msg=%v), want (%q, %q)", i, gotSev, gotMsg, want[i].severity, want[i].msg)
		}
	}
}

func openTestConsole(t *testing.T) (string, *os.File, logging.Logger) {
	t.Helper()
	consolePath := filepath.Join(t.TempDir(), "console")
	if err := os.WriteFile(consolePath, nil, 0644); err != nil {
		t.Fatal(err)
	}
	f, boot, err := initSerialConsole(false, consolePath, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("initSerialConsole(false, %q, fallback) error = %v, want nil", consolePath, err)
	}
	if f == nil || boot == nil {
		t.Fatalf("initSerialConsole(false, %q, fallback) = (%v, %v), want non-nil", consolePath, f, boot)
	}
	return consolePath, f, boot
}

func TestSetupLoggers(t *testing.T) {
	origDefault := slog.Default()
	t.Cleanup(func() { slog.SetDefault(origDefault) })

	for _, tc := range []struct {
		name        string
		cmdline     string
		wantDisable bool
	}{
		{"hardened_gb300", "cros_efi confidential-space.hardened=true", true},
		{"debug_gb300", "cros_efi confidential-space.hardened=false", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cmdlinePath := filepath.Join(dir, "cmdline")
			expPath := filepath.Join(dir, "experiment_data")
			consolePath := filepath.Join(dir, "does-not-exist", "console")
			if err := os.WriteFile(cmdlinePath, []byte(tc.cmdline), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(expPath, []byte(`{"GB300CCMode": true}`), 0644); err != nil {
				t.Fatal(err)
			}
			if !tc.wantDisable {
				consolePath = filepath.Join(dir, "console")
				if err := os.WriteFile(consolePath, nil, 0644); err != nil {
					t.Fatal(err)
				}
			}
			f, boot, disabled, err := setupLoggers(cmdlinePath, expPath, consolePath, &bytes.Buffer{})
			if f != nil {
				defer f.Close()
			}
			if err != nil || disabled != tc.wantDisable || (f == nil) != tc.wantDisable || boot == nil {
				t.Errorf("setupLoggers(%q, %q, %q, fallback) = (%v, %v, %v, %v), want disable=%v, err=nil",
					cmdlinePath, expPath, consolePath, f, boot, disabled, err, tc.wantDisable)
			}
		})
	}
}

func TestLoadLaunchSpec(t *testing.T) {
	origDefault := slog.Default()
	t.Cleanup(func() { slog.SetDefault(origDefault) })

	t.Run("hardened_gb300_disables_serial", func(t *testing.T) {
		_, f, boot := openTestConsole(t)
		cloud := &recordingLogger{}
		dual := buildLauncherLogger(false, cloud, boot)
		wantSpec := spec.LaunchSpec{Hardened: true, Experiments: experiments.Experiments{GB300CCMode: true}}
		var fallback bytes.Buffer
		gotSpec, gotLogger, gotConsole, err := loadLaunchSpec(func() (spec.LaunchSpec, error) { return wantSpec, nil }, cloud, dual, f, &fallback)
		if err != nil || gotSpec.Hardened != wantSpec.Hardened || gotLogger != cloud || gotConsole != nil {
			t.Errorf("loadLaunchSpec(%+v) = (%+v, %v, %v, %v), want hardened=%v, cloud logger, nil console, nil err",
				wantSpec, gotSpec, gotLogger, gotConsole, err, wantSpec.Hardened)
		}
		if _, writeErr := f.Write([]byte("after close")); writeErr == nil {
			t.Errorf("f.Write after loadLaunchSpec(%+v) = nil, want closed-file error", wantSpec)
		}
	})

	t.Run("error_preserves_logger_and_console", func(t *testing.T) {
		_, f, boot := openTestConsole(t)
		defer f.Close()
		cloud := &recordingLogger{}
		dual := buildLauncherLogger(false, cloud, boot)
		wantErr := errors.New("mds failed")
		_, gotLogger, gotConsole, err := loadLaunchSpec(func() (spec.LaunchSpec, error) { return spec.LaunchSpec{}, wantErr }, cloud, dual, f, &bytes.Buffer{})
		if !errors.Is(err, wantErr) || gotLogger != dual || gotConsole != f {
			t.Errorf("loadLaunchSpec(err=%v) = (_, %v, %v, %v), want (%v, %v, %v)", wantErr, gotLogger, gotConsole, err, dual, f, wantErr)
		}
	})
}

func TestInitSerialConsole(t *testing.T) {
	origDefault := slog.Default()
	t.Cleanup(func() { slog.SetDefault(origDefault) })

	t.Run("disabled_never_opens_console_and_routes_bootstrap_to_fallback", func(t *testing.T) {
		missingConsole := filepath.Join(t.TempDir(), "does-not-exist", "console")
		var fallback bytes.Buffer
		f, boot, err := initSerialConsole(true, missingConsole, &fallback)
		if err != nil || f != nil || boot == nil {
			t.Fatalf("initSerialConsole(true, %q, fallback) = (%v, %v, %v), want (nil, non-nil, nil)", missingConsole, f, boot, err)
		}

		boot.Error("bootstrap cloud init error")
		boot.Warn("bootstrap warning")
		slog.Info("default slog info")
		checkFallbackJSONLogs(t, fallback.String(), []wantJSONLog{
			{"ERROR", "bootstrap cloud init error"},
			{"WARNING", "bootstrap warning"},
			{"INFO", "default slog info"},
		})

		cloud, serial := &recordingLogger{}, &recordingLogger{}
		buildLauncherLogger(true, cloud, serial).Info("tenant secret")
		if len(cloud.messages) != 1 || len(serial.messages) != 0 {
			t.Errorf("buildLauncherLogger(true, cloud, serial).Info(%q) logged cloud=%v, serial=%v, want [tenant secret] and []",
				"tenant secret", cloud.messages, serial.messages)
		}
	})

	t.Run("enabled_missing_console_returns_error", func(t *testing.T) {
		missingConsole := filepath.Join(t.TempDir(), "does-not-exist", "console")
		f, boot, err := initSerialConsole(false, missingConsole, &bytes.Buffer{})
		if err == nil || f != nil || boot != nil {
			t.Errorf("initSerialConsole(false, %q, fallback) = (%v, %v, %v), want (nil, nil, non-nil error)", missingConsole, f, boot, err)
		}
	})

	t.Run("enabled_opens_console_and_writes_init_line", func(t *testing.T) {
		consolePath, f, boot := openTestConsole(t)
		defer f.Close()

		cloud := &recordingLogger{}
		buildLauncherLogger(false, cloud, boot).Info("debug message")

		raw, err := os.ReadFile(consolePath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "Serial Console logger initialized") || !strings.Contains(string(raw), "debug message") {
			t.Errorf("buildLauncherLogger(false, cloud, boot) console output = %q, want init and debug messages", string(raw))
		}
		if len(cloud.messages) != 1 {
			t.Errorf("buildLauncherLogger(false, cloud, boot) cloud messages = %v, want [debug message]", cloud.messages)
		}
	})
}

func TestDisableSerialForSpecHardenedGB300(t *testing.T) {
	origDefault := slog.Default()
	t.Cleanup(func() { slog.SetDefault(origDefault) })

	t.Run("closes_console_and_drops_serial", func(t *testing.T) {
		consolePath, f, boot := openTestConsole(t)
		beforeBytes, err := os.ReadFile(consolePath)
		if err != nil {
			t.Fatal(err)
		}

		cloud := &recordingLogger{}
		dual := buildLauncherLogger(false, cloud, boot)
		ls := spec.LaunchSpec{Hardened: true, Experiments: experiments.Experiments{GB300CCMode: true}}
		var fallback bytes.Buffer
		gotLogger, gotConsole := disableSerialForSpec(ls, cloud, dual, f, &fallback)
		if gotConsole != nil {
			t.Errorf("disableSerialForSpec(%+v, ...) console = %v, want nil", ls, gotConsole)
		}
		if _, writeErr := f.Write([]byte("after close")); writeErr == nil {
			t.Errorf("f.Write after disableSerialForSpec(%+v, ...) = nil, want closed-file error", ls)
		}
		gotLogger.Info("must not reach serial")
		slog.Error("default slog must not reach serial")

		afterBytes, err := os.ReadFile(consolePath)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterBytes) != string(beforeBytes) {
			t.Errorf("disableSerialForSpec(%+v, ...) console output = %q, want %q", ls, string(afterBytes), string(beforeBytes))
		}
		checkFallbackJSONLogs(t, fallback.String(), []wantJSONLog{
			{"ERROR", "default slog must not reach serial"},
		})
		if len(cloud.messages) != 1 || cloud.messages[0] != "must not reach serial" {
			t.Errorf("disableSerialForSpec(%+v, ...) cloud messages = %v, want [must not reach serial]", ls, cloud.messages)
		}
	})

	t.Run("handles_nil_console", func(t *testing.T) {
		cloud := &recordingLogger{}
		ls := spec.LaunchSpec{Hardened: true, Experiments: experiments.Experiments{GB300CCMode: true}}
		var fallback bytes.Buffer
		gotLogger, gotConsole := disableSerialForSpec(ls, cloud, cloud, nil, &fallback)
		if gotConsole != nil || gotLogger != cloud {
			t.Errorf("disableSerialForSpec(%+v, ..., nil, fallback) = (%v, %v), want (%v, nil)", ls, gotLogger, gotConsole, cloud)
		}
		slog.Error("hardened nil console fallback")
		checkFallbackJSONLogs(t, fallback.String(), []wantJSONLog{
			{"ERROR", "hardened nil console fallback"},
		})
	})
}

func TestDisableSerialForSpecPreservesSerial(t *testing.T) {
	origDefault := slog.Default()
	t.Cleanup(func() { slog.SetDefault(origDefault) })

	for _, tc := range []struct {
		name string
		ls   spec.LaunchSpec
	}{
		{"debug_gb300", spec.LaunchSpec{Hardened: false, Experiments: experiments.Experiments{GB300CCMode: true}}},
		{"hardened_non_gb300", spec.LaunchSpec{Hardened: true, Experiments: experiments.Experiments{BcMode: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, f, boot := openTestConsole(t)
			defer f.Close()
			cloud := &recordingLogger{}
			dual := buildLauncherLogger(false, cloud, boot)
			gotLogger, gotConsole := disableSerialForSpec(tc.ls, cloud, dual, f, &bytes.Buffer{})
			if gotConsole != f || gotLogger != dual {
				t.Errorf("disableSerialForSpec(%+v, ...) = (%v, %v), want (%v, %v)", tc.ls, gotLogger, gotConsole, dual, f)
			}
		})
	}
}
