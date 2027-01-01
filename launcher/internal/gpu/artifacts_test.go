package gpu

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cos.googlesource.com/cos/tools.git/src/cmd/cos_gpu_installer/deviceinfo"
	"github.com/cenkalti/backoff/v4"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
)

const testContent = "artifact content"

func testDigest() string {
	sum := sha256.Sum256([]byte(testContent))
	return hex.EncodeToString(sum[:])
}

func newArtifactServer(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(testContent))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testBackoffPolicy() backoff.BackOff {
	return backoff.WithMaxRetries(&backoff.ZeroBackOff{}, 3)
}

func TestDownloadVerifyMatchingDigestWritesFile(t *testing.T) {
	srv := newArtifactServer(t, http.StatusOK)
	dst := filepath.Join(t.TempDir(), "a.run")

	err := downloadVerify(t.Context(), srv.Client(), srv.URL, dst, testDigest())

	if err != nil {
		t.Fatalf("downloadVerify() error = %v, want nil", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	if string(got) != testContent {
		t.Errorf("downloaded content = %q, want %q", got, testContent)
	}
}

func TestDownloadVerifyDigestMismatchFails(t *testing.T) {
	srv := newArtifactServer(t, http.StatusOK)
	wrongDigest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dst := filepath.Join(t.TempDir(), "a.run")

	err := downloadVerify(t.Context(), srv.Client(), srv.URL, dst, wrongDigest)

	if err == nil {
		t.Error("downloadVerify() error = nil, want digest mismatch")
	}
	if _, statErr := os.Stat(dst); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("os.Stat() after mismatch = %v, want os.ErrNotExist (tampered file removed)", statErr)
	}
}

func TestDownloadVerifyEmptyDigestFails(t *testing.T) {
	srv := newArtifactServer(t, http.StatusOK)
	for _, digest := range []string{"", "short-digest"} {
		dst := filepath.Join(t.TempDir(), "a.run")
		if err := downloadVerify(t.Context(), srv.Client(), srv.URL, dst, digest); err == nil {
			t.Errorf("downloadVerify(%q) error = nil, want error", digest)
		}
		if _, statErr := os.Stat(dst); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("os.Stat() after invalid digest %q = %v, want os.ErrNotExist", digest, statErr)
		}
	}
}

func TestDownloadWritesFile(t *testing.T) {
	srv := newArtifactServer(t, http.StatusOK)
	dst := filepath.Join(t.TempDir(), "a.bin")

	gotDigest, err := download(t.Context(), srv.Client(), srv.URL, dst)

	if err != nil {
		t.Fatalf("download() error = %v, want nil", err)
	}
	if gotDigest != testDigest() {
		t.Errorf("download() digest = %q, want %q", gotDigest, testDigest())
	}
	if _, err := os.Stat(dst); err != nil {
		t.Errorf("os.Stat() error = %v, want nil", err)
	}
}

func TestDownloadNonOKStatusFails(t *testing.T) {
	srv := newArtifactServer(t, http.StatusNotFound)

	_, err := download(t.Context(), srv.Client(), srv.URL, filepath.Join(t.TempDir(), "a.bin"))

	if err == nil {
		t.Error("download() error = nil, want error for status 404")
	}
}

func TestRetryDownloadRetriesTransientErrors(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(testContent))
	}))
	t.Cleanup(srv.Close)
	dst := filepath.Join(t.TempDir(), "a.run")

	err := retryDownload(t.Context(), logging.NullLogger(), "a.run", time.Second, testBackoffPolicy, func(ctx context.Context) error {
		return downloadVerify(ctx, srv.Client(), srv.URL, dst, testDigest())
	})

	if err != nil {
		t.Fatalf("retryDownload() error = %v, want nil", err)
	}
	if got := attempts.Load(); got != 2 {
		t.Errorf("attempts = %d, want 2", got)
	}
}

func TestRetryDownloadDoesNotRetryPermanentErrors(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	dst := filepath.Join(t.TempDir(), "a.run")

	err := retryDownload(t.Context(), logging.NullLogger(), "a.run", time.Second, testBackoffPolicy, func(ctx context.Context) error {
		return downloadVerify(ctx, srv.Client(), srv.URL, dst, testDigest())
	})

	if err == nil {
		t.Error("retryDownload() error = nil, want error for status 404")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}
}

func TestRetryDownloadPerAttemptTimeoutRetries(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(testContent))
	}))
	t.Cleanup(srv.Close)
	dst := filepath.Join(t.TempDir(), "a.run")

	err := retryDownload(t.Context(), logging.NullLogger(), "a.run", 50*time.Millisecond, testBackoffPolicy, func(ctx context.Context) error {
		return downloadVerify(ctx, srv.Client(), srv.URL, dst, testDigest())
	})

	if err != nil {
		t.Fatalf("retryDownload() error = %v, want nil", err)
	}
	if got := attempts.Load(); got != 2 {
		t.Errorf("attempts = %d, want 2", got)
	}
}

func TestReadBuildID(t *testing.T) {
	osRelease := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(osRelease, []byte("NAME=\"Container-Optimized OS\"\nBUILD_ID=19216.760.8\nID=cos\n"), 0644); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	got, err := readBuildID(osRelease)

	if err != nil {
		t.Fatalf("readBuildID() error = %v, want nil", err)
	}
	if got != "19216.760.8" {
		t.Errorf("readBuildID() = %q, want %q", got, "19216.760.8")
	}
}

func TestReadBuildIDMissingFails(t *testing.T) {
	osRelease := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(osRelease, []byte("ID=cos\n"), 0644); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	if _, err := readBuildID(osRelease); err == nil {
		t.Error("readBuildID() error = nil, want error for missing BUILD_ID")
	}
}

func TestReadBuildIDMissingFileFails(t *testing.T) {
	if _, err := readBuildID(filepath.Join(t.TempDir(), "os-release")); err == nil {
		t.Error("readBuildID() error = nil, want error for missing file")
	}
}

func TestStageArtifactsCreatesDirAndDownloadsAll(t *testing.T) {
	var mu sync.Mutex
	var gotPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPaths = append(gotPaths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(testContent))
	}))
	t.Cleanup(srv.Close)

	digest := testDigest()
	digests := PrebuiltModulesDigests{Driver595_58_03: digest, Driver595_112_07: digest}
	for _, gpuType := range []deviceinfo.GPUType{deviceinfo.H100, deviceinfo.RTX_PRO_6000, deviceinfo.B200} {
		t.Run(gpuType.String(), func(t *testing.T) {
			cfg, err := selectDriverConfig(gpuType, digests)
			if err != nil {
				t.Fatalf("selectDriverConfig(%v) error = %v", gpuType, err)
			}
			cfg.runfileDigest = digest

			mu.Lock()
			gotPaths = nil
			mu.Unlock()

			dir := filepath.Join(t.TempDir(), "staging")
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatalf("MkdirAll() error = %v", err)
			}
			staleFile := filepath.Join(dir, "stale-driver.run")
			if err := os.WriteFile(staleFile, []byte("stale"), 0644); err != nil {
				t.Fatalf("WriteFile(stale) error = %v", err)
			}

			if err := stageArtifacts(t.Context(), srv.Client(), logging.NullLogger(), dir, srv.URL, "19999.372.19", cfg, time.Second, testBackoffPolicy); err != nil {
				t.Fatalf("stageArtifacts() error = %v, want nil", err)
			}
			wantPaths := []string{
				"/cos-nvidia-gpu-drivers/" + cfg.runfile,
				"/cos-tools/19999.372.19/lakitu/" + cfg.prebuiltFile,
				"/cos-tools/19999.372.19/lakitu/" + driverVersionsFile,
			}
			if !slices.Equal(gotPaths, wantPaths) {
				t.Errorf("requested paths = %v, want %v", gotPaths, wantPaths)
			}
			if _, err := os.Stat(staleFile); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("stale file %s still exists after stageArtifacts", staleFile)
			}
			if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0700 {
				t.Errorf("staging dir stat = (%v, %v), want mode 0700", info, err)
			}
			for _, name := range []string{cfg.runfile, cfg.prebuiltFile, driverVersionsFile} {
				if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
					t.Errorf("os.Stat(%s) error = %v, want nil", name, err)
				}
			}
		})
	}
}

func TestInstallerArgs(t *testing.T) {
	tests := []struct {
		gpuType   deviceinfo.GPUType
		version   string
		targetGPU string
	}{
		{deviceinfo.H100, NvDriverVer595_58_03, "NVIDIA_H100_80GB"},
		{deviceinfo.RTX_PRO_6000, NvDriverVer595_112_07, "NVIDIA_RTX_PRO_6000"},
		{deviceinfo.B200, NvDriverVer595_112_07, "NVIDIA_B200"},
	}
	for _, tc := range tests {
		t.Run(tc.targetGPU, func(t *testing.T) {
			want := []string{
				"/cos-gpu-installer",
				"install",
				"-version=" + tc.version,
				"-target-gpu=" + tc.targetGPU,
				"-force-fallback=false",
				"-host-dir=/var/lib/nvidia",
				"--no-verify",
				"-local-artifacts-dir=/root/var/lib/nvidia-artifacts",
				"-use-regional-bucket=false",
			}
			if got := installerArgs(tc.gpuType, tc.version); !slices.Equal(got, want) {
				t.Errorf("installerArgs(%v, %q) = %v, want %v", tc.gpuType, tc.version, got, want)
			}
		})
	}
}
