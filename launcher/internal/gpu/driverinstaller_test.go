package gpu

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"cos.googlesource.com/cos/tools.git/src/cmd/cos_gpu_installer/deviceinfo"
	"github.com/containerd/containerd"
	"github.com/containerd/containerd/cio"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
)

var errTransportCalled = errors.New("transport called")

// recordingTransport records requested hosts and paths and fails all requests to prevent network calls.
type recordingTransport struct {
	hosts []string
	paths []string
}

func (rt *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.hosts = append(rt.hosts, req.URL.Host)
	rt.paths = append(rt.paths, req.URL.Path)
	return nil, errTransportCalled
}

func setupInstallerPullOpts(t *testing.T) (*containerd.RemoteContext, *recordingTransport) {
	t.Helper()
	transport := &recordingTransport{}
	rc := &containerd.RemoteContext{}
	for _, opt := range installerPullOpts(&http.Client{Transport: transport}) {
		if err := opt(nil, rc); err != nil {
			t.Fatalf("RemoteOpt failed: %v", err)
		}
	}
	return rc, transport
}

func TestInstallerPullOptsUseRegistryClient(t *testing.T) {
	rc, transport := setupInstallerPullOpts(t)

	rc.Resolver.Resolve(t.Context(), InstallerImageRef)

	wantHosts := []string{"us.gcr.io"}
	if !slices.Equal(transport.hosts, wantHosts) {
		t.Errorf("installerPullOpts() registry client request hosts = %v, want %v", transport.hosts, wantHosts)
	}
}

func TestInstallerImageDigestRefRequestsManifestByDigest(t *testing.T) {
	rc, transport := setupInstallerPullOpts(t)

	rc.Resolver.Resolve(t.Context(), installerImageDigestRef)

	wantPath := "/v2/cos-cloud/cos-gpu-installer/manifests/" + InstallerDigest
	if len(transport.paths) == 0 || transport.paths[0] != wantPath {
		t.Errorf("Resolver.Resolve(ctx, %q) requested paths %v, want first path %q", installerImageDigestRef, transport.paths, wantPath)
	}
}

type fakeContainer struct {
	containerd.Container
	task       containerd.Task
	newTaskErr error
}

func (f *fakeContainer) NewTask(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
	if f.newTaskErr != nil {
		return nil, f.newTaskErr
	}
	return f.task, nil
}

type fakeTask struct {
	containerd.Task
	waitErr      error
	startErr     error
	exitCode     uint32
	statusC      chan containerd.ExitStatus
	deleteCalled bool
}

func (f *fakeTask) Wait(context.Context) (<-chan containerd.ExitStatus, error) {
	if f.waitErr != nil {
		return nil, f.waitErr
	}
	f.statusC = make(chan containerd.ExitStatus, 1)
	return f.statusC, nil
}

func (f *fakeTask) Start(context.Context) error {
	if f.startErr != nil {
		return f.startErr
	}
	if f.statusC == nil {
		return errors.New("Start called before Wait")
	}
	f.statusC <- *containerd.NewExitStatus(f.exitCode, time.Now(), nil)
	return nil
}

func (f *fakeTask) Delete(context.Context, ...containerd.ProcessDeleteOpts) (*containerd.ExitStatus, error) {
	f.deleteCalled = true
	return nil, nil
}

func TestRunInstallerSucceedsOnZeroExit(t *testing.T) {
	task := &fakeTask{exitCode: 0}
	di := &DriverInstaller{logger: logging.NullLogger()}

	if err := di.runInstaller(t.Context(), &fakeContainer{task: task}); err != nil {
		t.Fatalf("runInstaller() unexpected error = %v", err)
	}
}

func TestRunInstallerDeletesTaskAfterExit(t *testing.T) {
	task := &fakeTask{exitCode: 0}
	di := &DriverInstaller{logger: logging.NullLogger()}

	di.runInstaller(t.Context(), &fakeContainer{task: task})

	if !task.deleteCalled {
		t.Error("task.Delete() was not called")
	}
}

func TestRunInstallerNonZeroExitReturnsError(t *testing.T) {
	task := &fakeTask{exitCode: 1}
	di := &DriverInstaller{logger: logging.NullLogger()}

	err := di.runInstaller(t.Context(), &fakeContainer{task: task})
	want := "GPU driver installation task ended with non-zero status code 1"
	if err == nil || err.Error() != want {
		t.Errorf("runInstaller() error = %v, want %q", err, want)
	}
}

func TestRunInstallerDeletesTaskOnNonZeroExit(t *testing.T) {
	task := &fakeTask{exitCode: 1}
	di := &DriverInstaller{logger: logging.NullLogger()}

	di.runInstaller(t.Context(), &fakeContainer{task: task})

	if !task.deleteCalled {
		t.Error("task.Delete() was not called")
	}
}

func TestRunInstallerPropagatesTaskErrors(t *testing.T) {
	tests := []struct {
		name      string
		container *fakeContainer
		wantErr   string
	}{
		{
			name:      "new task error",
			container: &fakeContainer{newTaskErr: errors.New("new task failed")},
			wantErr:   "failed to create GPU driver installation task: new task failed",
		},
		{
			name:      "wait error",
			container: &fakeContainer{task: &fakeTask{waitErr: errors.New("wait failed")}},
			wantErr:   "failed to wait for GPU driver installation task: wait failed",
		},
		{
			name:      "start error",
			container: &fakeContainer{task: &fakeTask{startErr: errors.New("start failed")}},
			wantErr:   "failed to start GPU driver installation task: start failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			di := &DriverInstaller{logger: logging.NullLogger()}

			err := di.runInstaller(t.Context(), tc.container)
			if err == nil || err.Error() != tc.wantErr {
				t.Errorf("runInstaller() error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestRunInstallerDeletesTaskOnWaitError(t *testing.T) {
	task := &fakeTask{waitErr: errors.New("wait failed")}
	di := &DriverInstaller{logger: logging.NullLogger()}

	di.runInstaller(t.Context(), &fakeContainer{task: task})

	if !task.deleteCalled {
		t.Error("task.Delete() was not called")
	}
}

func TestRunInstallerDeletesTaskOnStartError(t *testing.T) {
	task := &fakeTask{startErr: errors.New("start failed")}
	di := &DriverInstaller{logger: logging.NullLogger()}

	di.runInstaller(t.Context(), &fakeContainer{task: task})

	if !task.deleteCalled {
		t.Error("task.Delete() was not called")
	}
}

func TestCheckGPUSupport(t *testing.T) {
	tests := []struct {
		name      string
		gpuType   deviceinfo.GPUType
		wantErr   bool
		errSubstr string
	}{
		{
			name:    "H100 supported",
			gpuType: deviceinfo.H100,
			wantErr: false,
		},
		{
			name:    "B200 supported",
			gpuType: deviceinfo.B200,
			wantErr: false,
		},
		{
			name:    "RTX PRO 6000 supported",
			gpuType: deviceinfo.RTX_PRO_6000,
			wantErr: false,
		},
		{
			name:      "Unrecognized GPU (Others)",
			gpuType:   deviceinfo.Others,
			wantErr:   true,
			errSubstr: "failed to get the GPU type info: unrecognized GPU",
		},
		{
			name:      "Unsupported GPU (T4)",
			gpuType:   deviceinfo.T4,
			wantErr:   true,
			errSubstr: "unsupported GPU type NVIDIA_TESLA_T4 for Confidential Computing (only supported for H100[a3-highgpu-1g], B200[a4-highgpu-8g], and RTX PRO 6000[g4-standard-48])",
		},
		{
			name:      "No GPU",
			gpuType:   deviceinfo.NO_GPU,
			wantErr:   true,
			errSubstr: "failed to get the GPU type info: no GPU detected",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkGPUSupport(tt.gpuType)
			if (err != nil) != tt.wantErr {
				t.Errorf("checkGPUSupport(%v) error = %v, wantErr %v", tt.gpuType, err, tt.wantErr)
			}
			if tt.wantErr && !strings.Contains(err.Error(), tt.errSubstr) {
				t.Errorf("checkGPUSupport(%v) error = %v, expected to contain %q", tt.gpuType, err, tt.errSubstr)
			}
		})
	}
}
