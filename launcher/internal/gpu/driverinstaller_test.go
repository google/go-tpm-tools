package gpu

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"cos.googlesource.com/cos/tools.git/src/cmd/cos_gpu_installer/deviceinfo"
	"github.com/containerd/containerd"
	"github.com/containerd/containerd/cio"
	"github.com/google/go-cmp/cmp"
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

// fakeContainer is an installer container that runs task.
type fakeContainer struct {
	containerd.Container
	task containerd.Task
	// The state of the context that Delete got, at the time of the call.
	deleteCalled      bool
	deleteCtxErr      error
	deleteHasDeadline bool
}

func (f *fakeContainer) NewTask(context.Context, cio.Creator, ...containerd.NewTaskOpts) (containerd.Task, error) {
	return f.task, nil
}

func (f *fakeContainer) Delete(ctx context.Context, _ ...containerd.DeleteOpts) error {
	f.deleteCalled = true
	f.deleteCtxErr = ctx.Err()
	_, f.deleteHasDeadline = ctx.Deadline()
	return nil
}

// fakeTask is an installer task that cancels the context of its caller when it
// starts. Like a containerd task, it then reports a wait error and keeps running
// until it is killed.
type fakeTask struct {
	containerd.Task
	cancel  context.CancelFunc
	exited  chan containerd.ExitStatus
	signals []syscall.Signal
	// The state of the context that Delete got, at the time of the call.
	deleteCalled      bool
	deleteCtxErr      error
	deleteHasDeadline bool
}

func newFakeTask(cancel context.CancelFunc) *fakeTask {
	return &fakeTask{cancel: cancel, exited: make(chan containerd.ExitStatus, 1)}
}

func (f *fakeTask) Pid() uint32 {
	return 1
}

func (f *fakeTask) Wait(context.Context) (<-chan containerd.ExitStatus, error) {
	return f.exited, nil
}

func (f *fakeTask) Start(context.Context) error {
	f.cancel()
	f.exited <- *containerd.NewExitStatus(containerd.UnknownExitStatus, time.Now(), context.Canceled)
	return nil
}

func (f *fakeTask) Kill(_ context.Context, sig syscall.Signal, _ ...containerd.KillOpts) error {
	f.signals = append(f.signals, sig)
	f.exited <- *containerd.NewExitStatus(137, time.Now(), nil)
	return nil
}

func (f *fakeTask) Delete(ctx context.Context, opts ...containerd.ProcessDeleteOpts) (*containerd.ExitStatus, error) {
	f.deleteCalled = true
	f.deleteCtxErr = ctx.Err()
	_, f.deleteHasDeadline = ctx.Deadline()
	for _, opt := range opts {
		if err := opt(ctx, f); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func TestDeleteContainer_IgnoresCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	container := &fakeContainer{}
	di := &DriverInstaller{logger: logging.SimpleLogger()}

	di.deleteContainer(ctx, container)

	if !container.deleteCalled {
		t.Fatal("container.Delete() was not called")
	}
	if container.deleteCtxErr != nil {
		t.Errorf("container.Delete() ctx.Err() = %v, want nil", container.deleteCtxErr)
	}
}

func TestDeleteContainer_BoundsContainerDelete(t *testing.T) {
	container := &fakeContainer{}
	di := &DriverInstaller{logger: logging.SimpleLogger()}

	di.deleteContainer(t.Context(), container)

	if !container.deleteHasDeadline {
		t.Error("container.Delete() context has no deadline, want a deadline")
	}
}

func TestRunInstaller_DeletesTaskAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	task := newFakeTask(cancel)
	di := &DriverInstaller{logger: logging.SimpleLogger()}

	di.runInstaller(ctx, &fakeContainer{task: task})

	if !task.deleteCalled {
		t.Fatal("task.Delete() was not called")
	}
	if task.deleteCtxErr != nil {
		t.Errorf("task.Delete() ctx.Err() = %v, want nil", task.deleteCtxErr)
	}
}

func TestRunInstaller_BoundsTaskDelete(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	task := newFakeTask(cancel)
	di := &DriverInstaller{logger: logging.SimpleLogger()}

	di.runInstaller(ctx, &fakeContainer{task: task})

	if !task.deleteHasDeadline {
		t.Error("task.Delete() context has no deadline, want a deadline")
	}
}

func TestRunInstaller_KillsTaskAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	task := newFakeTask(cancel)
	di := &DriverInstaller{logger: logging.SimpleLogger()}

	di.runInstaller(ctx, &fakeContainer{task: task})

	if diff := cmp.Diff([]syscall.Signal{syscall.SIGKILL}, task.signals); diff != "" {
		t.Errorf("signals sent to the task mismatch (-want +got):\n%s", diff)
	}
}

func TestRunInstaller_ReturnsWaitError(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	task := newFakeTask(cancel)
	di := &DriverInstaller{logger: logging.SimpleLogger()}

	err := di.runInstaller(ctx, &fakeContainer{task: task})

	if !errors.Is(err, context.Canceled) {
		t.Errorf("runInstaller() error = %v, want %v", err, context.Canceled)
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
