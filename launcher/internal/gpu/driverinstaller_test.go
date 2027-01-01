package gpu

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"cos.googlesource.com/cos/tools.git/src/cmd/cos_gpu_installer/deviceinfo"
	"github.com/containerd/containerd"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
	"github.com/google/go-tpm-tools/launcher/spec"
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

func TestSelectDriverConfig(t *testing.T) {
	h100Dig, bwDig := strings.Repeat("a", 64), strings.Repeat("b", 64)
	all := PrebuiltModulesDigests{Driver595_58_03: h100Dig, Driver595_112_07: bwDig}
	tests := []struct {
		name      string
		gpuType   deviceinfo.GPUType
		digests   PrebuiltModulesDigests
		wantVer   string
		wantRun   string
		wantMod   string
		errSubstr string
	}{
		{"H100 supported", deviceinfo.H100, all, NvDriverVer595_58_03, NvDriverVer595_58_03Digest, h100Dig, ""},
		{"B200 supported", deviceinfo.B200, all, NvDriverVer595_112_07, NvDriverVer595_112_07Digest, bwDig, ""},
		{"RTX PRO 6000 supported", deviceinfo.RTX_PRO_6000, all, NvDriverVer595_112_07, NvDriverVer595_112_07Digest, bwDig, ""},
		{"Unrecognized GPU (Others)", deviceinfo.Others, all, "", "", "", "failed to get the GPU type info: unrecognized GPU"},
		{"Unsupported GPU (T4)", deviceinfo.T4, all, "", "", "", "unsupported GPU type NVIDIA_TESLA_T4 for Confidential Computing (only supported for H100[a3-highgpu-1g], B200[a4-highgpu-8g], and RTX PRO 6000[g4-standard-48])"},
		{"No GPU", deviceinfo.NO_GPU, all, "", "", "", "failed to get the GPU type info: no GPU detected"},
		{"Missing H100 digest", deviceinfo.H100, PrebuiltModulesDigests{Driver595_112_07: bwDig}, "", "", "", "prebuiltModulesDigest for driver 595.58.03 is not set"},
		{"Missing 595.112.07 digest", deviceinfo.RTX_PRO_6000, PrebuiltModulesDigests{Driver595_58_03: h100Dig}, "", "", "", "prebuiltModulesDigest for driver 595.112.07 is not set"},
		{"Malformed digest", deviceinfo.H100, PrebuiltModulesDigests{Driver595_58_03: "bad"}, "", "", "", "invalid prebuiltModulesDigest configured for driver 595.58.03"},
		{"Uppercase digest", deviceinfo.B200, PrebuiltModulesDigests{Driver595_112_07: strings.ToUpper(bwDig)}, "", "", "", "invalid prebuiltModulesDigest configured for driver 595.112.07"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := selectDriverConfig(tt.gpuType, tt.digests)
			if tt.errSubstr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errSubstr) {
					t.Errorf("selectDriverConfig(%v) error = %v, expected to contain %q", tt.gpuType, err, tt.errSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("selectDriverConfig(%v) error = %v, want nil", tt.gpuType, err)
			}
			want := driverConfig{
				version:        tt.wantVer,
				runfile:        "NVIDIA-Linux-x86_64-" + tt.wantVer + ".run",
				runfileDigest:  tt.wantRun,
				prebuiltFile:   "nvidia-drivers-" + tt.wantVer + ".tgz",
				prebuiltDigest: tt.wantMod,
			}
			if got != want {
				t.Errorf("selectDriverConfig(%v) = %+v, want %+v", tt.gpuType, got, want)
			}
		})
	}
}

func TestInstallGPUDriversEarlyReject(t *testing.T) {
	all := PrebuiltModulesDigests{Driver595_58_03: strings.Repeat("a", 64), Driver595_112_07: strings.Repeat("b", 64)}
	tests := []struct {
		name      string
		pciDir    string
		digests   PrebuiltModulesDigests
		errSubstr string
	}{
		{"no GPU", t.TempDir(), all, "failed to get the GPU type info: no GPU detected"},
		{"missing H100 digest", writeFakePCIDevice(t, deviceinfo.NvidiaVendorID, h100DeviceID), PrebuiltModulesDigests{Driver595_112_07: all.Driver595_112_07}, "prebuiltModulesDigest for driver 595.58.03 is not set"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			transport := &recordingTransport{}
			di := NewDriverInstaller(nil, spec.LaunchSpec{}, logging.NullLogger(), &http.Client{Transport: transport}, tc.digests)
			di.pciDevicesDir = tc.pciDir

			if err := di.InstallGPUDrivers(t.Context()); err == nil || !strings.Contains(err.Error(), tc.errSubstr) {
				t.Errorf("InstallGPUDrivers() error = %v, want substring %q", err, tc.errSubstr)
			}
			if len(transport.hosts) != 0 {
				t.Errorf("InstallGPUDrivers() made unexpected HTTP requests to %v", transport.hosts)
			}
		})
	}
}
