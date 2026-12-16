// Package gpu provides the devices information for cos-gpu-installer
package gpu

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"cos.googlesource.com/cos/tools.git/src/cmd/cos_gpu_installer/deviceinfo"
	"github.com/containerd/containerd"
	"github.com/containerd/containerd/cio"
	"github.com/containerd/containerd/namespaces"
	"github.com/containerd/containerd/oci"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
	"github.com/google/go-tpm-tools/launcher/registryauth"
	"github.com/google/go-tpm-tools/launcher/spec"
	"github.com/google/go-tpm-tools/proto/attest"
	"github.com/opencontainers/runtime-spec/specs-go"
)

const (
	installerContainerID = "tee-gpu-driver-installer-container"
	installerSnapshotID  = "tee-gpu-driver-installer-snapshot"
	// installerImageDigestRef includes InstallerDigest so that containerd
	// rejects a different manifest before it downloads any layers.
	installerImageDigestRef = InstallerImageRef + "@" + InstallerDigest
	// cleanupTimeout is the time limit to delete the installer container or task.
	cleanupTimeout = 10 * time.Second
)

// NvidiaSmiCmdOutput defines a function type for executing an NVIDIA SMI command
// and returning the raw byte output along with any error.
type NvidiaSmiCmdOutput func() ([]byte, error)

// DriverInstaller contains information about the GPU driver installer settings
type DriverInstaller struct {
	cdClient              *containerd.Client
	launchSpec            spec.LaunchSpec
	logger                logging.Logger
	httpClient            *http.Client
	prebuiltModulesDigest string
}

// NewDriverInstaller returns a DriverInstaller that uses httpClient to pull the installer image and download the driver artifacts.
func NewDriverInstaller(cdClient *containerd.Client, launchSpec spec.LaunchSpec, logger logging.Logger, httpClient *http.Client, prebuiltModulesDigest string) *DriverInstaller {
	return &DriverInstaller{
		cdClient:              cdClient,
		launchSpec:            launchSpec,
		logger:                logger,
		httpClient:            httpClient,
		prebuiltModulesDigest: prebuiltModulesDigest,
	}
}

// installerPullOpts passes no token because the registry allows anonymous pulls of the installer image.
func installerPullOpts(httpClient *http.Client) []containerd.RemoteOpt {
	return []containerd.RemoteOpt{containerd.WithPullUnpack, containerd.WithResolver(registryauth.Resolver("", httpClient))}
}

// InstallGPUDrivers installs the GPU driver on host machine using the cos-gpu-installer container.
// This function performs the same steps specified in this README file:
// https://pkg.go.dev/cos.googlesource.com/cos/tools.git@v0.0.0-20241008015903-8431fe581b1f/src/cmd/cos_gpu_installer#section-readme
// README specifies docker command where this function uses containerd for launching and managing the GPU driver installer container.
func (di *DriverInstaller) InstallGPUDrivers(ctx context.Context) error {
	err := remountAsExecutable(InstallationHostDir)
	if err != nil {
		return fmt.Errorf("failed to remount the installation directory: %v", err)
	}

	gpuType, err := deviceinfo.GetGPUTypeInfo(PciDevicesDir)
	if err != nil {
		return fmt.Errorf("failed to get the GPU type info: %v", err)
	}

	if err := checkGPUSupport(gpuType); err != nil {
		return err
	}

	if di.prebuiltModulesDigest == "" {
		return errors.New("prebuiltModulesDigest is not set; build the launcher with -ldflags -X")
	}
	buildID, err := readBuildID(osReleasePath)
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(artifactsHostDir); err != nil {
			di.logger.Warn(fmt.Sprintf("failed to remove %s: %v", artifactsHostDir, err))
		}
	}()
	if err := stageArtifacts(ctx, di.httpClient, di.logger, artifactsHostDir, artifactsBaseURL, buildID, NvDriverVer595_112_07Digest, di.prebuiltModulesDigest, downloadAttemptTimeout, downloadBackoffPolicy); err != nil {
		return fmt.Errorf("failed to stage GPU driver artifacts: %w", err)
	}

	ctx = namespaces.WithNamespace(ctx, namespaces.Default)
	di.logger.Info(fmt.Sprintf("COS GPU installer version : %s", installerImageDigestRef))
	image, err := di.cdClient.Pull(ctx, installerImageDigestRef, installerPullOpts(di.httpClient)...)
	if err != nil {
		return fmt.Errorf("failed to pull installer image: %v", err)
	}
	if err := verifyInstallerImageDigest(image, InstallerDigest); err != nil {
		return err
	}

	mounts := []specs.Mount{
		{
			Type:        "volume",
			Source:      "/dev",
			Destination: "/dev",
			Options:     []string{"rbind", "rw"},
		}, {
			Type:        "volume",
			Source:      "/",
			Destination: "/root",
			Options:     []string{"rbind", "rw"},
		},
	}

	hostname, err := os.Hostname()
	if err != nil {
		di.logger.Error(fmt.Sprintf("cannot get hostname: %v", err))
	}

	container, err := di.cdClient.NewContainer(
		ctx,
		installerContainerID,
		containerd.WithImage(image),
		containerd.WithNewSnapshot(installerSnapshotID, image),
		containerd.WithNewSpec(oci.WithImageConfig(image),
			oci.WithPrivileged,
			// To support confidential GPUs, the nvidia-persistenced process should be started before the GPU driver verification step.
			// It would not be possible to start the nvidia-persistenced process amidst GPU driver installation flow via cos_gpu_installer.
			// For this reason, the installer runs with --no-verify, which skips loading the kernel modules and verifying the driver.
			// The launcher does both after the container exits, starting nvidia-persistenced in between.
			oci.WithProcessArgs(installerArgs()...),
			oci.WithAllDevicesAllowed,
			oci.WithHostDevices,
			oci.WithMounts(mounts),
			oci.WithHostNamespace(specs.NetworkNamespace),
			oci.WithHostNamespace(specs.PIDNamespace),
			oci.WithHostHostsFile,
			oci.WithHostResolvconf,
			oci.WithEnv([]string{fmt.Sprintf("HOSTNAME=%s", hostname)})))
	if err != nil {
		return fmt.Errorf("failed to create GPU driver installer container: %v", err)
	}
	defer di.deleteContainer(ctx, container)

	if err := di.runInstaller(ctx, container); err != nil {
		return err
	}

	cmds := [][]string{
		{"/sbin/modprobe", "drm_kms_helper"},
		{"/sbin/insmod", "/var/lib/nvidia/drivers/nvidia.ko"},
		{"/sbin/insmod", "/var/lib/nvidia/drivers/nvidia-uvm.ko"},
		{"/sbin/insmod", "/var/lib/nvidia/drivers/nvidia-modeset.ko"},
		{"/sbin/insmod", "/var/lib/nvidia/drivers/nvidia-drm.ko"},
	}

	for _, cmdArgs := range cmds {
		cmd := exec.Command("sudo", cmdArgs...)
		if out, err := cmd.CombinedOutput(); err != nil {
			di.logger.Info(fmt.Sprintf("failed to run command %v: %v, output: %s", cmdArgs, err, string(out)))
		}
	}

	if err = launchNvidiaPersistencedProcess(di.logger); err != nil {
		return fmt.Errorf("failed to start nvidia-persistenced process: %v", err)
	}

	nvidiaSmiVerifyCmd := NvidiaSmiOutputFunc()
	if err = verifyDriverInstallation(nvidiaSmiVerifyCmd); err != nil {
		return fmt.Errorf("failed to verify GPU driver installation: %v", err)
	}

	if gpuType == deviceinfo.B200 {
		topologyVerificationCmd := NvidiaSmiOutputFunc("topo", "-m")
		if err = verifyDriverInstallation(topologyVerificationCmd); err != nil {
			return fmt.Errorf("failed to verify Multi GPU topology: %v", err)
		}
	}

	di.logger.Info("GPU driver installation completed successfully")
	return nil
}

// runInstaller runs the installer container until it exits.
func (di *DriverInstaller) runInstaller(ctx context.Context, container containerd.Container) error {
	task, err := container.NewTask(ctx, cio.NewCreator(cio.WithStdio))
	if err != nil {
		return fmt.Errorf("failed to create GPU driver installation task: %v", err)
	}
	defer di.deleteTask(ctx, task)

	statusC, err := task.Wait(ctx)
	if err != nil {
		return fmt.Errorf("failed to wait for GPU driver installation task: %v", err)
	}

	if err := task.Start(ctx); err != nil {
		return fmt.Errorf("failed to start GPU driver installation task: %v", err)
	}

	status := <-statusC
	code, _, err := status.Result()
	if err != nil {
		return fmt.Errorf("failed to get the exit status of the GPU driver installation task: %w", err)
	}

	if code != 0 {
		di.logger.Error(fmt.Sprintf("GPU driver installation task ended and returned non-zero status code %d", code))
		return fmt.Errorf("GPU driver installation task ended with non-zero status code %d", code)
	}
	return nil
}

// deleteContainer deletes the installer container even if ctx is canceled.
func (di *DriverInstaller) deleteContainer(ctx context.Context, container containerd.Container) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := container.Delete(cleanupCtx, containerd.WithSnapshotCleanup); err != nil {
		di.logger.Error("failed to delete GPU driver installer container", "err", err.Error())
	}
}

// deleteTask kills and deletes the installer task even if ctx is canceled.
// The task can still run after ctx is canceled.
func (di *DriverInstaller) deleteTask(ctx context.Context, task containerd.Task) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if _, err := task.Delete(cleanupCtx, containerd.WithProcessKill); err != nil {
		di.logger.Error("failed to delete GPU driver installation task", "err", err.Error())
	}
}

func verifyInstallerImageDigest(image containerd.Image, referenceDigest string) error {
	installerDigest := image.Target().Digest.String()
	if installerDigest != referenceDigest {
		return fmt.Errorf("cos_gpu_installer image digest verification failed - expected : %s, actual : %s", referenceDigest, installerDigest)
	}
	return nil
}

func remountAsExecutable(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create dir %q: %v", dir, err)
	}
	if err := exec.Command("mount", "--bind", dir, dir).Run(); err != nil {
		return fmt.Errorf("failed to create bind mount at %q: %v", dir, err)
	}
	if err := exec.Command("mount", "-o", "remount,exec", dir).Run(); err != nil {
		return fmt.Errorf("failed to remount %q: %v", dir, err)
	}
	return nil
}

func verifyDriverInstallation(nvidiaSmiVerifyCmd NvidiaSmiCmdOutput) error {
	if _, err := nvidiaSmiVerifyCmd(); err != nil {
		return fmt.Errorf("failed to verify GPU driver installation : %v", err)
	}
	return nil
}

func setGPUStateToReady(nvidiaSmiSetGPUStateCmd NvidiaSmiCmdOutput) error {
	if _, err := nvidiaSmiSetGPUStateCmd(); err != nil {
		return fmt.Errorf("failed to set the GPU state to ready: %v", err)
	}
	return nil
}

// QueryCCMode executes nvidia-smi to determine the current Confidential Computing (CC) mode status of the GPU.
// If DEVTOOLS mode is enabled, it would override CC mode as DEVTOOLS. DEVTOOLS mode would be enabled only when CC mode is ON.
func QueryCCMode(ccModeCmd, devToolsCmd NvidiaSmiCmdOutput) (attest.GPUDeviceCCMode, error) {
	ccMode := attest.GPUDeviceCCMode_UNSET
	ccModeOutput, err := ccModeCmd()
	if err != nil {
		return attest.GPUDeviceCCMode_UNSET, err
	}

	devToolsOutput, err := devToolsCmd()
	if err != nil {
		return attest.GPUDeviceCCMode_UNSET, err
	}

	if strings.Contains(strings.ToLower(string(ccModeOutput)), "cc status: on") {
		ccMode = attest.GPUDeviceCCMode_ON
	} else if strings.Contains(strings.ToLower(string(ccModeOutput)), "cc status: off") {
		ccMode = attest.GPUDeviceCCMode_OFF
	}

	if ccMode == attest.GPUDeviceCCMode_ON && strings.Contains(strings.ToLower(string(devToolsOutput)), "devtools mode: on") {
		ccMode = attest.GPUDeviceCCMode_DEVTOOLS
	}

	return ccMode, nil
}

func launchNvidiaPersistencedProcess(logger logging.Logger) error {
	nvidiaPersistencedCmd := fmt.Sprintf("%s/bin/nvidia-persistenced", InstallationHostDir)
	logger.Info("Starting nvidia-persistenced process")
	if err := exec.Command(nvidiaPersistencedCmd).Run(); err != nil {
		return fmt.Errorf("failed to launch nvidia-persistenced daemon: %v", err)
	}
	logger.Info("nvidia-persistenced daemon successfully started")
	return nil
}

// NvidiaSmiOutputFunc returns a function which executes the nvidia-smi command with the given arguments
// and returns the raw byte output and any error.
func NvidiaSmiOutputFunc(args ...string) NvidiaSmiCmdOutput {
	var cmdPath string

	builtInPath := fmt.Sprintf("%s/bin/nvidia-smi", BuiltInInstallation620_70_10HostDir)
	if _, err := os.Stat(builtInPath); err == nil {
		cmdPath = builtInPath
	} else {
		cmdPath = fmt.Sprintf("%s/bin/nvidia-smi", InstallationHostDir)
	}

	return func() ([]byte, error) {
		if _, err := os.Stat(cmdPath); os.IsNotExist(err) {
			return nil, fmt.Errorf("nvidia-smi not found in any expected directory")
		}
		return exec.Command(cmdPath, args...).Output()
	}
}

// checkGPUSupport checks if the detected GPU hardware is supported for Confidential Computing.
func checkGPUSupport(gpuType deviceinfo.GPUType) error {
	switch gpuType {
	case deviceinfo.B200:
	case deviceinfo.H100:
	case deviceinfo.RTX_PRO_6000:
	case deviceinfo.NO_GPU:
		return fmt.Errorf("failed to get the GPU type info: no GPU detected")
	case deviceinfo.Others:
		return fmt.Errorf("failed to get the GPU type info: unrecognized GPU")
	default:
		return fmt.Errorf("unsupported GPU type %s for Confidential Computing (only supported for H100[a3-highgpu-1g], B200[a4-highgpu-8g], and RTX PRO 6000[g4-standard-48])", gpuType.String())
	}
	return nil
}
