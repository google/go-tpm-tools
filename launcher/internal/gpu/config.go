package gpu

import (
	"encoding/hex"
	"fmt"
	"strings"

	"cos.googlesource.com/cos/tools.git/src/cmd/cos_gpu_installer/deviceinfo"
)

const (
	// InstallationHostDir is the directory where gpu drivers will be installed on the host machine.
	InstallationHostDir = "/var/lib/nvidia"
	// BuiltInInstallation620_70_10HostDir is the pre-installed directory.
	BuiltInInstallation620_70_10HostDir = "/opt/nvidia/620.70.10"
	// BuiltInInstallationRootDir is the directory that holds pre-installed GPU
	// drivers, one subdirectory per driver version (for example /opt/nvidia/620.06).
	BuiltInInstallationRootDir = "/opt/nvidia"
	// InstallationContainerDir is the directory where gpu drivers will be available on the workload container.
	InstallationContainerDir = "/usr/local/nvidia"
	// InstallerImageRef is the hardcoded image reference for cos_gpu_installer
	InstallerImageRef = "us.gcr.io/cos-cloud/cos-gpu-installer:v2.8.1"
	// InstallerDigest is the expected digest for cos_gpu_installer:v2.8.1
	InstallerDigest = "sha256:e6a7c674f24fc54a84dd9c5182902a0c69cba374a80cecc2dd6d44e49a3f919a"
	// NvDriverVer595_58_03 is the version string for the H100 driver.
	// H100 remains on 595.58.03 until Intel Trust Authority (ITA) supports
	// NRAS v4 claims_version 4.0 required by 595.112.07's NVDAOD v2 format.
	NvDriverVer595_58_03 = "595.58.03"
	// NvDriverVer595_58_03Digest is the driver runfile digest downloaded from
	// cos-nvidia-gpu-drivers/sha256/NVIDIA-Linux-x86_64-595.58.03.run.sha256
	NvDriverVer595_58_03Digest = "8c0d4f967b7932c4ab5714272aee8103392b0a702c92afa555176d36205829f9"
	// NvDriverVer595_112_07 is the version string for the driver
	NvDriverVer595_112_07 = "595.112.07"
	// NvDriverVer595_112_07Digest is driver run file digest downloaded from
	// cos-nvidia-gpu-drivers/sha256/NVIDIA-Linux-x86_64-595.112.07.run.sha256
	NvDriverVer595_112_07Digest = "1a38ecd538a2da6232a7330184063af59e9fc946c908cca555bd07909848b9f0"
	// PciDevicesDir is the directory containing PCI devices.
	PciDevicesDir = "/sys/bus/pci/devices"
)

// PrebuiltModulesDigests holds the build-time SHA-256 digests of the COS
// prebuilt GPU kernel modules archives injected via -ldflags -X.
type PrebuiltModulesDigests struct {
	Driver595_58_03  string
	Driver595_112_07 string
}

type driverConfig struct {
	version        string
	runfile        string
	runfileDigest  string
	prebuiltFile   string
	prebuiltDigest string
}

func isValidSHA256Hex(digest string) bool {
	if len(digest) != 64 || strings.ToLower(digest) != digest {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// selectDriverConfig resolves and validates the pinned driver artifacts and
// build-time prebuilt modules digest for a supported Confidential Computing GPU.
func selectDriverConfig(gpuType deviceinfo.GPUType, digests PrebuiltModulesDigests) (driverConfig, error) {
	var cfg driverConfig
	switch gpuType {
	case deviceinfo.H100:
		cfg = driverConfig{version: NvDriverVer595_58_03, runfileDigest: NvDriverVer595_58_03Digest, prebuiltDigest: digests.Driver595_58_03}
	case deviceinfo.RTX_PRO_6000, deviceinfo.B200:
		cfg = driverConfig{version: NvDriverVer595_112_07, runfileDigest: NvDriverVer595_112_07Digest, prebuiltDigest: digests.Driver595_112_07}
	case deviceinfo.NO_GPU:
		return driverConfig{}, fmt.Errorf("failed to get the GPU type info: no GPU detected")
	case deviceinfo.Others:
		return driverConfig{}, fmt.Errorf("failed to get the GPU type info: unrecognized GPU")
	default:
		return driverConfig{}, fmt.Errorf("unsupported GPU type %s for Confidential Computing (only supported for H100[a3-highgpu-1g], B200[a4-highgpu-8g], and RTX PRO 6000[g4-standard-48])", gpuType.String())
	}
	if cfg.prebuiltDigest == "" {
		return driverConfig{}, fmt.Errorf("prebuiltModulesDigest for driver %s is not set; build the launcher with -ldflags -X", cfg.version)
	}
	if !isValidSHA256Hex(cfg.runfileDigest) {
		return driverConfig{}, fmt.Errorf("invalid runfile SHA-256 digest configured for driver %s", cfg.version)
	}
	if !isValidSHA256Hex(cfg.prebuiltDigest) {
		return driverConfig{}, fmt.Errorf("invalid prebuiltModulesDigest configured for driver %s", cfg.version)
	}
	cfg.runfile = "NVIDIA-Linux-x86_64-" + cfg.version + ".run"
	cfg.prebuiltFile = "nvidia-drivers-" + cfg.version + ".tgz"
	return cfg, nil
}
