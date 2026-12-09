package gpu

const (
	// InstallationHostDir is the directory where gpu drivers will be installed on the host machine.
	InstallationHostDir = "/var/lib/nvidia"
	// BuiltInInstallation610_57_04HostDir is the pre-installed directory.
	BuiltInInstallation610_57_04HostDir = "/opt/nvidia/610.57.04"
	// BuiltInInstallationRootDir is the directory that holds pre-installed GPU
	// drivers, one subdirectory per driver version (for example /opt/nvidia/620.06).
	BuiltInInstallationRootDir = "/opt/nvidia"
	// InstallationContainerDir is the directory where gpu drivers will be available on the workload container.
	InstallationContainerDir = "/usr/local/nvidia"
	// InstallerImageRef is the hardcoded image reference for cos_gpu_installer
	InstallerImageRef = "us.gcr.io/cos-cloud/cos-gpu-installer:v2.8.1"
	// InstallerDigest is the expected digest for cos_gpu_installer:v2.8.1
	InstallerDigest = "sha256:e6a7c674f24fc54a84dd9c5182902a0c69cba374a80cecc2dd6d44e49a3f919a"
	// NvDriverVer595_112_07 is the version string for the driver
	NvDriverVer595_112_07 = "595.112.07"
	// NvDriverVer595_112_07Digest is driver run file digest downloaded from
	// cos-nvidia-gpu-drivers/sha256/NVIDIA-Linux-x86_64-595.112.07.run.sha256
	NvDriverVer595_112_07Digest = "1a38ecd538a2da6232a7330184063af59e9fc946c908cca555bd07909848b9f0"
	// NvDriverVer595_112_07Runfile is the driver run file name
	NvDriverVer595_112_07Runfile = "NVIDIA-Linux-x86_64-595.112.07.run"
	// PciDevicesDir is the directory containing PCI devices.
	PciDevicesDir = "/sys/bus/pci/devices"
)
