#!/bin/bash

readonly OEM_PATH='/usr/share/oem'
readonly CS_PATH="${OEM_PATH}/confidential_space"
readonly EXPERIMENTS_BINARY="confidential_space_experiments"

copy_launcher() {
  cp launcher "${CS_PATH}/cs_container_launcher"
}

copy_google_roots() {
  cp google_roots.pem "${OEM_PATH}/google_roots.pem"
}
copy_experiment_client() {
  # DownloadExpBinary creates the file at EXPERIMENTS_BINARY.
  cp $EXPERIMENTS_BINARY "${CS_PATH}/${EXPERIMENTS_BINARY}"
  chmod +x "${CS_PATH}/${EXPERIMENTS_BINARY}"
}

setup_launcher_systemd_unit() {
  cp container-runner.service "${CS_PATH}/container-runner.service"
  cp exit_script.sh "${CS_PATH}/exit_script.sh"
}

copy_cni_config() {
  cp 10-workload.conf "${CS_PATH}/10-workload.conf"
}

append_cmdline() {
  local arg="$1"
  if [[ ! -d /mnt/disks/efi ]]; then
    mkdir /mnt/disks/efi
  fi
  # ChromiumOS / COS GPT disk layout uses partition 12 for the EFI System
  # Partition (https://chromium.googlesource.com/chromiumos/docs/+/HEAD/disk_format.md).
  mount "$(rootdev -s -d)12" /mnt/disks/efi
  sed -i -e "s|cros_efi|cros_efi ${arg}|g" /mnt/disks/efi/efi/boot/grub.cfg
  umount /mnt/disks/efi
}

disable_unit() {
  append_cmdline "systemd.mask=$1"
}

enable_unit() {
  append_cmdline "systemd.wants=$1"
}

configure_entrypoint() {
  cp "$1" "${OEM_PATH}/entrypoint.sh"
  chmod +x "${OEM_PATH}/entrypoint.sh"
  # Run entrypoint.sh via systemd-run-generator instead of cloud-init.
  # Keep the system running after kernel-command-line.service completes.
  append_cmdline "systemd.run=${OEM_PATH}/entrypoint.sh"
  append_cmdline "systemd.run_success_action=none"
  append_cmdline "systemd.run_failure_action=none"
}

disable_cloud_init() {
  # Disable cloud-init-generator (ds-identify) and all cloud-init systemd units
  # via ConditionKernelCommandLine=!cloud-init=disabled.
  append_cmdline "cloud-init=disabled"
}

disable_cloud_init_systemd_units() {
  disable_unit "cloud-init-local.service"
  disable_unit "cloud-init.service"
  disable_unit "cloud-config.service"
  disable_unit "cloud-final.service"
  disable_unit "cloud-init.target"
  disable_unit "cloud-config.target"
  disable_unit "cloud-init-hotplugd.service"
  disable_unit "cloud-init-hotplugd.socket"
  disable_unit "var-lib-cloud.mount"
}

configure_necessary_systemd_units() {
  # Include basic services.
  enable_unit "basic.target"

  # gcr-wait-online.service is WantedBy=gcr-online.target.
  # The hostname gcr.io does not resolve until systemd-resolved is enabled.
  enable_unit "systemd-resolved.service"

  # Dependencies of container-runner.service.
  enable_unit "network-online.target"
  enable_unit "gcr-online.target"

}

configure_cloud_logging() {
  # Copy CS-specific fluent-bit config to OEM partition.
  cp fluent-bit-cs.conf "${CS_PATH}"
  cp parsers-cs.conf "${CS_PATH}"
}

configure_node_problem_detector() {
  # Copy CS-specific node-problem-detector configs to OEM partition.
  cp nodeproblemdetector/system-stats-monitor-cs.json "${CS_PATH}"
  cp nodeproblemdetector/boot-disk-size-consistency-monitor-cs.json "${CS_PATH}"
  cp nodeproblemdetector/docker-monitor-cs.json "${CS_PATH}"
  cp nodeproblemdetector/kernel-monitor-cs.json "${CS_PATH}"
  cp nodeproblemdetector/node-problem-detector-roots.conf "${CS_PATH}"
}

configure_systemd_units_for_debug() {
  configure_cloud_logging
  configure_node_problem_detector

  # systemd-run-generator redirects default.target to kernel-command-line.target;
  # pull in multi-user.target so debug services (sshd, docker, guest agent) start.
  enable_unit "multi-user.target"

  disable_cloud_init_systemd_units
  disable_unit "konlet-startup.service"
}
configure_systemd_units_for_hardened() {
  configure_necessary_systemd_units
  configure_cloud_logging
  configure_node_problem_detector
  # systemd-run-generator sets default.target to kernel-command-line.target,
  # which runs entrypoint.sh without pulling in multi-user.target.

  disable_unit "var-lib-docker.mount"
  disable_unit "docker.service"
  disable_unit "google-guest-agent.service"
  disable_unit "google-osconfig-init.service"
  disable_unit "google-osconfig-agent.service"
  disable_unit "google-startup-scripts.service"
  disable_unit "google-shutdown-scripts.service"
  disable_unit "google-guest-agent-manager.service"
  disable_unit "google-guest-compat-manager.service"
  disable_unit "google-oslogin-cache.service"
  disable_unit "konlet-startup.service"
  disable_unit "crash-reporter.service"
  disable_unit "device_policy_manager.service"
  disable_unit "sshd.service"
  disable_unit "var-lib-toolbox.mount"
}

main() {
  mount -o remount,rw ${OEM_PATH}
  mkdir ${CS_PATH}

  # Install container launcher entrypoint.
  configure_entrypoint "entrypoint.sh"
  # Disable cloud-init on kernel command line.
  disable_cloud_init
  # Install experiment client.
  copy_experiment_client
  # Install container launcher.
  copy_launcher
  # Copy Google Root bundle.
  copy_google_roots
  setup_launcher_systemd_unit
  copy_cni_config
  # Minimum required COS version for 'e': cos-dev-105-17222-0-0.
  # Minimum required COS version for 'm': cos-dev-113-18203-0-0.
  append_cmdline "cos.protected_stateful_partition=m"
  # Increase wait timeout of the protected stateful partition.
  append_cmdline "systemd.default_timeout_start_sec=900s"

  if [[ "${IMAGE_ENV}" == "debug" ]]; then
    configure_systemd_units_for_debug
    append_cmdline "confidential-space.hardened=false"
  elif [[ "${IMAGE_ENV}" == "hardened" ]]; then
    configure_systemd_units_for_hardened
    append_cmdline "confidential-space.hardened=true"
  else
    echo "Unknown image env: ${IMAGE_ENV}." \
         "Only 'debug' and 'hardened' are supported."
    exit 1
  fi

  # Make sure cache is flushed for the OEM partition.
  sync ${OEM_PATH}

  # Remount as read-only to avoid unexpected changes
  mount -o remount,ro ${OEM_PATH}

  # Verify the content before the OEM sealing step.
  ls -lh ${CS_PATH}
  ls -lh ${OEM_PATH}
}

main
