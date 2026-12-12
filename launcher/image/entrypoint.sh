#!/bin/bash

disable_cloud_init() {
  # Defense-in-depth alongside kernel cmdline cloud-init=disabled:
  # mark cloud-init disabled, mask all cloud-init systemd units, and
  # neutralize cloud-init binaries so they cannot be invoked directly.
  mkdir -p /etc/cloud
  touch /etc/cloud/cloud-init.disabled

  local unit
  for unit in \
    cloud-init-local.service \
    cloud-init.service \
    cloud-init-network.service \
    cloud-init-main.service \
    cloud-config.service \
    cloud-final.service \
    cloud-init.target \
    cloud-config.target \
    cloud-init-hotplugd.service \
    cloud-init-hotplugd.socket; do
    ln -sf /dev/null "/etc/systemd/system/${unit}"
  done

  local bin
  for bin in \
    /usr/bin/cloud-init \
    /usr/bin/cloud-id \
    /usr/bin/cloud-init-per \
    /usr/share/cloud/rerun-cloudinit.sh; do
    if [[ -e "${bin}" ]]; then
      mount --bind /dev/null "${bin}"
    fi
  done
}

main() {
  disable_cloud_init

  # Copy service files.
  cp /usr/share/oem/confidential_space/container-runner.service /etc/systemd/system/container-runner.service
  # Setup CNI config
  mkdir -p /etc/cni/net.d
  cp /usr/share/oem/confidential_space/10-workload.conf /etc/cni/net.d/10-workload.conf
  # Override default fluent-bit config.
  cp /usr/share/oem/confidential_space/fluent-bit-cs.conf /etc/fluent-bit/fluent-bit.conf
  cp /usr/share/oem/confidential_space/parsers-cs.conf /etc/fluent-bit/parsers-cs.conf

  # Override default system-stats-monitor.json for node-problem-detector.
  cp /usr/share/oem/confidential_space/system-stats-monitor-cs.json /etc/node_problem_detector/system-stats-monitor.json
  # Override default boot-disk-size-consistency-monitor.json for node-problem-detector.
  cp /usr/share/oem/confidential_space/boot-disk-size-consistency-monitor-cs.json /etc/node_problem_detector/boot-disk-size-consistency-monitor.json
  # Override default docker-monitor.json for node-problem-detector.
  cp /usr/share/oem/confidential_space/docker-monitor-cs.json /etc/node_problem_detector/docker-monitor.json
  # Override default kernel-monitor.json for node-problem-detector.
  cp /usr/share/oem/confidential_space/kernel-monitor-cs.json /etc/node_problem_detector/kernel-monitor.json
  # Make node-problem-detector trust only the pinned Google root bundle.
  mkdir -p /etc/systemd/system/node-problem-detector.service.d
  cp /usr/share/oem/confidential_space/node-problem-detector-roots.conf /etc/systemd/system/node-problem-detector.service.d/roots.conf
  systemctl daemon-reload
  systemctl enable container-runner.service
  systemctl restart fluent-bit.service
  systemctl start container-runner.service
}

main
