#!/bin/bash
set -euo pipefail
source util/read_serial.sh

vm="${1:?usage: test_debug_not_terminating.sh <vm_name> <zone>}"
zone="${2:?usage: test_debug_not_terminating.sh <vm_name> <zone>}"

readonly EXIT_MARKER='msg="TEE container launcher exiting"'
readonly HOLD_EXIT='msg="TEE container launcher exiting" exit_code=4 exit_msg="VM remains running"'
readonly HOLD_MARKER='exit_script: keeping VM running (exit status 4)'

serial_out=$(read_serial "$vm" "$zone" "$HOLD_MARKER" "1 minute")
vm_status=$(gcloud compute instances describe "$vm" --zone="$zone" --format="value(status)" 2>/dev/null || true)

failed=0
if awk -v marker="$EXIT_MARKER" -v hold="$HOLD_EXIT" '
    index($0, marker) && !index($0, hold) { found = 1 }
    END { exit !found }
' <<< "$serial_out"; then
    echo 'FAILED: unexpected launcher exit'
    failed=1
elif [[ "$serial_out" == *"$HOLD_EXIT"* ]]; then
    echo '- launcher exited with exit_code=4 (VM remains running)'
else
    echo 'FAILED: missing launcher hold exit log'
    failed=1
fi

if [[ "$serial_out" == *"$HOLD_MARKER"* ]]; then
    echo '- exit_script completion marker verified'
else
    echo 'FAILED: missing exit_script completion marker'
    failed=1
fi

if [[ "$vm_status" == "RUNNING" ]]; then
    echo '- GCE VM status is RUNNING'
else
    echo "FAILED: expected GCE VM status RUNNING, got '${vm_status}'"
    failed=1
fi

if [[ "$failed" -ne 0 ]]; then
    echo 'TEST FAILED: debug VM termination check failed' >> /workspace/status.txt
    printf '%s\n' "$serial_out"
fi
