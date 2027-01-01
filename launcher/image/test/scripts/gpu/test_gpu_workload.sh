 #!/bin/bash
set -euo pipefail
source util/read_serial.sh

# If not provided, look up the zone by VM name.
ZONE=${2:-}
EXPECTED_DRIVER_VERSION=${3:-}
EXPECTED_GPU_TYPE=${4:-}
if [ -z "$ZONE" ]; then
  ZONE=$(gcloud compute instances list --filter="name=$1" --format='value(zone.basename())')
fi

# This test requires the workload to run and printing
# corresponding messages to the serial console.
SERIAL_OUTPUT=$(read_serial $1 $ZONE) 
print_serial=false

# CUDA sample workload code : https://github.com/NVIDIA/cuda-samples/blob/master/Samples/0_Introduction/vectorAdd/vectorAdd.cu#L176
if echo $SERIAL_OUTPUT | grep -q 'Test PASSED'
then
    echo "- GPU workload running verified"
else
    echo "FAILED: GPU workload not running"
    echo 'TEST FAILED.' > /workspace/status.txt
    print_serial=true
fi

if echo $SERIAL_OUTPUT | grep -q 'Successfully measured device attestation binding events and enabled ready states'
then
    echo "- GPU attestation collection verified"
else
    echo "FAILED: GPU attestation not collected"
    echo 'TEST FAILED.' > /workspace/status.txt
    print_serial=true
fi

if [ -n "$EXPECTED_DRIVER_VERSION" ] || [ -n "$EXPECTED_GPU_TYPE" ]; then
    if [ -z "$EXPECTED_DRIVER_VERSION" ] || [ -z "$EXPECTED_GPU_TYPE" ]; then
        echo "FAILED: Both expected driver version and GPU type must be provided (got version='$EXPECTED_DRIVER_VERSION', gpu='$EXPECTED_GPU_TYPE')"
        echo 'TEST FAILED.' > /workspace/status.txt
    else
        EXPECTED_DRIVER_LOG="Installing GPU driver ${EXPECTED_DRIVER_VERSION} for ${EXPECTED_GPU_TYPE}"
        if grep -Fq -- "$EXPECTED_DRIVER_LOG" <<< "$SERIAL_OUTPUT"
        then
            echo "- GPU driver installation verified (${EXPECTED_DRIVER_VERSION} for ${EXPECTED_GPU_TYPE})"
        else
            echo "FAILED: Expected log not found: ${EXPECTED_DRIVER_LOG}"
            echo 'TEST FAILED.' > /workspace/status.txt
            print_serial=true
        fi
    fi
fi

if $print_serial; then
    echo "$SERIAL_OUTPUT"
fi