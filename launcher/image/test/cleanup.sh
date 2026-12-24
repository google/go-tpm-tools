#!/bin/bash
# cleanup.sh <VM_NAME> [<ZONE>]
set -euo pipefail

if [ $CLEANUP != "true" ]; then
  echo "NOT cleaning up."
  exit 0
fi
echo "Cleaning up."

VM_NAME=$1
# Empty URL means the VM was already deleted.
VM_URL=$(gcloud compute instances list --filter="name=$VM_NAME" --uri)
if [ -z "$VM_URL" ]; then
  echo "VM $VM_NAME already deleted."
  exit 0
fi

echo "Deleting VM $VM_URL"
# gcloud compute instances delete lacks --async. REST returns once accepted.
curl -sSf -X DELETE -H "Authorization: Bearer $(gcloud auth print-access-token)" "$VM_URL"
