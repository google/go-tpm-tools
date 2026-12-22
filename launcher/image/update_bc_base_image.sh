#!/usr/bin/env bash
#
# Exports base and debug Bowcaster images to Cloud Storage, computes their
# SHA-256 digests and guest OS features, and prints the substitutions for
# launcher/cloudbuild.yaml.

set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <base-image-name> <debug-image-name>" >&2
  exit 1
fi

BASE_IMAGE="$1"
DEBUG_IMAGE="$2"
PROJECT="confidential-space-images-dev"
BUCKET="${PROJECT}_raw-images"

export_and_hash() {
  local image="$1"
  local tarball="gs://${BUCKET}/${image}.tar.gz"

  echo "==> Exporting ${image} to ${tarball}..." >&2
  gcloud compute images export \
    --project="${PROJECT}" \
    --image-project="${PROJECT}" \
    --image="${image}" \
    --destination-uri="${tarball}" \
    --zone="us-west1-a" >&2

  echo "==> Computing SHA-256 for ${tarball}..." >&2
  gcloud storage cat "${tarball}" | sha256sum | awk '{print $1}'
}

fetch_features() {
  local image="$1"
  local features

  echo "==> Fetching guest OS features for ${image}..." >&2
  features="$(
    gcloud compute images describe "${image}" \
      --project="${PROJECT}" \
      --format='value(guestOsFeatures[].type.list())' \
      | tr ',;' '\n' \
      | awk 'NF && $0 != "FEATURE_TYPE_UNSPECIFIED" && $0 != "SECURE_BOOT"' \
      | LC_ALL=C sort -u \
      | paste -sd, -
  )"
  if [[ -z "${features}" ]]; then
    echo "Failed to fetch guest OS features for ${image}" >&2
    return 1
  fi
  printf '%s\n' "${features}"
}

BASE_SHA="$(export_and_hash "${BASE_IMAGE}")"
BASE_FEATURES="$(fetch_features "${BASE_IMAGE}")"
DEBUG_SHA="$(export_and_hash "${DEBUG_IMAGE}")"
DEBUG_FEATURES="$(fetch_features "${DEBUG_IMAGE}")"

cat <<EOF

Substitutions for launcher/cloudbuild.yaml:

  '_BC_BASE_IMAGE': '${BASE_IMAGE}'
  '_BC_BASE_IMAGE_SHA256': '${BASE_SHA}'
  '_BC_BASE_IMAGE_GUEST_OS_FEATURES': '${BASE_FEATURES}'
  '_BC_DEBUG_IMAGE': '${DEBUG_IMAGE}'
  '_BC_DEBUG_IMAGE_SHA256': '${DEBUG_SHA}'
  '_BC_DEBUG_IMAGE_GUEST_OS_FEATURES': '${DEBUG_FEATURES}'
EOF
