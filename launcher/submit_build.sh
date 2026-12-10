#!/usr/bin/env bash
set -euo pipefail

SA_ARGS=()
if [ -n "${_BUILD_SERVICE_ACCOUNT:-}" ]; then
  SA_ARGS+=(--service-account="projects/${PROJECT_ID}/serviceAccounts/${_BUILD_SERVICE_ACCOUNT}")
fi

exec gcloud builds submit ${SA_ARGS[@]+"${SA_ARGS[@]}"} "$@"
