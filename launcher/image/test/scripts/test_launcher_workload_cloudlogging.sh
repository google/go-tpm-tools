 #!/bin/bash
set -euo pipefail
source util/read_cloud_logging.sh

readonly MAX_WAIT_SECONDS=300
readonly INTERVAL_SECONDS=5
readonly DEADLINE=$(( $(date +%s) + MAX_WAIT_SECONDS ))

# Each entry is "ere_pattern|pass_message|fail_message".
readonly -a CHECKS=(
    'Workload running|- workload running verified|FAILED: workload not running'
    'Workload args: \[/main newCmd\]|- arguments verified|FAILED: arguments not verified'
    'env_bar=val_bar|- env_bar env var verified|FAILED: env_bar env not verified'
    'ALLOWED_OVERRIDE=overridden|- ALLOWED_OVERRIDE env var verified|FAILED: ALLOWED_OVERRIDE env not verified'
    'aud:[[:space:]]+\[https://sts\.googleapis\.com\]|- token aud verified|FAILED: token aud not verified'
    'iss:[[:space:]]+fake-issuer-for-testing|- token iss verified|FAILED: token iss not verified'
    'secboot:[[:space:]]+true|- token secboot verified|FAILED: token secboot not verified'
    'oemid:[[:space:]]+fake-oem-id|- token oemid verified|FAILED: token oemid not verified'
    'hwmodel:[[:space:]]+fake-hw-model|- token hwmodel verified|FAILED: token hwmodel not verified'
    'swname:[[:space:]]+fake-sw-name|- token swname verified|FAILED: token swname not verified'
    'Token looks okay|- OIDC token accessible|FAILED: OIDC token not accessible'
)

all_checks_match() {
    local entry pattern
    for entry in "${CHECKS[@]}"; do
        IFS='|' read -r pattern _ _ <<< "${entry}"
        if ! grep -Eq "${pattern}" <<< "${CLOUD_LOGGING_OUTPUT}"; then
            return 1
        fi
    done
}

# Poll Cloud Logging until all expected workload entries appear (entries can
# arrive out of order, so wait for the full set before checking).
CLOUD_LOGGING_OUTPUT=""
while true; do
    if output=$(read_cloud_logging "$1"); then
        CLOUD_LOGGING_OUTPUT="${output}"
    fi
    if all_checks_match; then
        break
    fi
    if (( $(date +%s) >= DEADLINE )); then
        break
    fi
    sleep "${INTERVAL_SECONDS}"
done

print_logs=false
for entry in "${CHECKS[@]}"; do
    IFS='|' read -r pattern pass_msg fail_msg <<< "${entry}"
    if grep -Eq "${pattern}" <<< "${CLOUD_LOGGING_OUTPUT}"; then
        echo "${pass_msg}"
    else
        echo "${fail_msg}"
        echo 'TEST FAILED.' > /workspace/status.txt
        print_logs=true
    fi
done

if [[ "${print_logs}" == "true" ]]; then
    printf '%s\n' "${CLOUD_LOGGING_OUTPUT}"
fi
