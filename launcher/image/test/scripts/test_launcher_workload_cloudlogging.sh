 #!/bin/bash
set -euo pipefail
source util/read_cloud_logging.sh

expect() {
    if [[ "$CLOUD_LOGGING_OUTPUT" == *"$1"* ]]; then
        echo "$2"
    else
        echo "$3"
        return 1
    fi
}

check_logs() {
    local ok=0
    expect 'Workload running' '- workload running verified' 'FAILED: workload not running' || ok=1
    expect 'Workload args: [/main newCmd]' '- arguments verified' 'FAILED: arguments not verified' || ok=1
    expect 'env_bar=val_bar' '- env_bar env var verified' 'FAILED: env_bar env not verified' || ok=1
    expect 'ALLOWED_OVERRIDE=overridden' '- ALLOWED_OVERRIDE env var verified' 'FAILED: ALLOWED_OVERRIDE env not verified' || ok=1
    # basic/main.go calls fmt.Println("aud: ", ...), emitting two spaces.
    expect 'aud:  [https://sts.googleapis.com]' '- token aud verified' 'FAILED: token aud not verified' || ok=1
    expect 'iss:  fake-issuer-for-testing' '- token iss verified' 'FAILED: token iss not verified' || ok=1
    expect 'secboot:  true' '- token secboot verified' 'FAILED: token secboot not verified' || ok=1
    expect 'oemid:  fake-oem-id' '- token oemid verified' 'FAILED: token oemid not verified' || ok=1
    expect 'hwmodel:  fake-hw-model' '- token hwmodel verified' 'FAILED: token hwmodel not verified' || ok=1
    expect 'swname:  fake-sw-name' '- token swname verified' 'FAILED: token swname not verified' || ok=1
    expect 'Token looks okay' '- OIDC token accessible' 'FAILED: OIDC token not accessible' || ok=1
    return "$ok"
}

# Cloud Logging can deliver entries out of order; wait for all 11.
deadline=$(( $(date +%s) + 300 ))
CLOUD_LOGGING_OUTPUT=""
while true; do
    if output=$(read_cloud_logging "$1"); then
        CLOUD_LOGGING_OUTPUT="$output"
    fi
    if check_logs > /dev/null || (( $(date +%s) >= deadline )); then
        break
    fi
    # Cap each step at 6 reads/min under Cloud Logging's 60/min default quota.
    sleep 10
done

if ! check_logs; then
    echo 'TEST FAILED.' > /workspace/status.txt
    printf '%s\n' "$CLOUD_LOGGING_OUTPUT"
fi
