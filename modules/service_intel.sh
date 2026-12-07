
#!/usr/bin/env bash

# SPECTRE - Network Intelligence Engine
# Module 04: Service Intelligence
# Author: Mr. Q

# Enable strict error handling.
set -Eeuo pipefail

# Ensure consistent command output.
export LC_ALL=C

# Protect newly generated evidence files.
umask 077

# Locate the project's root directory.
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

# Reject missing or excessive arguments.
if [[ $# -ne 1 ]]; then
    printf 'Usage: %s <authorized IPv4>\n' "$0"
    exit 1
fi

# Store the target supplied by the operator.
TARGET="$1"

# Define the approved Windows laboratory ports.
PORTS="135,139,445,3389"

# Generate a unique evidence identifier.
RUN_ID="$(date -u +'%Y%m%dT%H%M%S%NZ')"

# Define raw and processed evidence paths.
XML="${ROOT_DIR}/evidence/services_${RUN_ID}.xml"
JSON="${ROOT_DIR}/evidence/services_${RUN_ID}.json"

# Ensure the evidence directory exists.
mkdir -p "${ROOT_DIR}/evidence"

printf '\n[ SPECTRE :: SERVICE INTELLIGENCE ]\n\n'

# Validate the target before sending any probes.
# Unlike our previous module, handle rejection
# separately from unexpected execution errors.
if ! python3 "${ROOT_DIR}/core/scope_guard.py" "$TARGET"; then
    printf '[!] Assessment aborted by Scope Guard.\n'
    exit 1
fi

# Display unexpected execution failures.
trap 'printf "[!] Execution failure at line %s\n" "$LINENO" >&2' ERR

# -sT: Complete TCP connection attempts.
# -n: Disable DNS resolution.
# --reason: Record the reason for each port state.
# -p: Restrict scanning to approved ports.
# --max-retries: Limit retransmissions.
# --host-timeout: Limit assessment duration.
# -oX: Store machine-readable XML evidence.
nmap -sT -n \
    --reason \
    -p "$PORTS" \
    --max-retries 2 \
    --host-timeout 60s \
    -oX "$XML" \
    "$TARGET"

# Convert XML evidence into tab-separated records.
# Each record contains protocol, port, state,
# service label and the reason for that state.
xmlstarlet sel -t \
    -m '/nmaprun/host/ports/port' \
    -v '@protocol' -o '|' \
    -v '@portid' -o '|' \
    -v 'state/@state' -o '|' \
    -v 'service/@name' -o '|' \
    -v 'state/@reason' -n \
    "$XML" |

# -R: Read raw text instead of JSON.
# -s: Read the complete input as one string.
# split(): Separate records and individual fields.
# tonumber: Convert port strings into integers.
jq -Rs \
    --arg target "$TARGET" \
    --arg run_id "$RUN_ID" '
{
    module: "service_intelligence",
    target: $target,
    run_id: $run_id,
    services: [
        split("\n")[]
        | select(length > 0)
        | split("|")
        | {
            protocol: .[0],
            port: (.[1] | tonumber),
            state: .[2],
            service: .[3],
            reason: .[4]
        }
    ]
}
' > "$JSON"

printf '\n[ SPECTRE :: SERVICE SUMMARY ]\n\n'

# Iterate over the structured service records.
jq -r '.services[] |
    "[+] \(.port)/\(.protocol) | \(.state) | \(.service) | \(.reason)"
' "$JSON"

# Group services according to their port states.
# Calculate the number of records in each group.
jq '.services
    | group_by(.state)
    | map({
        state: .[0].state,
        count: length
    })
' "$JSON"

# Generate integrity checksums for both files.
sha256sum "$XML" > "${XML}.sha256"
sha256sum "$JSON" > "${JSON}.sha256"

printf '\n[+] XML evidence: %s\n' "$XML"
printf '[+] JSON evidence: %s\n' "$JSON"
printf '[+] Service intelligence completed.\n'
