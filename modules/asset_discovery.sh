
#!/usr/bin/env bash

# SPECTRE - Network Intelligence Engine
# Module: Authorized Asset Discovery
# Author: Mr. Q
# Purpose: Discover explicitly authorized lab assets.

# Enable strict Bash error handling.
# -E: Inherit ERR traps in functions.
# -e: Exit when an unhandled command fails.
# -u: Reject undefined variables.
# pipefail: Detect failures inside pipelines.
set -Eeuo pipefail

# Use a consistent locale for command output.
export LC_ALL=C

# Restrict permissions on newly created files.
umask 077

# Resolve the project's absolute root directory.
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

# Check that exactly one argument was supplied.
if [[ $# -ne 1 ]]; then
    printf 'Usage: %s <authorized IPv4>\n' "$0"
    exit 1
fi

# Store the first command-line argument.
TARGET="$1"

# Generate a UTC timestamp for evidence tracking.
TIMESTAMP="$(date -u +'%Y%m%dT%H%M%SZ')"

# Define the destination for our XML evidence.
OUTPUT="${ROOT_DIR}/evidence/discovery_${TIMESTAMP}.xml"

# Create the evidence directory if it does not exist.
mkdir -p "${ROOT_DIR}/evidence"

# Display an error message if execution fails.
trap 'printf "[!] Error at line %s\n" "$LINENO" >&2' ERR

# Display the module banner.
printf '\n[ SPECTRE :: ASSET DISCOVERY ]\n\n'

# Execute our Python scope validation engine.
# If validation fails, strict mode stops execution.
python3 "${ROOT_DIR}/core/scope_guard.py" "$TARGET"

printf '\n[+] Starting authorized host discovery...\n'

# -sn: Host discovery without port scanning.
# -n: Disable DNS resolution.
# --reason: Explain why a host is considered up or down.
# --max-retries: Limit probe retransmissions.
# --host-timeout: Limit time spent on the target.
# -oX: Save results in XML format.
# --: Marks the end of command options.
nmap -sn -n \
    --reason \
    --max-retries 2 \
    --host-timeout 30s \
    -oX "$OUTPUT" \
    -- "$TARGET"

printf '\n[ SPECTRE :: ASSET INTELLIGENCE ]\n\n'

# Select host records from the generated XML.
# -t: Enable XMLStarlet template mode.
# -m: Match an XPath expression.
# -v: Extract a value.
# -o: Print literal text.
# -n: Print a newline.
xmlstarlet sel -t \
    -m '/nmaprun/host' \
    -o '[+] Address: ' \
    -v 'address[@addrtype="ipv4"]/@addr' \
    -n \
    -o '[+] State: ' \
    -v 'status/@state' \
    -n \
    -o '[+] Reason: ' \
    -v 'status/@reason' \
    -n \
    "$OUTPUT"

# Extract the number of hosts reported as up.
UP_COUNT="$(xmlstarlet sel -t \
    -v '/nmaprun/runstats/hosts/@up' "$OUTPUT")"

# Display the total number of responsive hosts.
printf '\n[+] Responsive hosts: %s\n' "$UP_COUNT"

# Generate an integrity checksum for our XML evidence.
sha256sum "$OUTPUT" > "${OUTPUT}.sha256"

# Display the final evidence location.
printf '[+] Evidence: %s\n' "$OUTPUT"
printf '[+] SHA-256 checksum generated.\n'
printf '[+] Discovery completed.\n'
