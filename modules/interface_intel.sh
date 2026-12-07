#!/usr/bin/env bash

set -Eeuo pipefail

export LC_ALL=C
umask 077

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TIMESTAMP="$(date -u +'%Y%m%dT%H%M%SZ')"
OUTPUT="${ROOT_DIR}/evidence/interfaces_${TIMESTAMP}.json"

mkdir -p "${ROOT_DIR}/evidence"

trap 'printf "[!] Error at line %s\n" "$LINENO" >&2' ERR

printf '\n'
printf '[ SPECTRE :: INTERFACE INTELLIGENCE ]\n'
printf '[+] Timestamp: %s\n' "$TIMESTAMP"
printf '[+] Kernel: %s\n' "$(uname -r)"
printf '[+] Collecting local interface metadata...\n\n'

command ip -j -d address show | jq '
map({
    interface: .ifname,
    index: .ifindex,
    state: .operstate,
    mtu: .mtu,
    mac: .address,
    flags: .flags,
    type: (.linkinfo.info_kind // .link_type // "unknown"),
    addresses: [
        .addr_info[]? | {
            family: .family,
            address: .local,
            prefix: .prefixlen,
            scope: .scope
        }
    ]
})
' > "$OUTPUT"

jq -r '.[] |
    "[+] \(.interface) | State: \(.state) | MTU: \(.mtu)"
' "$OUTPUT"

sha256sum "$OUTPUT" > "${OUTPUT}.sha256"

printf '\n[+] Evidence saved: %s\n' "$OUTPUT"
printf '[+] SHA-256 integrity record generated.\n'
printf '[+] Module execution completed.\n'
