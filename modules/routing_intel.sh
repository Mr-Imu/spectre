#!/usr/bin/env bash

set -Eeuo pipefail

export LC_ALL=C
umask 077

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TIMESTAMP="$(date -u +'%Y%m%dT%H%M%SZ')"
OUTPUT="${ROOT_DIR}/evidence/routing_${TIMESTAMP}.json"

mkdir -p "${ROOT_DIR}/evidence"

trap 'printf "[!] Execution error at line %s\n" "$LINENO" >&2' ERR

printf '\n[ SPECTRE :: ROUTING INTELLIGENCE ]\n\n'

printf '[+] Extracting IPv4 routing tables...\n'
ROUTES_V4="$(ip -j -4 route show table all)"

printf '[+] Extracting IPv6 routing tables...\n'
ROUTES_V6="$(ip -j -6 route show table all)"

printf '[+] Inspecting routing policies...\n'
RULES="$(ip -j rule show)"

printf '[+] Extracting neighbor cache...\n'
NEIGHBORS="$(ip -j neigh show)"

printf '[+] Identifying network namespace...\n'
NETNS="$(readlink /proc/self/ns/net)"

printf '[+] Inspecting forwarding configuration...\n'
FORWARDING="$(cat /proc/sys/net/ipv4/ip_forward)"

jq -n \
    --arg timestamp "$TIMESTAMP" \
    --arg namespace "$NETNS" \
    --argjson forwarding "$FORWARDING" \
    --argjson ipv4 "$ROUTES_V4" \
    --argjson ipv6 "$ROUTES_V6" \
    --argjson rules "$RULES" \
    --argjson neighbors "$NEIGHBORS" \
    '{
        module: "routing_intelligence",
        timestamp: $timestamp,
        network_namespace: $namespace,
        ipv4_forwarding: $forwarding,
        routing: {
            ipv4: $ipv4,
            ipv6: $ipv6
        },
        routing_policies: $rules,
        neighbor_cache: $neighbors
    }' > "$OUTPUT"

printf '\n[ SPECTRE :: ROUTING SUMMARY ]\n\n'

jq -r '
    "[+] IPv4 routes: \(.routing.ipv4 | length)",
    "[+] IPv6 routes: \(.routing.ipv6 | length)",
    "[+] Routing policies: \(.routing_policies | length)",
    "[+] Cached neighbors: \(.neighbor_cache | length)",
    "[+] Network namespace: \(.network_namespace)",
    "[+] IPv4 forwarding: \(.ipv4_forwarding)"
' "$OUTPUT"

printf '\n[ DEFAULT GATEWAYS ]\n'

jq -r '
    .routing.ipv4[]
    | select(.dst == "default")
    | "[+] Gateway: \(.gateway // "none") | Interface: \(.dev // "unknown")"
' "$OUTPUT"

sha256sum "$OUTPUT" > "${OUTPUT}.sha256"

printf '\n[+] Evidence: %s\n' "$OUTPUT"
printf '[+] SHA-256 checksum generated.\n'
printf '[+] Module execution completed.\n'
