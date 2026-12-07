
#!/usr/bin/env python3

import ipaddress
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config" / "scope.json"


def validate_target(target):

    scope = json.loads(CONFIG.read_text())

    address = ipaddress.IPv4Address(target)

    network = ipaddress.IPv4Network(
        scope["authorized_network"],
        strict=True
    )

    if address not in network:
        raise ValueError("Target outside authorized network")

    if target not in scope["authorized_targets"]:
        raise ValueError("Target not explicitly authorized")

    result = subprocess.run(
        ["ip", "-j", "-4", "route", "get", target],
        capture_output=True,
        text=True,
        check=True,
        timeout=5
    )

    route = json.loads(result.stdout)[0]
    interface = route.get("dev")

    if interface in scope["excluded_interfaces"]:
        raise ValueError("Excluded interface detected")

    if interface != scope["authorized_interface"]:
        raise ValueError("Unauthorized routing interface")

    print("[+] SPECTRE :: SCOPE GUARD")
    print(f"[+] Target    : {address}")
    print(f"[+] Network   : {network}")
    print(f"[+] Interface : {interface}")
    print("[+] Status    : AUTHORIZED")


if __name__ == "__main__":

    if len(sys.argv) != 2:
        sys.exit("Usage: scope_guard.py <IPv4 target>")

    try:
        validate_target(sys.argv[1])

    except (
        ValueError,
        OSError,
        KeyError,
        IndexError,
        subprocess.SubprocessError
    ) as error:

        print(f"[!] SCOPE VIOLATION: {error}")
        sys.exit(1)
