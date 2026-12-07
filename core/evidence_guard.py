
#!/usr/bin/env python3

# SPECTRE - Network Intelligence Engine
# Module 05: Evidence Integrity Guard
# Author: Mr. Q

# hashlib provides cryptographic hash functions.
import hashlib

# hmac provides secure digest comparison.
import hmac

# json allows us to generate structured reports.
import json

# sys allows us to return process exit codes.
import sys

# pathlib provides object-oriented file handling.
from pathlib import Path

# datetime provides timezone-aware timestamps.
from datetime import datetime, timezone


# Resolve the project's absolute root directory.
ROOT = Path(__file__).resolve().parents[1]

# Define evidence and report directories.
EVIDENCE = ROOT / "evidence"
REPORTS = ROOT / "reports"


# Calculate the SHA-256 digest of a file.
def calculate_hash(file_path):

    # Initialize a SHA-256 hash object.
    digest = hashlib.sha256()

    # Open the file in binary read mode.
    with file_path.open("rb") as file:

        # Read 64 KiB at a time instead of loading
        # the entire file into memory.
        while chunk := file.read(65536):

            # Update the hash with each block.
            digest.update(chunk)

    # Return the digest as a hexadecimal string.
    return digest.hexdigest()


# Verify an individual evidence file.
def verify_evidence(checksum_file):

    # Remove the final .sha256 extension.
    evidence_file = checksum_file.with_suffix("")

    # Prepare a structured verification record.
    record = {
        "file": evidence_file.name,
        "status": "UNKNOWN"
    }

    try:

        # Read the stored checksum.
        expected = checksum_file.read_text().split()[0]

        # Validate the expected SHA-256 format.
        if len(expected) != 64:
            raise ValueError("Invalid checksum length")

        if any(c not in "0123456789abcdefABCDEF"
               for c in expected):
            raise ValueError("Invalid checksum format")

        # Check whether the evidence still exists.
        if not evidence_file.is_file():
            record["status"] = "MISSING"
            return record

        # Recalculate the current file hash.
        actual = calculate_hash(evidence_file)

        # Store both hashes for comparison.
        record["expected_sha256"] = expected.lower()
        record["actual_sha256"] = actual

        # Compare the stored and calculated digests.
        if hmac.compare_digest(expected.lower(), actual):
            record["status"] = "VERIFIED"
        else:
            record["status"] = "MISMATCH"

    # Handle malformed records and file errors.
    except (OSError, ValueError, IndexError) as error:

        record["status"] = "ERROR"
        record["error"] = str(error)

    return record


# Main execution function.
def main():

    print("\n[ SPECTRE :: EVIDENCE GUARD ]\n")

    # Create the reports directory if necessary.
    REPORTS.mkdir(parents=True, exist_ok=True)

    # Find all stored SHA-256 checksum files.
    checksums = sorted(EVIDENCE.glob("*.sha256"))

    # Reject an empty evidence collection.
    if not checksums:
        print("[!] No checksum records found.")
        return 1

    # Verify each evidence file.
    results = [
        verify_evidence(item)
        for item in checksums
    ]

    # Display individual verification results.
    for item in results:
        print(
            f"[{item['status']}] "
            f"{item['file']}"
        )

    # Count successfully verified records.
    verified = sum(
        item["status"] == "VERIFIED"
        for item in results
    )

    # Count failed verification records.
    failed = len(results) - verified

    # Generate a timezone-aware UTC timestamp.
    timestamp = datetime.now(timezone.utc)

    # Build the final integrity report.
    report = {
        "module": "evidence_guard",
        "timestamp": timestamp.isoformat(),
        "total": len(results),
        "verified": verified,
        "failed": failed,
        "results": results
    }

    # Create a timestamped report filename.
    output = REPORTS / (
        "integrity_"
        + timestamp.strftime("%Y%m%dT%H%M%S%fZ")
        + ".json"
    )

    # Serialize the report as formatted JSON.
    output.write_text(
        json.dumps(report, indent=4)
    )

    # Display the verification summary.
    print(f"\n[+] Total records : {len(results)}")
    print(f"[+] Verified      : {verified}")
    print(f"[+] Failed        : {failed}")
    print(f"[+] Report        : {output}")

    # Return a nonzero exit code if verification fails.
    return 1 if failed else 0


# Execute main only when run as a standalone script.
if __name__ == "__main__":
    sys.exit(main())
