#!/usr/bin/env python3

# SPECTRE - Network Intelligence Engine
# Module 08: Automated Integrity Testing
# Author: Mr. Q

# Import Python's built-in testing framework.
import unittest

# Import cryptographic hashing functionality.
import hashlib

# Import temporary directory management.
import tempfile

# Import filesystem path management.
from pathlib import Path

# Import functions from our existing integrity engine.
from core.evidence_guard import (
    calculate_hash,
    verify_evidence
)


# Define a collection of related test cases.
class TestEvidenceGuard(unittest.TestCase):

    # setUp() executes before every individual test.
    def setUp(self):

        # Create an isolated temporary directory.
        self.temp = tempfile.TemporaryDirectory()

        # Convert the directory into a Path object.
        self.root = Path(self.temp.name)

        # Define synthetic evidence and checksum paths.
        self.evidence = self.root / "sample.json"
        self.checksum = self.root / "sample.json.sha256"

        # Write synthetic evidence.
        self.evidence.write_bytes(b'{"test": true}')

        # Calculate the original SHA-256 checksum.
        digest = hashlib.sha256(
            self.evidence.read_bytes()
        ).hexdigest()

        # Store the expected checksum.
        self.checksum.write_text(
            f"{digest}  sample.json\n"
        )

    # tearDown() executes after every individual test.
    def tearDown(self):

        # Automatically remove temporary test files.
        self.temp.cleanup()

    # TEST 01: Validate the hashing algorithm.
    def test_known_sha256(self):

        # Write a known test value.
        self.evidence.write_bytes(b"abc")

        # Define its independently known SHA-256 hash.
        expected = (
            "ba7816bf8f01cfea414140de5dae2223"
            "b00361a396177a9cb410ff61f20015ad"
        )

        # Compare the calculated and expected hashes.
        self.assertEqual(
            calculate_hash(self.evidence),
            expected
        )

    # TEST 02: Verify unchanged evidence.
    def test_valid_evidence(self):

        result = verify_evidence(self.checksum)

        # Confirm that valid evidence is accepted.
        self.assertEqual(
            result["status"],
            "VERIFIED"
        )

    # TEST 03: Detect modified evidence.
    def test_tampered_evidence(self):

        # Replace the original synthetic evidence.
        self.evidence.write_bytes(b"MODIFIED")

        result = verify_evidence(self.checksum)

        # Confirm that modification is detected.
        self.assertEqual(
            result["status"],
            "MISMATCH"
        )

    # TEST 04: Detect missing evidence.
    def test_missing_evidence(self):

        # Delete only the temporary evidence file.
        self.evidence.unlink()

        result = verify_evidence(self.checksum)

        # Confirm that missing evidence is detected.
        self.assertEqual(
            result["status"],
            "MISSING"
        )

    # TEST 05: Reject invalid checksum lengths.
    def test_invalid_checksum_length(self):

        self.checksum.write_text("abc123")

        result = verify_evidence(self.checksum)

        self.assertEqual(
            result["status"],
            "ERROR"
        )

    # TEST 06: Reject non-hexadecimal checksums.
    def test_invalid_checksum_format(self):

        # Generate 64 invalid hexadecimal characters.
        self.checksum.write_text("Z" * 64)

        result = verify_evidence(self.checksum)

        self.assertEqual(
            result["status"],
            "ERROR"
        )

    # TEST 07: Handle empty checksum files.
    def test_empty_checksum(self):

        self.checksum.write_text("")

        result = verify_evidence(self.checksum)

        self.assertEqual(
            result["status"],
            "ERROR"
        )


# Execute the testing framework.
if __name__ == "__main__":
    unittest.main(verbosity=2)
