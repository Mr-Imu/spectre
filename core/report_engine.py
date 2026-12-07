
#!/usr/bin/env python3

# SPECTRE - Network Intelligence Engine
# Module 06: Automated HTML Reporting
# Author: Mr. Q

# Import JSON processing functionality.
import json

# Import operating-system permission controls.
import os

# Escape special HTML characters to prevent
# evidence data from being interpreted as markup.
from html import escape

# Import filesystem management functionality.
from pathlib import Path

# Import timezone-aware timestamp functionality.
from datetime import datetime, timezone

# Reuse functions from our existing integrity module.
from evidence_guard import verify_evidence


# Restrict permissions on newly created files.
os.umask(0o077)

# Resolve the project root directory.
ROOT = Path(__file__).resolve().parents[1]

# Define evidence and report locations.
EVIDENCE = ROOT / "evidence"
REPORTS = ROOT / "reports"


# Find the most recently modified matching file.
def latest_file(directory, pattern):

    # Convert matching paths into a list.
    files = list(directory.glob(pattern))

    # Reject missing evidence.
    if not files:
        raise FileNotFoundError(pattern)

    # Select the file with the newest modification time.
    return max(
        files,
        key=lambda path: path.stat().st_mtime_ns
    )


# Main reporting function.
def main():

    # Create the report directory if required.
    REPORTS.mkdir(parents=True, exist_ok=True)

    # Verify the current evidence collection.
    checksums = sorted(EVIDENCE.glob("*.sha256"))

    # Reject missing integrity records.
    if not checksums:
        raise SystemExit("[!] No checksum records found.")

    # Verify each recorded evidence file.
    results = [
        verify_evidence(item)
        for item in checksums
    ]

    # Count successful integrity checks.
    verified = sum(
        item["status"] == "VERIFIED"
        for item in results
    )

    # Abort reporting if integrity verification fails.
    if verified != len(results):
        raise SystemExit("[!] Evidence integrity failure.")

    # Locate the latest service intelligence report.
    source = latest_file(EVIDENCE, "services_*.json")

    # Ensure the selected report has a verified checksum.
    if not any(
        item["file"] == source.name
        and item["status"] == "VERIFIED"
        for item in results
    ):
        raise SystemExit("[!] Unverified service evidence.")

    # Load the JSON evidence into a Python dictionary.
    data = json.loads(source.read_text())

    # Extract the assessed target and service records.
    target = data["target"]
    services = data["services"]

    # Count services according to their port states.
    open_count = sum(
        item["state"] == "open"
        for item in services
    )

    filtered_count = sum(
        item["state"] == "filtered"
        for item in services
    )

    # Create an empty collection of HTML table rows.
    rows = []

    # Convert each service record into an HTML row.
    for item in services:

        # Escape every displayed evidence value.
        port = escape(str(item["port"]))
        protocol = escape(item["protocol"])
        state = escape(item["state"])
        service = escape(item["service"])
        reason = escape(item["reason"])

        # Select a predefined CSS class.
        color = {
            "open": "green",
            "filtered": "amber",
            "closed": "muted"
        }.get(item["state"], "muted")

        # Append the formatted HTML row.
        rows.append(
            f"<tr>"
            f"<td>{port}/{protocol}</td>"
            f"<td class='{color}'>{state}</td>"
            f"<td>{service}</td>"
            f"<td>{reason}</td>"
            f"</tr>"
        )

    # Combine individual rows into one HTML string.
    table_rows = "\n".join(rows)

    # Generate the report timestamp.
    timestamp = datetime.now(timezone.utc)

    # Build the standalone HTML document.
    # Double braces escape CSS braces inside f-strings.
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<title>SPECTRE Security Assessment</title>

<style>
body {{
    background: #080f17;
    color: #d5e1ea;
    font-family: monospace;
    margin: 40px auto;
    padding: 20px;
    max-width: 1000px;
}}

h1 {{
    color: #52efa1;
    letter-spacing: 8px;
}}

h2 {{
    color: #a8bdca;
    font-size: 18px;
}}

.cards {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));
    gap: 15px;
}}

.card {{
    background: #101e2a;
    padding: 20px;
    border: 1px solid #243440;
    border-radius: 8px;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 20px;
}}

th, td {{
    padding: 12px;
    border-bottom: 1px solid #243440;
    text-align: left;
}}

.green {{ color: #52efa1; }}
.amber {{ color: #ffbf47; }}
.muted {{ color: #a8bdca; }}

footer {{
    margin-top: 40px;
    color: #8fa5b5;
}}
</style>
</head>

<body>

<h1>SPECTRE</h1>
<p>NETWORK INTELLIGENCE ENGINE</p>
<hr>

<h2>ASSESSMENT OVERVIEW</h2>

<div class="cards">

<div class="card">
    Authorized target
    <h2>{escape(target)}</h2>
</div>

<div class="card">
    Evidence integrity
    <h2 class="green">{verified}/{len(results)}</h2>
</div>

<div class="card">
    Open ports
    <h2 class="green">{open_count}</h2>
</div>

<div class="card">
    Filtered ports
    <h2 class="amber">{filtered_count}</h2>
</div>

</div>

<h2>SERVICE EXPOSURE ANALYSIS</h2>

<table>
<thead>
<tr>
    <th>Port</th>
    <th>State</th>
    <th>Service label</th>
    <th>Reason</th>
</tr>
</thead>
<tbody>
{table_rows}
</tbody>
</table>

<h2>ASSESSMENT LIMITATIONS</h2>
<p>
Open ports do not automatically indicate vulnerabilities.
Service labels are not verified software versions.
Checksum verification does not establish authenticity.
</p>

<footer>
    <p>Operator: Mr. Q</p>
    <p>Scope: Authorized laboratory assessment</p>
    <p>Source: {escape(source.name)}</p>
    <p>Generated: {timestamp.isoformat()}</p>
</footer>

</body>
</html>
"""

    # Define the destination report filename.
    output = REPORTS / (
        "spectre_"
        + timestamp.strftime("%Y%m%dT%H%M%S%fZ")
        + ".html"
    )

    # Write the generated HTML document to disk.
    output.write_text(html, encoding="utf-8")

    # Display the report generation result.
    print("\n[ SPECTRE :: REPORT ENGINE ]\n")
    print(f"[+] Target: {target}")
    print(f"[+] Open ports: {open_count}")
    print(f"[+] Filtered ports: {filtered_count}")
    print(f"[+] Verified evidence: {verified}")
    print(f"[+] HTML report: {output}")


# Run the main function when executed directly.
if __name__ == "__main__":
    main()
