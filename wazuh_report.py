"""Summarize a Wazuh CSV, optionally saving a new Markdown report."""

import argparse
import csv
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def markdown_cell(value):
    """Keep exported text from breaking a Markdown table."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )

parser = argparse.ArgumentParser(description="Inspect a Wazuh findings CSV.")
parser.add_argument("csv_file", help="Path to your exported CSV file.")
parser.add_argument(
    "--output",
    type=Path,
    help="Save a new Markdown report at this path; existing files are not overwritten.",
)
args = parser.parse_args()

try:
    with open(args.csv_file, newline="", encoding="utf-8-sig") as csv_file:
        reader = csv.DictReader(csv_file, strict=True)
        rows = list(reader)
        columns = reader.fieldnames or []
except (OSError, UnicodeError, csv.Error) as error:
    parser.error(f"Cannot read CSV: {error}")

required_columns = ["package.name", "vulnerability.severity", "vulnerability.id"]
missing_columns = [column for column in required_columns if column not in columns]
if missing_columns:
    parser.error("CSV is missing required columns: " + ", ".join(missing_columns))
if len(columns) != len(set(columns)):
    parser.error("CSV contains duplicate column names.")
for record_number, row in enumerate(rows, start=1):
    if None in row or any(value is None for value in row.values()):
        parser.error(
            f"CSV record {record_number} has a different number of fields than the header."
        )

print(f"Rows read: {len(rows):,}")
print("Columns:")
for column in columns:
    print(f"  - {column}")

severity_counts = Counter()
package_counts = Counter()
cve_ids = set()

for row in rows:
    severity = (row.get("vulnerability.severity") or "").strip().title()
    if severity in ("", "-"):
        severity = "Unassigned"
    severity_counts[severity] += 1

    package = (row.get("package.name") or "").strip() or "Unassigned"
    package_counts[package] += 1

    cve_id = (row.get("vulnerability.id") or "").strip().upper()
    if cve_id not in ("", "-"):
        cve_ids.add(cve_id)

print("\nFindings by reported severity:")
severity_order = ["Critical", "High", "Medium", "Low", "Unassigned"]
additional_labels = sorted(set(severity_counts) - set(severity_order))
for severity in severity_order + additional_labels:
    print(f"  {severity}: {severity_counts[severity]:,}")

print("\nFindings by package:")
for package, count in package_counts.most_common():
    print(f"  {package}: {count:,}")

print(f"\nUnique reported CVE IDs: {len(cve_ids):,}")

if args.output is not None:
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    report_lines = [
        "# Wazuh Findings Summary",
        "",
        "This report summarizes the supplied CSV export. It does not query Wazuh "
        "or independently verify whether findings are exploitable.",
        "",
        f"- **Input file:** {markdown_cell(Path(args.csv_file).name)}",
        f"- **Generated at (UTC):** {generated_at}",
        f"- **Finding records:** {len(rows):,}",
        f"- **Unique reported CVE IDs:** {len(cve_ids):,}",
        f"- **Distinct nonblank package names:** "
        f"{len({(row.get('package.name') or '').strip() for row in rows} - {''}):,}",
        "",
        "## Findings by reported severity",
        "",
        "| Reported severity | Records |",
        "|---|---:|",
    ]
    for severity in severity_order + additional_labels:
        report_lines.append(
            f"| {markdown_cell(severity)} | {severity_counts[severity]:,} |"
        )
    report_lines.extend(
        [
            "",
            "## Findings by package",
            "",
            "Package names are grouped across versions and agents in the input. "
            "These totals count finding records, not distinct installations.",
            "",
            "| Package name | Records |",
            "|---|---:|",
        ]
    )
    for package, count in package_counts.most_common():
        report_lines.append(f"| {markdown_cell(package)} | {count:,} |")
    report_lines.extend(
        [
            "",
            "## Interpretation and limitations",
            "",
            "- **Scope:** Counts describe this CSV only; export completeness "
            "and inventory freshness are not established by the script.",
            "- **Severity:** Blank and dash values are grouped as Unassigned; "
            "other labels remain visible after whitespace and case normalization.",
            "- **Identifiers:** Nonblank, non-dash reported IDs are counted "
            "once after case normalization; CVE validity and applicability "
            "are not independently checked.",
            "- **Duplicates:** Input records are not removed. Distinct-ID counts "
            "and finding-record counts measure different things.",
            "- **Missing packages:** Blank package names appear as Unassigned "
            "in the package table and are excluded from the distinct-name total.",
            "- **Security outcome:** Reported matches do not prove exploitation, "
            "attack prevention, remediation, or that the endpoint is vulnerability-free.",
            "",
        ]
    )
    try:
        with args.output.open("x", encoding="utf-8", newline="\n") as report_file:
            report_file.write("\n".join(report_lines))
    except FileExistsError:
        parser.error(f"Output already exists: {args.output}. Choose a new filename.")
    except OSError as error:
        parser.error(f"Cannot save report: {error}")
    print(f"\nReport saved to: {args.output}")
