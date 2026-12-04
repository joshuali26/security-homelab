# Python Reporting: Wazuh CSV Summary Tool

This command-line tool turns a Wazuh findings CSV into a summary of exported records, reported severity labels, package names, and distinct reported CVE IDs. It can print the summary in Terminal or save a new Markdown report; it does not connect to Wazuh, scan an endpoint, or apply updates.

## Project files

- **Script:** [wazuh_report.py](../wazuh_report.py).
- **Automated tests:** [test_wazuh_report.py](../tests/test_wazuh_report.py).
- **Observed example output:** [Wazuh findings summary](../reports/vulnerability-summary.md), generated from my lab export on October 29, 2026.

The raw lab CSV is not included in this repository. The tests generate explicitly synthetic sample inputs in temporary folders, so they do not require my export or a running Wazuh lab.

## Requirements

- **Runtime:** Python 3; the tool and all 17 tests were run successfully on my Mac with Python 3.14.6.
- **Dependencies:** Python's standard library only; no `pip install` step is required.
- **Input:** A CSV containing `package.name`, `vulnerability.severity`, and `vulnerability.id` columns. Additional columns are allowed.

## Run the tool

Open Terminal in the repository's top-level folder, where `wazuh_report.py` is located. Replace `/path/to/your-export.csv` below with the actual path to your downloaded CSV.

Print a summary:

```bash
python3 wazuh_report.py "/path/to/your-export.csv"
```

Print a summary and save a new Markdown report:

```bash
python3 wazuh_report.py "/path/to/your-export.csv" --output reports/new-summary.md
```

The destination folder must already exist. The `reports` folder is present in this repository, but the chosen output filename must not already exist; the tool refuses to overwrite any existing file, including the input CSV.

For argument help:

```bash
python3 wazuh_report.py --help
```

## How the summary is calculated

- **Finding records:** Counts CSV data rows, excluding the header; duplicate input records are not removed.
- **Reported severity:** Trims surrounding whitespace and normalizes capitalization. Blank and dash values become `Unassigned`, while additional labels remain visible.
- **Package grouping:** Counts records under each package name, across all versions and agents represented in the CSV. Blank package names appear as `Unassigned`.
- **Distinct package names:** Counts nonblank package names, not distinct installations or package/version combinations.
- **Unique reported CVE IDs:** Counts nonblank, non-dash values once after trimming whitespace and normalizing case. The tool does not independently validate those IDs or their applicability.

The observed example contains 2,982 records concerning one kernel package, `linux-image-6.8.0-147-generic`, and 2,982 distinct reported CVE IDs. Its severity totals are Critical 101, High 862, Medium 766, Low 138, and Unassigned 1,115; these describe exported labels, not independently verified exploitability.

## Run the automated tests

From the repository's top-level folder, run:

```bash
python3 -m unittest discover -s tests -v
```

The suite contains 17 automated command-line tests written with `unittest`. All 17 passed on my Mac; the elapsed time varies between runs.

Coverage includes:

- **Counting:** Known severity labels, missing labels, unexpected labels, package grouping, and repeated IDs across different packages.
- **CSV input:** UTF-8 byte-order marks, quoted multiline descriptions, header-only input, missing or duplicate headers, inconsistent record widths, and missing input files.
- **Report output:** Markdown generation, table-cell escaping, preserving the source CSV, and refusing to overwrite existing reports or the input file.

The tests check the program's behavior with synthetic inputs. Passing tests does not prove that the underlying vulnerability intelligence is correct or that the endpoint is secure.

## Scope and limitations

- **Offline reporting:** The tool reads a local CSV and optionally writes a new report; the VMs do not need to be running.
- **Snapshot scope:** Export filters, completeness, and inventory freshness must be assessed separately.
- **No risk validation:** Severity counts do not establish exploitation, attack prevention, or remediation, and the tool does not prioritize findings using endpoint context.
- **Separate remediation evidence:** This report is not proof that a Wazuh alert was cleared by the earlier Brotli update.
- **Data handling:** Review exports before sharing them; the published example summary omits full descriptions and endpoint identifiers.
- **Assistance:** The implementation, tests, and documentation were developed with AI-assisted guidance. I ran the tool on my real export, generated the example report, and ran the full test suite on my Mac.

Return to the [project overview](../README.md) for the lab's architecture, detection tests, and remediation case.
