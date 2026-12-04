"""CLI tests using explicitly synthetic CSV fixtures, not real findings."""

import csv
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


# Support running beside the script in Downloads or from a repository tests folder.
TEST_FOLDER = Path(__file__).resolve().parent
SCRIPT = TEST_FOLDER / "wazuh_report.py"
if not SCRIPT.is_file():
    SCRIPT = TEST_FOLDER.parent / "wazuh_report.py"


class SeverityReportTests(unittest.TestCase):
    def run_report(
        self,
        headers,
        rows,
        *,
        encoding="utf-8",
        output_name=None,
        existing_report=None,
    ):
        # Supply explicit synthetic context for the older severity-only fixtures.
        headers = list(headers)
        rows = [list(row) for row in rows]
        for column, value in (
            ("package.name", "synthetic-package"),
            ("vulnerability.id", "CVE-2099-10000"),
        ):
            if column not in headers:
                headers.append(column)
                for row in rows:
                    row.append(value)
        with tempfile.TemporaryDirectory() as folder:
            fixture = Path(folder) / "synthetic-findings.csv"
            with fixture.open("w", newline="", encoding=encoding) as handle:
                writer = csv.writer(handle)
                writer.writerow(headers)
                writer.writerows(rows)
            arguments = [sys.executable, str(SCRIPT), str(fixture)]
            report_path = Path(folder) / output_name if output_name else None
            if report_path is not None:
                arguments.extend(["--output", str(report_path)])
                if existing_report is not None:
                    report_path.write_text(existing_report, encoding="utf-8")
            original_csv = fixture.read_bytes()
            result = subprocess.run(
                arguments,
                capture_output=True,
                text=True,
                check=False,
            )
            self.input_unchanged = fixture.read_bytes() == original_csv
            self.report_text = (
                report_path.read_text(encoding="utf-8")
                if report_path is not None and report_path.is_file()
                else None
            )
            return result

    def test_known_severities_are_counted(self):
        result = self.run_report(
            ["vulnerability.severity"],
            [["Critical"], ["High"], ["High"], ["Medium"], ["Low"]],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in (
            "Rows read: 5",
            "Critical: 1",
            "High: 2",
            "Medium: 1",
            "Low: 1",
            "Unassigned: 0",
        ):
            self.assertIn(expected, result.stdout)

    def test_blank_and_dash_are_unassigned_and_case_is_normalized(self):
        result = self.run_report(
            ["vulnerability.severity"],
            [["-"], [""], ["  "], ["  hIgH  "]],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Rows read: 4", result.stdout)
        self.assertIn("Unassigned: 3", result.stdout)
        self.assertIn("High: 1", result.stdout)
        self.assertIn("Low: 0", result.stdout)

    def test_unexpected_label_is_preserved_in_output(self):
        result = self.run_report(
            ["vulnerability.severity"], [["Informational"]]
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Informational: 1", result.stdout)

    def test_bom_and_quoted_multiline_description(self):
        result = self.run_report(
            ["vulnerability.severity", "vulnerability.description"],
            [["High", 'Synthetic description, with "quotes"\nand a newline.']],
            encoding="utf-8-sig",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Rows read: 1", result.stdout)
        self.assertIn("High: 1", result.stdout)

    def test_missing_severity_column_is_reported(self):
        result = self.run_report(["package.name"], [["synthetic-package"]])
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "CSV is missing required columns: vulnerability.severity",
            result.stderr,
        )

    def test_header_only_csv_has_zero_counts(self):
        result = self.run_report(["vulnerability.severity"], [])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Rows read: 0", result.stdout)
        self.assertIn("High: 0", result.stdout)
        self.assertIn("Unassigned: 0", result.stdout)
        self.assertIn("Unique reported CVE IDs: 0", result.stdout)

    def test_repeated_id_across_packages_is_counted_once(self):
        result = self.run_report(
            ["package.name", "vulnerability.severity", "vulnerability.id"],
            [
                ["synthetic-package-a", "High", "CVE-2099-10001"],
                ["synthetic-package-b", "High", "CVE-2099-10001"],
                ["synthetic-package-a", "Low", "CVE-2099-10002"],
            ],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in (
            "Rows read: 3",
            "synthetic-package-a: 2",
            "synthetic-package-b: 1",
            "Unique reported CVE IDs: 2",
        ):
            self.assertIn(expected, result.stdout)

    def test_blank_and_dash_ids_are_excluded_and_case_is_normalized(self):
        result = self.run_report(
            ["vulnerability.severity", "vulnerability.id"],
            [
                ["High", ""],
                ["High", "-"],
                ["High", "  cve-2099-10001  "],
                ["High", "CVE-2099-10001"],
            ],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Rows read: 4", result.stdout)
        self.assertIn("Unique reported CVE IDs: 1", result.stdout)

    def test_blank_package_is_kept_as_unassigned(self):
        result = self.run_report(
            ["package.name", "vulnerability.severity"],
            [["  ", "High"]],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Findings by package:\n  Unassigned: 1", result.stdout)

    def test_markdown_report_is_created_without_changing_csv(self):
        result = self.run_report(
            ["package.name", "vulnerability.severity", "vulnerability.id"],
            [
                ["synthetic-package", "High", "CVE-2099-10001"],
                ["synthetic-package", "-", "CVE-2099-10001"],
            ],
            output_name="report.md",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.input_unchanged)
        for expected in (
            "# Wazuh Findings Summary",
            "**Finding records:** 2",
            "**Unique reported CVE IDs:** 1",
            "| High | 1 |",
            "| Unassigned | 1 |",
            "| synthetic-package | 2 |",
            "not independently checked",
        ):
            self.assertIn(expected, self.report_text)
        self.assertIn("Report saved to:", result.stdout)

    def test_existing_report_is_not_overwritten(self):
        result = self.run_report(
            ["vulnerability.severity"],
            [["High"]],
            output_name="report.md",
            existing_report="Keep this existing report.",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Output already exists", result.stderr)
        self.assertEqual(self.report_text, "Keep this existing report.")
        self.assertTrue(self.input_unchanged)

    def test_output_cannot_overwrite_input(self):
        result = self.run_report(
            ["vulnerability.severity"],
            [["High"]],
            output_name="synthetic-findings.csv",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Output already exists", result.stderr)
        self.assertTrue(self.input_unchanged)

    def test_extra_csv_fields_are_rejected(self):
        result = self.run_report(
            ["package.name", "vulnerability.severity", "vulnerability.id"],
            [["synthetic-package", "High", "CVE-2099-10001", "extra"]],
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("different number of fields", result.stderr)

    def test_missing_csv_fields_are_rejected(self):
        result = self.run_report(
            ["package.name", "vulnerability.severity", "vulnerability.id"],
            [["synthetic-package", "High"]],
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("different number of fields", result.stderr)

    def test_duplicate_headers_are_rejected(self):
        result = self.run_report(
            [
                "package.name",
                "vulnerability.severity",
                "vulnerability.id",
                "package.name",
            ],
            [["synthetic-package", "High", "CVE-2099-10001", "duplicate"]],
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate column names", result.stderr)

    def test_markdown_table_cells_are_escaped(self):
        result = self.run_report(
            ["package.name", "vulnerability.severity"],
            [["synthetic|package", "High"]],
            output_name="report.md",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("| synthetic\\|package | 1 |", self.report_text)

    def test_missing_input_is_a_friendly_error(self):
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run(
                [sys.executable, str(SCRIPT), str(Path(folder) / "absent.csv")],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Cannot read CSV", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
