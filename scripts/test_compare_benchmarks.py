"""Check the benchmark gate with small Criterion reports, independent of CPU speed."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from compare_benchmarks import EXPECTED, check_runs, read_results


def measurement(root, name, low, mid, high):
    path = root / name / "new"
    path.mkdir(parents=True, exist_ok=True)
    (path / "benchmark.json").write_text(json.dumps({"full_id": name}), encoding="utf-8")
    median = {"point_estimate": mid, "confidence_interval": {
        "confidence_level": 0.95, "lower_bound": low, "upper_bound": high,
    }}
    (path / "estimates.json").write_text(json.dumps({"median": median}), encoding="utf-8")


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.runs = [Path(temp.name) / order for order in ("forward", "reverse")]
        self.first, self.second = sorted(EXPECTED)[:2]
        for run in self.runs:
            for side in ("reference", "candidate"):
                for name in EXPECTED:
                    measurement(run / side, name, 100, 100, 100)

    def test_only_repeated_slowdowns_of_the_same_operation_block(self):
        with redirect_stdout(StringIO()):
            measurement(self.runs[0] / "candidate", self.first, 116, 120, 121)
            measurement(self.runs[1] / "candidate", self.second, 120, 125, 130)
            self.assertEqual(check_runs(self.runs), set())
            measurement(self.runs[1] / "candidate", self.first, 117, 118, 119)
            self.assertEqual(check_runs(self.runs), {self.first})

    def test_exact_threshold_and_uncertain_intervals(self):
        for run in self.runs:
            measurement(run / "candidate", self.first, 115, 115, 115)
            measurement(run / "candidate", self.second, 110, 120, 130)
        with redirect_stdout(StringIO()) as report:
            self.assertEqual(check_runs(self.runs), set())
        self.assertEqual(report.getvalue().count("review variance"), 2)

    def test_incomplete_or_invalid_data_fails(self):
        candidate = self.runs[0] / "candidate"
        with self.assertRaisesRegex(ValueError, "Missing"):
            read_results(candidate / "empty")
        measurement(candidate, self.first, 120, 110, 130)
        with self.assertRaisesRegex(ValueError, "Invalid"):
            read_results(candidate)
        measurement(candidate, self.first, 100, 100, 100)
        measurement(candidate / "copy", self.first, 100, 100, 100)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            read_results(candidate)
