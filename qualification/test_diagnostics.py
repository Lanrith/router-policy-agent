"""Bound the diagnostic summary to known categories."""

import json
import tempfile
import unittest
from pathlib import Path

from qualification.radius import failure_counts


class SummaryTests(unittest.TestCase):
    def test_failure_summary_retains_only_counts(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "test.log"
            path.write_text(
                "Error: example-private-detail\n"
                "TEST invalid item\n"
                "other example-private-detail\n"
                "ERROR start\n"
            )
            report = failure_counts(path)
            self.assertEqual(report, {"error": 2, "invalid": 1})
            self.assertNotIn("example-private-detail", json.dumps(report))

    def test_failure_summary_bounds_input(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "long.log"
            path.write_bytes(b"error\n" + b"." * 64_000 + b"failed\n")
            self.assertEqual(failure_counts(path), {"failed": 1})
