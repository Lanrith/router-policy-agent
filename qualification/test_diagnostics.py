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


class FailureTests(unittest.TestCase):
    def test_nested_failure_never_formats_arguments_or_tracebacks(self):
        from qualification.diagnostics import summary

        def run(depth):
            if depth:
                return run(depth - 1)
            raise AssertionError("private-detail", {"credential": "canary"})

        try:
            run(15)
        except AssertionError as error:
            result = summary(error)
        self.assertEqual(result["failure"], "assertion")
        self.assertEqual(len(result["locations"]), 8)
        for name, line in result["locations"]:
            self.assertEqual(name, "test_diagnostics")
            self.assertIsInstance(line, int)
        for private in ("private-detail", "credential", "canary", str(Path.cwd())):
            self.assertNotIn(private, json.dumps(result))

    def test_command_failure_suppresses_process_data(self):
        import subprocess

        from qualification.diagnostics import summary

        error = subprocess.CalledProcessError(
            1, ["private-argument"], output="private-output", stderr="private-error"
        )
        self.assertEqual(summary(error), {"failure": "child_failed", "locations": []})
