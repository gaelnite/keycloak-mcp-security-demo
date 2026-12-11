"""Fail-closed checks for independent clock evidence."""
import sys
import tempfile
import time
import unittest
from datetime import UTC, datetime
from email.utils import format_datetime
from pathlib import Path
from unittest import mock

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mcp"))
from clock_evidence import ClockEvidence, ClockEvidenceError, load_evidence, measure, write_evidence  # noqa: E402

SOURCE = "https://clock.example.test/time"


class ClockEvidenceTests(unittest.TestCase):
    def test_cached_evidence_must_match_the_configured_source(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "evidence")
            write_evidence(path, ClockEvidence(SOURCE, time.time(), 0))
            with self.assertRaises(ClockEvidenceError):
                load_evidence(path, expected_source="https://another.example.test/time")
            self.assertEqual(load_evidence(path, expected_source=SOURCE).source, SOURCE)

    def test_rejects_same_host_cached_and_slow_sources(self):
        with self.assertRaises(ClockEvidenceError):
            measure("https://localhost:8801/")
        date = format_datetime(datetime.now(UTC))
        transport = httpx.MockTransport(lambda request: httpx.Response(200, headers={"Date": date, "Age": "5"}))
        with self.assertRaises(ClockEvidenceError):
            measure(SOURCE, transport=transport)
        transport = httpx.MockTransport(lambda request: httpx.Response(200, headers={"Date": date}))
        with self.assertRaises(ClockEvidenceError):
            measure(SOURCE, clock=mock.Mock(side_effect=[time.time(), time.time() + 2]), transport=transport)


if __name__ == "__main__":
    unittest.main()
