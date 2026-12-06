"""Verify bounded ZIP reads, authentication timing, and original line-label alignment."""

import io
import re
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from http_range_zip import HTTPRangeFile
from inspect_ait_raw_auth import inspect_auth, read_lines


class RangeResponse(io.BytesIO):
    def __init__(self, data, start, end, total):
        super().__init__(data)
        self.status = 206
        self.headers = {"Content-Range": f"bytes {start}-{end}/{total}"}


class RawAuthInspectionTests(unittest.TestCase):
    def test_remote_zip_reads_only_verified_ranges_and_reuses_cache(self):
        memory = io.BytesIO()
        with ZipFile(memory, "w") as archive:
            archive.writestr("gather/server/logs/auth.log", "example line\n")
        data = memory.getvalue()

        def respond(request, timeout):
            first, last = map(int, re.fullmatch(r"bytes=(\d+)-(\d+)", request.get_header("Range")).groups())
            return RangeResponse(data[first:last + 1], first, last, len(data))

        with patch("http_range_zip.urllib.request.urlopen", side_effect=respond):
            reader = HTTPRangeFile("https://example.test/data.zip", len(data))
            with ZipFile(reader) as archive:
                self.assertEqual(list(read_lines(archive, "gather/server/logs/auth.log")), ["example line\n"])
            reader.seek(0)
            self.assertEqual(reader.read(2), b"PK")
            self.assertEqual(reader.requests_completed, 1)
            self.assertEqual(reader.bytes_fetched, len(data))
            reader.seek(len(data))
            self.assertEqual(reader.read(), b"")

    def test_unverified_ranges_and_exhausted_budget_are_rejected(self):
        bad = RangeResponse(b"1234", 0, 3, 4)
        bad.status = 200
        with patch("http_range_zip.urllib.request.urlopen", return_value=bad):
            with self.assertRaisesRegex(ValueError, "requested archive range"):
                HTTPRangeFile("https://example.test/data.zip", 4).read(1)
        with self.assertRaisesRegex(ValueError, "budget"):
            HTTPRangeFile("https://example.test/data.zip", 100, budget=1).read(1)
        with self.assertRaises(ValueError):
            HTTPRangeFile("https://example.test/data.zip", 100).seek(-1)

    def test_original_line_numbers_and_simulation_boundaries(self):
        lines = [
            "Jan 20 23:59:59 lab-host sshd[1]: Failed password for demo from 192.0.2.10 port 1234 ssh2\n",
            "Jan 21 00:00:00 lab-host sshd[1]: Accepted publickey for demo from 192.0.2.10 port 1234 ssh2\n",
            "Jan 24 03:01:00 lab-host sshd[1]: Failed password for demo from 192.0.2.10 port 1234 ssh2\n",
            "Jan 25 00:00:00 lab-host sshd[1]: Failed password for demo from 192.0.2.10 port 1234 ssh2\n",
        ]
        report = inspect_auth(lines, {3})
        self.assertEqual(report["counts"]["lines"], 4)
        self.assertEqual(report["counts"]["inside_simulation"], 2)
        self.assertEqual(report["counts"]["outside_simulation"], 2)
        self.assertEqual(report["counts"]["project_password_pattern_lines"], 1)
        self.assertEqual(report["counts"]["accepted_ssh_lines"], 1)
        self.assertEqual(report["failed_password_label_counts"], {"labelled": 1})
        self.assertEqual(report["first_observed_utc"], "2022-01-21T00:00:00+00:00")

    def test_bad_lines_do_not_become_password_evidence(self):
        report = inspect_auth(["unexpected format\n"], set())
        self.assertEqual(report["counts"]["unparsed_lines"], 1)
        self.assertEqual(report["counts"]["project_password_pattern_lines"], 0)
