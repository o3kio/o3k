#!/usr/bin/env python3
"""Regression tests for the SQLx 0.8 PostgreSQL migration digest contract."""

import hashlib
import pathlib
import subprocess
import tempfile
import unittest

HELPER = pathlib.Path(__file__).with_name("derive-ea-migration-digest.py")


class MigrationDigestTests(unittest.TestCase):
    def test_digest_matches_sqlx_sha384_rows_and_normalized_description(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            first = b"-- migration one\nSELECT 1;\n"
            second = b"SELECT 'two';\n"
            (root / "0002_add_second.sql").write_bytes(second)
            (root / "0001_initial_schema.sql").write_bytes(first)
            # SQLx ignores files without the migration filename shape.
            (root / "README.md").write_text("ignored", encoding="utf-8")
            rows = [
                f"1|initial schema|{hashlib.sha384(first).hexdigest()}|t",
                f"2|add second|{hashlib.sha384(second).hexdigest()}|t",
            ]
            expected = hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest()
            actual = subprocess.check_output(
                ["python3", str(HELPER), str(root)], text=True
            ).strip()
            self.assertEqual(expected, actual)

    def test_duplicate_numeric_versions_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "1_one.sql").write_text("SELECT 1;", encoding="utf-8")
            (root / "01_two.sql").write_text("SELECT 2;", encoding="utf-8")
            result = subprocess.run(
                ["python3", str(HELPER), str(root)], capture_output=True, text=True
            )
            self.assertNotEqual(0, result.returncode)
            self.assertIn("duplicate migration version 1", result.stderr)

    def test_crlf_bytes_match_sqlx_checksum_semantics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            sql = b"-- CRLF migration\r\nSELECT 1;\r\n"
            (root / "1_crlf.sql").write_bytes(sql)
            expected_row = f"1|crlf|{hashlib.sha384(sql).hexdigest()}|t"
            expected = hashlib.sha256(expected_row.encode()).hexdigest()
            actual = subprocess.check_output(
                ["python3", str(HELPER), str(root)], text=True
            ).strip()
            self.assertEqual(expected, actual)

    def test_empty_migration_directory_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                ["python3", str(HELPER), directory], capture_output=True, text=True
            )
            self.assertNotEqual(0, result.returncode)
            self.assertIn("no SQLx PostgreSQL migrations found", result.stderr)


if __name__ == "__main__":
    unittest.main()
