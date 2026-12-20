import contextlib
import io
import json
import os
import tempfile
import unittest

from postpatch import harness
from postpatch.cli import main


def run(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_assess_returns_zero(self):
        code, out, _ = run(["assess", "--bundle", "fixtures/bundles/clean-baseline"])
        self.assertEqual(code, 0)
        self.assertIn("CLEAN", out)

    def test_fail_on_p1_exits_one(self):
        code, _, _ = run(["assess", "--bundle", "fixtures/bundles/weaxor-57s", "--fail-on", "P1"])
        self.assertEqual(code, 1)

    def test_fail_on_p0_passes_for_clean_host(self):
        code, _, _ = run(["assess", "--bundle", "fixtures/bundles/clean-baseline", "--fail-on", "P0"])
        self.assertEqual(code, 0)

    def test_folder_of_bundles(self):
        code, out, _ = run(["assess", "--bundle", "fixtures/bundles", "--format", "json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["bundles"], 7)

    def test_hunt_skips_event_rules(self):
        code, out, _ = run(["hunt", "--bundle", "fixtures/bundles/weaxor-57s", "--format", "json"])
        self.assertEqual(code, 0)
        ids = [f["rule_id"] for f in json.loads(out)["assessments"][0]["findings"]]
        self.assertIn("PP-SHELL-001", ids)
        self.assertNotIn("PP-PROC-001", ids)

    def test_rules_command(self):
        code, out, _ = run(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("PP-SHELL-001", out)
        self.assertIn("PP-CORR-003", out)

    def test_harness_command(self):
        code, out, _ = run(["harness"])
        self.assertEqual(code, 0)
        self.assertIn("harness: PASS", out)

    def test_missing_bundle_exits_two(self):
        code, _, err = run(["assess", "--bundle", "fixtures/bundles/nope"])
        self.assertEqual(code, 2)
        self.assertIn("postpatch:", err)

    def test_html_output_file(self):
        handle, path = tempfile.mkstemp(suffix=".html")
        os.close(handle)
        try:
            code, _, _ = run(["assess", "--bundle", "fixtures/bundles/hidden-admin", "--format", "html", "--out", path])
            self.assertEqual(code, 0)
            with open(path, encoding="utf-8") as fh:
                self.assertIn("APP-INT-04", fh.read())
        finally:
            os.remove(path)

    def test_harness_module_agrees_with_command(self):
        ok, lines = harness.run()
        self.assertTrue(ok)
        self.assertEqual(len(lines), 7)
