import json
import unittest

from postpatch.bundle import Bundle, BundleError
from tests.helpers import TempBundle, base_host


class TestBundle(unittest.TestCase):
    def test_loads_fixture(self):
        bundle = Bundle.load("fixtures/bundles/weaxor-57s")
        self.assertEqual(bundle.host.hostname, "WEB-PRD-05")
        self.assertEqual(len(bundle.web_files), 4)
        self.assertEqual(len(bundle.events), 7)
        self.assertTrue(bundle.present["webroot"])
        self.assertTrue(bundle.present["events"])

    def test_missing_host_json_raises(self):
        with self.assertRaises(BundleError):
            Bundle.load("fixtures/bundles/does-not-exist")

    def test_manifest_mtime_wins_over_filesystem(self):
        bundle = Bundle.load("fixtures/bundles/webshell-survivor")
        shell = [f for f in bundle.web_files if f.rel.endswith("logo.png.aspx")][0]
        self.assertEqual(shell.mtime.strftime("%Y-%m-%dT%H:%M:%SZ"), "2026-12-09T22:14:00Z")

    def test_bad_event_line_becomes_warning(self):
        tmp = TempBundle(files={"webroot/Default.aspx": "ok"}, events=None)
        try:
            (tmp.root / "events.jsonl").write_text('{"ts": "2026-12-10T00:00:00Z", "id": 4688}\nnot json\n')
            bundle = Bundle.load(tmp.path)
            self.assertEqual(len(bundle.events), 1)
            self.assertTrue(any("line 2" in w for w in bundle.warnings))
        finally:
            tmp.cleanup()

    def test_patch_dates_come_from_latest_record(self):
        tmp = TempBundle(host=base_host(patches=[
            {"kb": "KB1", "installed_at": "2026-12-01T00:00:00Z", "rebooted_at": "2026-12-01T01:00:00Z"},
            {"kb": "KB2", "installed_at": "2026-12-11T02:14:00Z", "rebooted_at": "2026-12-11T02:40:00Z"},
        ]), files={"webroot/Default.aspx": "ok"})
        try:
            bundle = Bundle.load(tmp.path)
            self.assertEqual(bundle.host.patch_installed_at.strftime("%Y-%m-%d"), "2026-12-11")
            self.assertTrue(bundle.host.patch_active)
        finally:
            tmp.cleanup()

    def test_binary_extensions_are_not_read_as_text(self):
        tmp = TempBundle(files={"webroot/Default.aspx": "ok", "aspnet-temp/a/App_Web_x.dll": "MZ\u0000binary"})
        try:
            bundle = Bundle.load(tmp.path)
            dll = [f for f in bundle.cache_files if f.rel.endswith(".dll")][0]
            self.assertEqual(bundle.read_text(dll), "")
        finally:
            tmp.cleanup()
