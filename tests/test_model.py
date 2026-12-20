import unittest

from postpatch.model import Assessment, Finding, HostFacts, basename, iso, parse_ts


class TestModel(unittest.TestCase):
    def test_parse_ts_zulu(self):
        dt = parse_ts("2026-12-11T02:14:00Z")
        self.assertEqual(iso(dt), "2026-12-11T02:14:00Z")

    def test_parse_ts_offset_is_converted_to_utc(self):
        dt = parse_ts("2026-12-11T04:14:00+02:00")
        self.assertEqual(iso(dt), "2026-12-11T02:14:00Z")

    def test_parse_ts_naive_is_utc(self):
        dt = parse_ts("2026-12-11T02:14:00")
        self.assertEqual(iso(dt), "2026-12-11T02:14:00Z")

    def test_parse_ts_invalid(self):
        self.assertIsNone(parse_ts("not a date"))
        self.assertIsNone(parse_ts(None))
        self.assertIsNone(parse_ts(""))

    def test_basename_handles_windows_and_posix(self):
        self.assertEqual(basename("C:\\Windows\\System32\\svchost.eJqZs.exe"), "svchost.ejqzs.exe")
        self.assertEqual(basename("/var/log/app.log"), "app.log")
        self.assertEqual(basename(""), "")

    def test_patch_active_requires_reboot_after_install(self):
        host = HostFacts(hostname="H", patch_installed_at=parse_ts("2026-12-11T02:00:00Z"),
                         rebooted_at=parse_ts("2026-12-11T01:00:00Z"))
        self.assertFalse(host.patch_active)
        host.rebooted_at = parse_ts("2026-12-11T03:00:00Z")
        self.assertTrue(host.patch_active)

    def test_assessment_counts_and_top(self):
        a = Assessment(host=HostFacts(hostname="H"), findings=[
            Finding("R1", "low one", "low"),
            Finding("R2", "critical one", "critical"),
            Finding("R3", "medium one", "medium"),
        ])
        self.assertEqual(a.counts()["critical"], 1)
        self.assertEqual(a.top_findings(1)[0].rule_id, "R2")
        self.assertEqual(a.rule_ids(), ["R1", "R2", "R3"])
        self.assertTrue(a.has("R3"))
        self.assertFalse(a.has("R9"))
