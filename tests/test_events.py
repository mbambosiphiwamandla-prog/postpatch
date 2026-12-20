import unittest

from postpatch import events
from postpatch.bundle import Bundle
from tests.helpers import TempBundle


def proc(ts, parent, image, user="NT AUTHORITY\\SYSTEM", **extra):
    row = {"ts": ts, "id": 4688, "parent_image": parent, "image": image, "user": user}
    row.update(extra)
    return row


class TestEvents(unittest.TestCase):
    def _analyze(self, rows):
        tmp = TempBundle(files={"webroot/Default.aspx": "ok"}, events=rows)
        try:
            return events.analyze(Bundle.load(tmp.path))
        finally:
            tmp.cleanup()

    def test_web_worker_compiler(self):
        rows = [proc("2026-12-10T08:38:12Z", "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                     "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\vbc.exe")]
        self.assertIn("PP-PROC-001", [f.rule_id for f in self._analyze(rows)])

    def test_msbuild_compiler_is_not_a_web_worker(self):
        rows = [proc("2026-12-14T09:01:00Z", "C:\\bin\\MSBuild.exe",
                     "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\vbc.exe", user="CONTOSO\\builder")]
        self.assertNotIn("PP-PROC-001", [f.rule_id for f in self._analyze(rows)])

    def test_masquerading_system_binary(self):
        rows = [proc("2026-12-10T08:38:52Z", "C:\\Windows\\System32\\notepad.exe",
                     "C:\\Windows\\System32\\svchost.eJqZs.exe")]
        self.assertIn("PP-PROC-002", [f.rule_id for f in self._analyze(rows)])

    def test_svchost_outside_system32(self):
        rows = [proc("2026-12-10T08:38:52Z", "C:\\Windows\\System32\\services.exe",
                     "C:\\ProgramData\\svchost.exe")]
        self.assertIn("PP-PROC-002", [f.rule_id for f in self._analyze(rows)])

    def test_web_worker_shell(self):
        rows = [proc("2026-12-10T08:40:00Z", "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                     "C:\\Windows\\System32\\cmd.exe")]
        self.assertIn("PP-PROC-003", [f.rule_id for f in self._analyze(rows)])

    def test_msbuild_from_user_path(self):
        rows = [proc("2026-12-12T10:00:00Z", "C:\\Windows\\System32\\cmd.exe",
                     "C:\\Program Files\\MSBuild.exe", command_line="MSBuild.exe C:\\Users\\Public\\build.proj")]
        self.assertIn("PP-PROC-004", [f.rule_id for f in self._analyze(rows)])

    def test_msbuild_in_build_directory_is_quiet(self):
        rows = [proc("2026-12-14T09:00:00Z", "C:\\Windows\\System32\\cmd.exe",
                     "C:\\Program Files\\MSBuild.exe", command_line="MSBuild.exe C:\\build\\app.csproj")]
        self.assertNotIn("PP-PROC-004", [f.rule_id for f in self._analyze(rows)])

    def test_log_cleared(self):
        rows = [{"ts": "2026-12-10T08:39:10Z", "id": 1102, "channel": "Security"}]
        self.assertIn("PP-PROC-005", [f.rule_id for f in self._analyze(rows)])

    def test_account_created_and_promoted(self):
        rows = [{"ts": "2026-12-13T14:02:00Z", "id": 4720, "account": "support2"},
                {"ts": "2026-12-13T14:03:00Z", "id": 4732, "account": "support2", "group": "Administrators"}]
        self.assertIn("PP-PROC-006", [f.rule_id for f in self._analyze(rows)])

    def test_created_account_without_promotion_is_quiet(self):
        rows = [{"ts": "2026-12-13T14:02:00Z", "id": 4720, "account": "helpdesk1"}]
        self.assertNotIn("PP-PROC-006", [f.rule_id for f in self._analyze(rows)])

    def test_service_install_from_temp(self):
        rows = [{"ts": "2026-12-12T10:14:00Z", "id": 7045, "service": "X",
                 "image": "C:\\Windows\\Temp\\wus.exe"}]
        self.assertIn("PP-PROC-007", [f.rule_id for f in self._analyze(rows)])

    def test_process_from_programdata(self):
        rows = [proc("2026-12-10T09:02:00Z", "C:\\Windows\\System32\\services.exe",
                     "C:\\ProgramData\\x\\w.exe")]
        self.assertIn("PP-PROC-008", [f.rule_id for f in self._analyze(rows)])

    def test_system_level_evidence(self):
        tmp = TempBundle(files={"webroot/Default.aspx": "ok"}, events=[
            proc("2026-12-10T08:38:12Z", "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "C:\\vbc.exe"),
            proc("2026-12-10T08:39:00Z", "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "C:\\vbc.exe",
                 user="IIS APPPOOL\\DefaultAppPool"),
        ])
        try:
            bundle = Bundle.load(tmp.path)
            self.assertEqual(len(events.system_level(bundle)), 1)
            self.assertEqual(events.process_tree(bundle)[0]["child"], "vbc.exe")
        finally:
            tmp.cleanup()

    def test_user_writable_paths(self):
        self.assertTrue(events.is_user_writable("C:\\ProgramData\\a\\b.exe"))
        self.assertTrue(events.is_user_writable("C:/Users/Public/x.exe"))
        self.assertFalse(events.is_user_writable("C:\\Program Files\\App\\app.exe"))
