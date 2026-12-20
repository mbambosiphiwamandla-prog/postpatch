import unittest

from postpatch import inventory
from postpatch.bundle import Bundle
from tests.helpers import TempBundle

ACCOUNTS = [
    {"name": "Administrator", "enabled": True, "groups": ["Administrators"]},
    {"name": "Guest", "enabled": False, "groups": ["Guests"]},
    {"name": "DefaultAppPool", "enabled": True, "groups": ["IIS_IUSRS"]},
]


class TestInventory(unittest.TestCase):
    def _analyze(self, accounts=None, services=None, tasks=None, host=None):
        tmp = TempBundle(files={"webroot/Default.aspx": "ok"}, host=host,
                         accounts=accounts, services=services, tasks=tasks)
        try:
            return inventory.analyze(Bundle.load(tmp.path))
        finally:
            tmp.cleanup()

    def test_unexpected_admin(self):
        rows = ACCOUNTS + [{"name": "svc_iis", "enabled": True, "groups": ["Administrators"]}]
        self.assertIn("PP-ACC-002", [f.rule_id for f in self._analyze(accounts=rows)])

    def test_unexpected_standard_user(self):
        rows = ACCOUNTS + [{"name": "helpdesk1", "enabled": True, "groups": ["Users"]}]
        self.assertIn("PP-ACC-001", [f.rule_id for f in self._analyze(accounts=rows)])

    def test_approved_accounts_are_quiet(self):
        self.assertEqual(self._analyze(accounts=ACCOUNTS), [])

    def test_disabled_unknown_account_is_quiet(self):
        rows = ACCOUNTS + [{"name": "old_admin", "enabled": False, "groups": ["Administrators"]}]
        self.assertEqual(self._analyze(accounts=rows), [])

    def test_service_outside_standard_directories(self):
        rows = [{"name": "WinIISHelper", "image": "C:\\ProgramData\\x\\w.exe"}]
        self.assertIn("PP-SVC-001", [f.rule_id for f in self._analyze(services=rows)])

    def test_standard_service_is_quiet(self):
        rows = [{"name": "W3SVC", "image": "c:\\windows\\system32\\svchost.exe -k iissvcs"}]
        self.assertEqual(self._analyze(services=rows), [])

    def test_task_in_user_writable_path(self):
        rows = [{"name": "Updater", "action": "C:\\ProgramData\\x\\run.bat"}]
        self.assertIn("PP-TASK-001", [f.rule_id for f in self._analyze(tasks=rows)])

    def test_task_created_after_patch(self):
        rows = [{"name": "Cleanup", "action": "C:\\Scripts\\cleanup.ps1", "created_at": "2026-12-12T00:00:00Z"}]
        self.assertIn("PP-TASK-001", [f.rule_id for f in self._analyze(tasks=rows)])

    def test_task_before_patch_in_standard_path_is_quiet(self):
        rows = [{"name": "Cleanup", "action": "C:\\Scripts\\cleanup.ps1", "created_at": "2026-11-01T00:00:00Z"}]
        self.assertEqual(self._analyze(tasks=rows), [])
