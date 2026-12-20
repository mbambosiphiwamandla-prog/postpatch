import unittest

from postpatch import cache
from postpatch.bundle import Bundle
from tests.helpers import TempBundle

SOURCE = "// loader\nstring s = Request[\"d\"];\nbyte[] b = Convert.FromBase64String(s);\n// Assembly.Load(b)\n"


class TestCache(unittest.TestCase):
    def _analyze(self, files, host=None):
        tmp = TempBundle(files=files, host=host)
        try:
            return cache.analyze(Bundle.load(tmp.path))
        finally:
            tmp.cleanup()

    def test_compiled_source_with_request_input(self):
        findings = self._analyze({"aspnet-temp/root/x/App_Web_a.cs": SOURCE})
        self.assertIn("PP-CACHE-001", [f.rule_id for f in findings])

    def test_assembly_after_patch(self):
        findings = self._analyze({"aspnet-temp/root/x/App_Web_a.dll": ("2026-12-13T00:00:00Z", "MZ")})
        self.assertIn("PP-CACHE-002", [f.rule_id for f in findings])

    def test_assembly_before_patch_is_quiet(self):
        findings = self._analyze({"aspnet-temp/root/x/App_Web_a.dll": ("2026-12-01T00:00:00Z", "MZ")})
        self.assertEqual(findings, [])

    def test_benign_source_is_quiet(self):
        findings = self._analyze({"aspnet-temp/root/x/App_Web_a.cs": "// plain page\nint x = 1;\n"})
        self.assertEqual(findings, [])
