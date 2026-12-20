import json
import unittest

from postpatch import report
from postpatch.assess import assess_bundle
from postpatch.bundle import Bundle


class TestReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assessments = [
            assess_bundle(Bundle.load("fixtures/bundles/weaxor-57s")),
            assess_bundle(Bundle.load("fixtures/bundles/clean-baseline")),
        ]

    def test_console_mentions_hosts_and_verdicts(self):
        text = report.console(self.assessments)
        self.assertIn("WEB-PRD-05", text)
        self.assertIn("COMPROMISED", text)
        self.assertIn("EVICTION PLAN" if "EVICTION PLAN" in text else "PLAN", text)
        self.assertIn("CLEAN", text)

    def test_json_is_valid_and_complete(self):
        payload = json.loads(report.to_json(self.assessments))
        self.assertEqual(payload["tool"], "PostPatch")
        self.assertEqual(payload["bundles"], 2)
        first = payload["assessments"][0]
        self.assertIn("host", first)
        self.assertIn("findings", first)
        self.assertIn("plan", first)
        self.assertTrue(first["findings"])

    def test_json_never_contains_the_raw_password(self):
        text = report.to_json(self.assessments)
        self.assertNotIn("Contoso!Fixture9", text)

    def test_sarif_structure(self):
        sarif = json.loads(report.to_sarif(self.assessments))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "PostPatch")
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertIn("PP-SHELL-001", rule_ids)
        self.assertTrue(run["results"])
        levels = {r["level"] for r in run["results"]}
        self.assertTrue(levels & {"error", "warning", "note"})
        located = [r for r in run["results"] if "locations" in r]
        self.assertTrue(located)

    def test_html_contains_sections_and_no_secret(self):
        page = report.to_html(self.assessments)
        self.assertIn("<html", page)
        self.assertIn("WEB-PRD-05", page)
        self.assertIn("Eviction plan", page)
        self.assertNotIn("Contoso!Fixture9", page)

    def test_html_escapes_content(self):
        self.assertEqual(report._esc("<script>alert(1)</script>"),
                         "&lt;script&gt;alert(1)&lt;/script&gt;")

    def test_render_dispatches(self):
        self.assertTrue(report.render(self.assessments, "json").startswith("{"))
        self.assertIn("\"version\": \"2.1.0\"", report.render(self.assessments, "sarif"))
        self.assertTrue(report.render(self.assessments, "html").startswith("<!doctype"))
        self.assertIn("PostPatch", report.render(self.assessments, "console"))
