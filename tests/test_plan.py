import unittest

from postpatch.assess import assess_bundle
from postpatch.bundle import Bundle
from postpatch.model import Assessment, Finding, HostFacts
from postpatch.plan import build_plan


def actions(assessment):
    return " | ".join(step["action"] for step in assessment.plan)


class TestPlan(unittest.TestCase):
    def _assess(self, name):
        return assess_bundle(Bundle.load("fixtures/bundles/" + name))

    def test_compromised_host_isolates_and_preserves(self):
        text = actions(self._assess("weaxor-57s"))
        self.assertIn("Isolate", text)
        self.assertIn("Preserve evidence", text)

    def test_system_level_execution_requires_rebuild(self):
        text = actions(self._assess("weaxor-57s"))
        self.assertIn("Rebuild", text)
        self.assertNotIn("Remove the listed web and cache artifacts", text)

    def test_web_shell_without_system_execution_removes_artifacts(self):
        text = actions(self._assess("webshell-survivor"))
        self.assertIn("Remove the listed web and cache artifacts", text)
        self.assertIn("logo.png.aspx", text)
        self.assertNotIn("Rebuild", text)

    def test_static_key_triggers_rotation(self):
        text = actions(self._assess("webshell-survivor"))
        self.assertIn("Rotate the ASP.NET MachineKey", text)

    def test_secrets_trigger_credential_rotation(self):
        text = actions(self._assess("weaxor-57s"))
        self.assertIn("Rotate every credential", text)

    def test_unexpected_accounts_trigger_disable_step(self):
        text = actions(self._assess("hidden-admin"))
        self.assertIn("Disable the unexpected accounts", text)

    def test_cleared_log_asks_for_forwarder_copy(self):
        text = actions(self._assess("hidden-admin"))
        self.assertIn("Pull event logs", text)

    def test_clean_host_has_no_eviction_work(self):
        text = actions(self._assess("clean-baseline"))
        self.assertIn("No eviction work", text)

    def test_patch_not_active_adds_a_patch_step(self):
        host = HostFacts(hostname="H", patch_installed_at=None)
        assessment = Assessment(host=host, findings=[], coverage={"webroot": True, "events": True})
        assessment.verdict = "SUSPECT"
        steps = build_plan(assessment)
        self.assertTrue(any("closing update" in s["action"] for s in steps))

    def test_steps_are_numbered_in_order(self):
        assessment = self._assess("weaxor-57s")
        numbers = [int(step["step"]) for step in assessment.plan]
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))
