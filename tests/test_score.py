import unittest

from postpatch import score
from postpatch.model import Assessment, Finding, HostFacts


def finding(severity, rule_id="R"):
    return Finding(rule_id, "t", severity)


FULL = {"webroot": True, "events": True, "config": True, "accounts": True, "aspnet_cache": True}


class TestScore(unittest.TestCase):
    def test_weights_and_cap(self):
        self.assertEqual(score.compute_score([finding("medium")]), 10)
        self.assertEqual(score.compute_score([finding("critical")] * 5), 100)

    def test_critical_has_a_floor(self):
        self.assertGreaterEqual(score.compute_score([finding("critical")]), 75)

    def test_verdicts(self):
        host = HostFacts(hostname="H")
        self.assertEqual(score.verdict_for(host, [], FULL), "CLEAN")
        self.assertEqual(score.verdict_for(host, [finding("medium")], FULL), "SUSPECT")
        self.assertEqual(score.verdict_for(host, [finding("high")], FULL), "SUSPECT")
        self.assertEqual(score.verdict_for(host, [finding("high"), finding("high")], FULL), "COMPROMISED")
        self.assertEqual(score.verdict_for(host, [finding("high"), finding("medium"), finding("medium")], FULL), "COMPROMISED")
        self.assertEqual(score.verdict_for(host, [finding("critical")], FULL), "COMPROMISED")

    def test_incomplete_coverage_is_not_clean(self):
        host = HostFacts(hostname="H")
        self.assertEqual(score.verdict_for(host, [], {"webroot": True}), "INSUFFICIENT")

    def test_hunt_mode_needs_only_the_web_root(self):
        host = HostFacts(hostname="H")
        self.assertEqual(score.verdict_for(host, [], {"webroot": True}, mode="hunt"), "CLEAN")

    def test_host_without_web_role_is_judged_on_events(self):
        host = HostFacts(hostname="H", expects_web=False)
        self.assertEqual(score.verdict_for(host, [], {"webroot": False, "events": True}), "CLEAN")

    def test_priority(self):
        self.assertEqual(score.priority_for(HostFacts(hostname="H", exposure="internet"), "COMPROMISED"), "P0")
        self.assertEqual(score.priority_for(HostFacts(hostname="H", exposure="internal"), "COMPROMISED"), "P1")
        self.assertEqual(score.priority_for(HostFacts(hostname="H"), "SUSPECT"), "P2")
        self.assertEqual(score.priority_for(HostFacts(hostname="H"), "INSUFFICIENT"), "P2")
        self.assertEqual(score.priority_for(HostFacts(hostname="H"), "CLEAN"), "P3")

    def test_apply_sets_everything(self):
        a = Assessment(host=HostFacts(hostname="H", exposure="internet"),
                       findings=[finding("critical", "PP-SHELL-001")], coverage=FULL)
        score.apply(a)
        self.assertEqual((a.verdict, a.priority, a.score), ("COMPROMISED", "P0", 75))

    def test_coverage_gaps(self):
        gaps = score.coverage_gaps(HostFacts(hostname="H"), {"webroot": False})
        self.assertTrue(any("web root" in g for g in gaps))
        self.assertTrue(any("patch" in g for g in gaps))
