"""Scoring, verdict and priority.

The verdict is deliberately blunt: this tool exists to decide whether a host that
looks patched should still be treated as owned.
"""

from typing import Dict, List

from .model import Assessment, Finding, HostFacts

WEIGHTS = {"critical": 45, "high": 22, "medium": 10, "low": 4}
VERDICTS = ("COMPROMISED", "SUSPECT", "CLEAN", "INSUFFICIENT")


def coverage_ok(host: HostFacts, coverage: Dict[str, bool], mode: str = "full") -> bool:
    web_ok = bool(coverage.get("webroot")) or not host.expects_web
    if mode == "hunt":
        return web_ok
    evidence_ok = bool(coverage.get("events") or coverage.get("accounts") or coverage.get("config"))
    return web_ok and evidence_ok


def compute_score(findings: List[Finding]) -> int:
    total = sum(WEIGHTS.get(f.severity, 0) for f in findings)
    if any(f.severity == "critical" for f in findings):
        total = max(total, 75)
    return min(100, total)


def verdict_for(host: HostFacts, findings: List[Finding], coverage: Dict[str, bool], mode: str = "full") -> str:
    if not coverage_ok(host, coverage, mode):
        return "INSUFFICIENT"
    critical = sum(1 for f in findings if f.severity == "critical")
    high = sum(1 for f in findings if f.severity == "high")
    medium = sum(1 for f in findings if f.severity == "medium")
    if critical or high >= 2 or (high >= 1 and medium >= 2):
        return "COMPROMISED"
    if high or medium:
        return "SUSPECT"
    return "CLEAN"


def priority_for(host: HostFacts, verdict: str) -> str:
    if verdict == "COMPROMISED":
        return "P0" if host.exposure == "internet" else "P1"
    if verdict in ("SUSPECT", "INSUFFICIENT"):
        return "P2"
    return "P3"


def apply(assessment: Assessment) -> Assessment:
    assessment.score = compute_score(assessment.findings)
    assessment.verdict = verdict_for(assessment.host, assessment.findings, assessment.coverage, assessment.mode)
    assessment.priority = priority_for(assessment.host, assessment.verdict)
    return assessment


def coverage_gaps(host: HostFacts, coverage: Dict[str, bool]) -> List[str]:
    gaps = []
    if host.expects_web and not coverage.get("webroot"):
        gaps.append("no web root export")
    if not coverage.get("events"):
        gaps.append("no event log export")
    if not coverage.get("config"):
        gaps.append("no configuration export")
    if not coverage.get("accounts"):
        gaps.append("no local account export")
    if not host.patch_installed_at:
        gaps.append("no patch record")
    return gaps
