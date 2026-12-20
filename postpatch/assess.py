"""Run every check over one bundle and produce an assessment."""

from typing import List

from . import cache, config, content, events, inventory, plan, rules, score
from .bundle import Bundle
from .model import Assessment, Finding, iso


def correlate(bundle: Bundle, findings: List[Finding], full: bool = True) -> List[Finding]:
    out: List[Finding] = []
    serious = [f for f in findings if f.severity in ("critical", "high")]

    has_key, key_files = config.static_machine_key(bundle)
    if full and has_key and serious:
        out.append(
            rules.make(
                "PP-CORR-001",
                evidence=[
                    "static MachineKey in %s" % ", ".join(key_files),
                    "compromise indicators: %s" % ", ".join(sorted({f.rule_id for f in serious})),
                ],
                artifact=key_files[0] if key_files else "",
            )
        )

    patch_at = bundle.host.patch_installed_at
    if patch_at:
        older = []
        for path, mtime in content.suspicious_artifacts(bundle, findings):
            if mtime and mtime < patch_at:
                older.append("%s written %s, before the patch at %s" % (path, iso(mtime), iso(patch_at)))
        for finding in findings:
            if finding.category == "aspnet-cache" and finding.artifact:
                for item in bundle.cache_files:
                    if item.rel == finding.artifact and item.mtime and item.mtime < patch_at:
                        older.append("%s written %s, before the patch at %s" % (item.rel, iso(item.mtime), iso(patch_at)))
        if older:
            out.append(
                rules.make(
                    "PP-CORR-002",
                    evidence=sorted(set(older))[:8],
                    artifact="",
                )
            )

    system_evidence = events.system_level(bundle) if full else []
    if system_evidence:
        out.append(
            rules.make(
                "PP-CORR-003",
                evidence=system_evidence[:6],
            )
        )
    return out


def dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out = []
    for finding in findings:
        key = (finding.rule_id, finding.artifact, tuple(finding.evidence))
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda f: (order.get(f.severity, 9), f.rule_id, f.artifact))
    return out


def assess_bundle(bundle: Bundle, categories=None) -> Assessment:
    findings: List[Finding] = []
    findings.extend(content.analyze(bundle))
    findings.extend(cache.analyze(bundle))
    if categories is None:
        findings.extend(events.analyze(bundle))
        findings.extend(inventory.analyze(bundle))
        findings.extend(config.analyze(bundle))
    findings = dedupe(findings)
    findings.extend(correlate(bundle, findings, full=categories is None))
    findings = dedupe(findings)

    assessment = Assessment(
        host=bundle.host,
        findings=findings,
        coverage=bundle.coverage(),
        mode="full" if categories is None else "hunt",
    )
    score.apply(assessment)

    notes = list(bundle.warnings)
    if bundle.host.patch_installed_at and not bundle.host.patch_active:
        notes.append(
            "Closing update recorded at %s but no later reboot: the patch is not active."
            % iso(bundle.host.patch_installed_at)
        )
    if not bundle.host.patch_installed_at:
        notes.append("No patch record in this bundle, so patch state could not be confirmed.")
    gaps = score.coverage_gaps(bundle.host, assessment.coverage)
    if gaps:
        notes.append("Collection gaps: %s." % ", ".join(gaps))
    if assessment.verdict == "INSUFFICIENT":
        notes.append(
            "The bundle does not hold enough evidence for a clean verdict. "
            "An incomplete collection is not a clean host."
        )
    assessment.notes = notes
    assessment.plan = plan.build_plan(assessment)
    return assessment


def assess_path(path: str, categories=None) -> List[Assessment]:
    """Assess a single bundle folder or a folder of bundles."""
    from pathlib import Path

    root = Path(path)
    if not root.exists():
        from .bundle import BundleError
        raise BundleError("bundle path not found: %s" % path)
    if (root / "host.json").exists():
        return [assess_bundle(Bundle.load(str(root)), categories)]
    out = []
    for child in sorted(root.iterdir()):
        if child.is_dir() and (child / "host.json").exists():
            out.append(assess_bundle(Bundle.load(str(child)), categories))
    if not out:
        from .bundle import BundleError
        raise BundleError("no bundles found under %s" % path)
    return out
