"""Build the eviction and rotation plan for one host."""

from typing import Dict, List

from .model import Assessment, iso


def _step(number: int, action: str, why: str, rules: str = "") -> Dict[str, str]:
    return {"step": str(number), "action": action, "why": why, "rules": rules}


def build_plan(assessment: Assessment) -> List[Dict[str, str]]:
    host = assessment.host
    rules = set(assessment.rule_ids())
    steps: List[Dict[str, str]] = []

    compromised = assessment.verdict == "COMPROMISED"
    suspect = assessment.verdict == "SUSPECT"

    if compromised:
        steps.append(_step(
            len(steps) + 1,
            "Isolate %s from the network" % host.hostname,
            "Stop lateral movement and further encryption while the scope is still unknown.",
        ))
        steps.append(_step(
            len(steps) + 1,
            "Preserve evidence before changing anything",
            "Memory, a disk image and the current event logs are the only record of what ran here.",
        ))

    rebuild = "PP-CORR-003" in rules or "PP-PROC-002" in rules
    if rebuild:
        steps.append(_step(
            len(steps) + 1,
            "Rebuild %s from a known-good image; do not clean it in place" % host.hostname,
            "The attacker reached SYSTEM through the web process. File cleanup leaves behind "
            "whatever persistence was not found, and the same web process can be re-entered.",
            "PP-CORR-003, PP-PROC-002",
        ))
    elif compromised:
        artifacts = sorted({
            f.artifact for f in assessment.findings
            if f.category in ("web-content", "aspnet-cache") and f.artifact
        })
        if artifacts:
            steps.append(_step(
                len(steps) + 1,
                "Remove the listed web and cache artifacts: %s" % ", ".join(artifacts[:8]),
                "These are the files the assessment flagged. Remove them only after the evidence "
                "copy is taken, and re-check every sibling file in the same directory.",
                ", ".join(sorted({f.rule_id for f in assessment.findings if f.category in ("web-content", "aspnet-cache")})),
            ))

    if "PP-CORR-001" in rules or "PP-KEY-001" in rules:
        steps.append(_step(
            len(steps) + 1,
            "Rotate the ASP.NET MachineKey (validationKey and decryptionKey), then invalidate every session",
            "With a static key an attacker can forge ViewState and authentication tickets without "
            "any account, so the keys have to be treated as stolen on this host.",
            "PP-CORR-001, PP-KEY-001",
        ))

    if "PP-SECRET-001" in rules:
        steps.append(_step(
            len(steps) + 1,
            "Rotate every credential stored in the configuration files named in the findings",
            "Anything readable on this host was readable by the attacker, including database and "
            "service account passwords. Rotate from a different machine.",
            "PP-SECRET-001",
        ))

    if "PP-ACC-002" in rules or "PP-ACC-001" in rules or "PP-PROC-006" in rules:
        steps.append(_step(
            len(steps) + 1,
            "Disable the unexpected accounts, then review every logon they made",
            "An account created or promoted on this host is the attacker's way back in.",
            "PP-ACC-001, PP-ACC-002, PP-PROC-006",
        ))

    if "PP-PROC-005" in rules:
        steps.append(_step(
            len(steps) + 1,
            "Pull event logs from the collectors for the window the cleared log covered",
            "The local log was cleared. The forwarder or SIEM copy is now the only timeline.",
            "PP-PROC-005",
        ))

    if not host.patch_active:
        reason = (
            "The closing update is recorded at %s but the host has not rebooted since."
            % iso(host.patch_installed_at)
            if host.patch_installed_at
            else "No closing update is recorded for this host."
        )
        steps.append(_step(
            len(steps) + 1,
            "Install the closing update and reboot, then confirm the patch is active",
            reason + " Patching is still required; it is just not the whole job.",
        ))

    if compromised or suspect:
        steps.append(_step(
            len(steps) + 1,
            "Recollect a fresh bundle after cleanup and run PostPatch again",
            "A single clean scan does not close an incident. The second collection is what proves "
            "the artifacts and the access are gone.",
        ))

    if not steps:
        steps.append(_step(
            1,
            "No eviction work is indicated by this bundle",
            "Keep the bundle with the host record and run PostPatch again after the next patch cycle.",
        ))

    return steps
