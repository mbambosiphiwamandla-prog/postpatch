"""Local account, service and scheduled-task inventory checks."""

from typing import List

from . import rules
from .bundle import Bundle
from .events import is_user_writable
from .model import Finding, iso, parse_ts

BUILTIN_ACCOUNTS = {"administrator", "guest", "defaultaccount", "wdagutilityaccount"}
STANDARD_SERVICE_ROOTS = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\program files\\", "c:\\program files (x86)\\")


def _approved(bundle: Bundle) -> set:
    return {name.strip().lower() for name in bundle.host.approved_accounts}


def analyze_accounts(bundle: Bundle) -> List[Finding]:
    findings: List[Finding] = []
    approved = _approved(bundle)
    if not bundle.accounts or not approved:
        return findings
    unexpected_admins = []
    unexpected_users = []
    for row in bundle.accounts:
        name = str(row.get("name", "")).strip()
        if not name:
            continue
        if row.get("enabled") is False:
            continue
        if name.lower() in approved:
            continue
        groups = [str(g).lower() for g in (row.get("groups") or [])]
        if any("administrators" in g for g in groups):
            unexpected_admins.append(name)
        elif name.lower() not in BUILTIN_ACCOUNTS:
            unexpected_users.append(name)
    if unexpected_admins:
        findings.append(
            rules.make(
                "PP-ACC-002",
                evidence=["administrator accounts outside the baseline: %s" % ", ".join(sorted(unexpected_admins))],
                artifact="accounts.json",
            )
        )
    if unexpected_users:
        findings.append(
            rules.make(
                "PP-ACC-001",
                evidence=["enabled accounts outside the baseline: %s" % ", ".join(sorted(unexpected_users))],
                artifact="accounts.json",
            )
        )
    return findings


def analyze_services(bundle: Bundle) -> List[Finding]:
    findings: List[Finding] = []
    hits = []
    for row in bundle.services:
        image = str(row.get("image", "")).strip()
        if not image:
            continue
        lower = image.lower().replace("/", "\\").strip('"')
        outside = not lower.startswith(STANDARD_SERVICE_ROOTS)
        unquoted = " " in image and not image.strip().startswith('"') and "\\system32\\" not in lower
        if outside or unquoted:
            reason = "outside the standard directories" if outside else "unquoted path"
            hits.append("%s -> %s (%s)" % (row.get("name", "unnamed"), image, reason))
    if hits:
        findings.append(rules.make("PP-SVC-001", evidence=hits[:8], artifact="services.json"))
    return findings


def analyze_tasks(bundle: Bundle) -> List[Finding]:
    findings: List[Finding] = []
    hits = []
    for row in bundle.tasks:
        action = str(row.get("action", "")).strip()
        if not action:
            continue
        created = parse_ts(row.get("created_at")) if row.get("created_at") else None
        if is_user_writable(action):
            hits.append("%s -> %s (user-writable path)" % (row.get("name", "unnamed"), action))
        elif created and bundle.host.patch_installed_at and created > bundle.host.patch_installed_at:
            hits.append(
                "%s -> %s (created %s, after the patch)"
                % (row.get("name", "unnamed"), action, iso(created))
            )
    if hits:
        findings.append(rules.make("PP-TASK-001", evidence=hits[:8], artifact="tasks.json"))
    return findings


def analyze(bundle: Bundle) -> List[Finding]:
    return analyze_accounts(bundle) + analyze_services(bundle) + analyze_tasks(bundle)
