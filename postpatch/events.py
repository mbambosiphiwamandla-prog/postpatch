"""Process, account and log events from the host's event export."""

import re
from typing import Dict, List

from . import rules
from .bundle import Bundle
from .model import Event, Finding, basename, iso

WEB_WORKERS = {"w3wp.exe", "w3wp", "httpd.exe"}
COMPILERS = {"vbc.exe", "csc.exe"}
SHELLS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "certutil.exe", "bitsadmin.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe",
    "curl.exe", "wget.exe", "net.exe", "net1.exe", "sc.exe", "whoami.exe",
}

MASQUERADE = re.compile(
    r"^(svchost|lsass|services|csrss|winlogon|explorer|smss|spoolsv|dllhost)"
    r"[._-][a-z0-9]{3,12}\.exe$"
)

USER_WRITABLE = (
    "\\programdata\\", "\\windows\\temp\\", "\\temp\\", "\\users\\",
    "\\public\\", "\\$recycle.bin\\", "\\perflogs\\",
)

LOG_CLEARED_IDS = {1102, 104}
ACCOUNT_CREATED_IDS = {4720, 4722}
ADMIN_GROUP_ADD_IDS = {4732, 4728}
SERVICE_INSTALL_IDS = {7045}
PROCESS_CREATE_IDS = {4688, 592}


def is_user_writable(path: str) -> bool:
    lower = str(path or "").replace("/", "\\").lower()
    return any(token in lower for token in USER_WRITABLE)


def _process_events(bundle: Bundle) -> List[Event]:
    return [e for e in bundle.events if e.event_id in PROCESS_CREATE_IDS]


def analyze(bundle: Bundle) -> List[Finding]:
    findings: List[Finding] = []
    processes = _process_events(bundle)

    # PP-PROC-001: web worker started a compiler.
    hits = [
        e for e in processes
        if e.parent_image in WEB_WORKERS and e.image in COMPILERS
    ]
    if hits:
        findings.append(
            rules.make(
                "PP-PROC-001",
                evidence=[
                    "%s -> %s (%s, %s)" % (e.parent_image, e.image, e.user or "user unknown", iso(e.ts))
                    for e in hits[:6]
                ],
                artifact=hits[0].ref(),
            )
        )

    # PP-PROC-002: masquerading system binary.
    hits = []
    for event in processes:
        image = event.image
        path = str(event.get("image", ""))
        if MASQUERADE.match(image):
            hits.append(event)
        elif image in {"svchost.exe", "lsass.exe", "services.exe"} and "\\system32\\" not in path.lower().replace("/", "\\"):
            hits.append(event)
    if hits:
        findings.append(
            rules.make(
                "PP-PROC-002",
                evidence=[
                    "%s running from %s (%s)" % (e.image_name, e.get("image", "unknown path"), iso(e.ts))
                    for e in hits[:6]
                ],
                artifact=hits[0].ref(),
            )
        )

    # PP-PROC-003: web worker started a shell or download utility.
    hits = [e for e in processes if e.parent_image in WEB_WORKERS and e.image in SHELLS]
    if hits:
        findings.append(
            rules.make(
                "PP-PROC-003",
                evidence=[
                    "%s -> %s (%s, %s)" % (e.parent_image, e.image, e.user or "user unknown", iso(e.ts))
                    for e in hits[:6]
                ],
                artifact=hits[0].ref(),
            )
        )

    # PP-PROC-004: MSBuild outside a build context.
    hits = [
        e for e in processes
        if e.image == "msbuild.exe" and is_user_writable(e.command_line)
    ]
    if hits:
        findings.append(
            rules.make(
                "PP-PROC-004",
                evidence=[
                    "msbuild.exe with a project in a user-writable path (%s)" % iso(e.ts)
                    for e in hits[:6]
                ],
                artifact=hits[0].ref(),
            )
        )

    # PP-PROC-005: event log cleared.
    hits = [e for e in bundle.events if e.event_id in LOG_CLEARED_IDS]
    if hits:
        findings.append(
            rules.make(
                "PP-PROC-005",
                evidence=["event %s at %s" % (e.event_id, iso(e.ts)) for e in hits[:6]],
                artifact=hits[0].ref(),
            )
        )

    # PP-PROC-006: account created and added to Administrators.
    created = [e for e in bundle.events if e.event_id in ACCOUNT_CREATED_IDS]
    promoted = [
        e for e in bundle.events
        if e.event_id in ADMIN_GROUP_ADD_IDS
        and "admin" in str(e.get("group", "")).lower()
    ]
    if created and promoted:
        findings.append(
            rules.make(
                "PP-PROC-006",
                evidence=[
                    "account created: %s at %s" % (e.get("account", "unknown"), iso(e.ts))
                    for e in created[:4]
                ] + [
                    "added to %s at %s" % (e.get("group", "administrators"), iso(e.ts))
                    for e in promoted[:4]
                ],
                artifact=created[0].ref(),
            )
        )

    # PP-PROC-007: service installed from a user-writable path.
    hits = [
        e for e in bundle.events
        if e.event_id in SERVICE_INSTALL_IDS and is_user_writable(e.get("image", ""))
    ]
    if hits:
        findings.append(
            rules.make(
                "PP-PROC-007",
                evidence=[
                    "service %s -> %s" % (e.get("service", "unnamed"), e.get("image", "unknown"))
                    for e in hits[:6]
                ],
                artifact=hits[0].ref(),
            )
        )

    # PP-PROC-008: process running from a user-writable directory.
    hits = [e for e in processes if is_user_writable(e.get("image", ""))]
    if hits:
        findings.append(
            rules.make(
                "PP-PROC-008",
                evidence=[
                    "%s from %s (%s)" % (e.image_name, e.get("image", ""), iso(e.ts))
                    for e in hits[:6]
                ],
                artifact=hits[0].ref(),
            )
        )

    return findings


def process_tree(bundle: Bundle, limit: int = 20) -> List[Dict[str, str]]:
    """Parent/child pairs worth showing in a report, newest first."""
    rows = []
    for event in sorted(_process_events(bundle), key=lambda e: e.ts or 0, reverse=True):
        rows.append({
            "ts": iso(event.ts) or "",
            "parent": event.parent_image,
            "child": event.image,
            "user": event.user,
            "image": str(event.get("image", "")),
        })
        if len(rows) >= limit:
            break
    return rows


def system_level(bundle: Bundle) -> List[str]:
    """Evidence lines where a web worker reached SYSTEM."""
    out = []
    for event in _process_events(bundle):
        if event.parent_image in WEB_WORKERS and "system" in event.user.lower():
            out.append("%s -> %s as %s at %s" % (event.parent_image, event.image, event.user, iso(event.ts)))
    return out
