"""The PostPatch rule catalogue.

Every rule lives here as data so that reports, SARIF and the `rules` command
all read from one place. Evaluation code lives in the modules named below.
"""

from typing import Any, Dict, List

from .model import Finding

RULES: Dict[str, Dict[str, Any]] = {
    # --- Web content -------------------------------------------------------
    "PP-SHELL-001": {
        "title": "Web page combines request input with code execution",
        "severity": "critical",
        "category": "web-content",
        "mitre": ["T1505.003"],
        "module": "content",
        "detail": "A server-side page or script reads request input and passes it to an "
        "execution sink. This is the shape of a web shell.",
    },
    "PP-SHELL-002": {
        "title": "Encoded payload is decoded and executed",
        "severity": "high",
        "category": "web-content",
        "mitre": ["T1027", "T1505.003"],
        "module": "content",
        "detail": "A server-side file decodes base64 and loads or runs the result, which "
        "hides the payload from a plain-text review.",
    },
    "PP-SHELL-003": {
        "title": "Obfuscated code in a server-side file",
        "severity": "medium",
        "category": "web-content",
        "mitre": ["T1027"],
        "module": "content",
        "detail": "Several obfuscation signals in one file: character codes, split strings, "
        "very long identifiers, or a high-entropy literal.",
    },
    "PP-SHELL-004": {
        "title": "Server-side script in an upload or static-content directory",
        "severity": "medium",
        "category": "web-content",
        "mitre": ["T1505.003"],
        "module": "content",
        "detail": "A script with a double extension or a server-side extension sits where "
        "only images or uploaded files belong.",
    },
    "PP-SHELL-005": {
        "title": "Server-side file appeared after the patch was installed",
        "severity": "medium",
        "category": "web-content",
        "mitre": ["T1505.003"],
        "module": "content",
        "detail": "The file is newer than the closing update. Confirm it came from a "
        "deployment rather than from the attacker.",
    },
    # --- ASP.NET compilation cache ----------------------------------------
    "PP-CACHE-001": {
        "title": "Source compiled in the ASP.NET cache reads request input or runs code",
        "severity": "critical",
        "category": "aspnet-cache",
        "mitre": ["T1505.003", "T1027.004"],
        "module": "cache",
        "detail": "The ASP.NET temporary cache holds source that was never part of a "
        "deployment. This is the in-memory loader pattern.",
    },
    "PP-CACHE-002": {
        "title": "Assembly compiled in the ASP.NET cache after the patch",
        "severity": "high",
        "category": "aspnet-cache",
        "mitre": ["T1027.004"],
        "module": "cache",
        "detail": "A cached assembly is newer than the closing update and cannot be tied "
        "to a deployment.",
    },
    # --- Process and account events ---------------------------------------
    "PP-PROC-001": {
        "title": "Web worker started a compiler",
        "severity": "critical",
        "category": "process",
        "mitre": ["T1027.004", "T1059"],
        "module": "events",
        "detail": "w3wp.exe spawning vbc.exe or csc.exe is the compile-in-IIS technique.",
    },
    "PP-PROC-002": {
        "title": "Masquerading system binary",
        "severity": "critical",
        "category": "process",
        "mitre": ["T1036.005"],
        "module": "events",
        "detail": "A process name imitates a Windows system binary with a random suffix.",
    },
    "PP-PROC-003": {
        "title": "Web worker started a shell or download utility",
        "severity": "high",
        "category": "process",
        "mitre": ["T1059", "T1105"],
        "module": "events",
        "detail": "A web worker process spawned cmd, PowerShell, certutil or similar.",
    },
    "PP-PROC-004": {
        "title": "MSBuild used outside a build context",
        "severity": "high",
        "category": "process",
        "mitre": ["T1127.001"],
        "module": "events",
        "detail": "MSBuild ran a project from a user-writable directory, a known way to "
        "host a payload inside a signed binary.",
    },
    "PP-PROC-005": {
        "title": "Event log was cleared",
        "severity": "high",
        "category": "process",
        "mitre": ["T1070.001"],
        "module": "events",
        "detail": "A security or system log was cleared, which destroys the evidence "
        "needed to scope a compromise.",
    },
    "PP-PROC-006": {
        "title": "Local account created and added to Administrators",
        "severity": "high",
        "category": "process",
        "mitre": ["T1136.001", "T1098"],
        "module": "events",
        "detail": "A new local account joined the administrators group.",
    },
    "PP-PROC-007": {
        "title": "Service installed from a user-writable path",
        "severity": "medium",
        "category": "process",
        "mitre": ["T1543.003"],
        "module": "events",
        "detail": "A service was installed with its binary outside System32 and "
        "Program Files.",
    },
    "PP-PROC-008": {
        "title": "Process running from a user-writable directory",
        "severity": "medium",
        "category": "process",
        "mitre": ["T1036", "T1059"],
        "module": "events",
        "detail": "An executable ran from ProgramData, Temp, Users or Public.",
    },
    # --- Local inventory --------------------------------------------------
    "PP-ACC-001": {
        "title": "Local account is not in the approved baseline",
        "severity": "high",
        "category": "accounts",
        "mitre": ["T1136.001"],
        "module": "inventory",
        "detail": "An enabled local account does not appear in the approved list for "
        "this host.",
    },
    "PP-ACC-002": {
        "title": "Unexpected account holds administrator rights",
        "severity": "critical",
        "category": "accounts",
        "mitre": ["T1098"],
        "module": "inventory",
        "detail": "An account outside the baseline is a member of the local "
        "Administrators group.",
    },
    "PP-SVC-001": {
        "title": "Service binary outside the standard directories",
        "severity": "medium",
        "category": "services",
        "mitre": ["T1543.003"],
        "module": "inventory",
        "detail": "A service points at a binary outside System32 or Program Files, or "
        "its path is unquoted.",
    },
    "PP-TASK-001": {
        "title": "Scheduled task runs from a user-writable path",
        "severity": "medium",
        "category": "tasks",
        "mitre": ["T1053.005"],
        "module": "inventory",
        "detail": "A scheduled task executes a script or binary from ProgramData, Temp, "
        "Users or Public.",
    },
    # --- Configuration and keys -------------------------------------------
    "PP-KEY-001": {
        "title": "Static ASP.NET MachineKey",
        "severity": "high",
        "category": "config",
        "mitre": ["T1552.001"],
        "module": "config",
        "detail": "Explicit validation and decryption keys are configured. Anyone who "
        "read them can forge ViewState and authentication tickets.",
    },
    "PP-SECRET-001": {
        "title": "Plaintext credential in a configuration file",
        "severity": "high",
        "category": "config",
        "mitre": ["T1552.001"],
        "module": "config",
        "detail": "A configuration file holds a password in plaintext. Values are "
        "masked in every report.",
    },
    "PP-CONFIG-001": {
        "title": "Detailed errors exposed to clients",
        "severity": "low",
        "category": "config",
        "mitre": ["T1592"],
        "module": "config",
        "detail": "customErrors is off or debug is on, which hands stack traces to an "
        "attacker.",
    },
    # --- Correlation ------------------------------------------------------
    "PP-CORR-001": {
        "title": "Static MachineKey on a host with compromise indicators",
        "severity": "critical",
        "category": "correlation",
        "mitre": ["T1552.001", "T1606"],
        "module": "assess",
        "detail": "The keys must be treated as stolen. Rotate validation and decryption "
        "keys, then invalidate all sessions.",
    },
    "PP-CORR-002": {
        "title": "Suspicious artifact predates the patch",
        "severity": "high",
        "category": "correlation",
        "mitre": ["T1505.003"],
        "module": "assess",
        "detail": "The artifact was written before the closing update was installed, so "
        "the patch did not remove it. This is the survived-the-patch case.",
    },
    "PP-CORR-003": {
        "title": "System-level execution from a web worker",
        "severity": "critical",
        "category": "correlation",
        "mitre": ["T1068"],
        "module": "assess",
        "detail": "The attacker reached SYSTEM through the web process. Cleaning files "
        "is not enough; rebuild the host from a known-good image.",
    },
}

# Order used when listing rules and when several findings share a severity.
RULE_ORDER: List[str] = list(RULES.keys())


def meta(rule_id: str) -> Dict[str, Any]:
    return RULES.get(rule_id, {})


def make(rule_id: str, evidence: List[str] = None, detail: str = "", artifact: str = "") -> Finding:
    """Build a finding from the catalogue so titles stay consistent."""
    entry = RULES.get(rule_id, {})
    return Finding(
        rule_id=rule_id,
        title=entry.get("title", rule_id),
        severity=entry.get("severity", "medium"),
        evidence=list(evidence or []),
        detail=detail or entry.get("detail", ""),
        artifact=artifact,
        mitre=list(entry.get("mitre", [])),
        category=entry.get("category", ""),
    )
