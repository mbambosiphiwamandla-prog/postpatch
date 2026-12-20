"""Core data types shared by every PostPatch module."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def parse_ts(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp into an aware UTC datetime, or None."""
    if not value:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def basename(path: str) -> str:
    """Windows or POSIX basename, lowercased."""
    if not path:
        return ""
    text = str(path).replace("/", "\\")
    return text.rsplit("\\", 1)[-1].strip().lower()


@dataclass
class HostFacts:
    hostname: str
    role: str = "iis-web"
    os_product: str = ""
    os_build: str = ""
    iis_version: str = ""
    aspnet_version: str = ""
    exposure: str = "unknown"
    criticality: str = "unknown"
    patch_installed_at: Optional[datetime] = None
    rebooted_at: Optional[datetime] = None
    collected_at: Optional[datetime] = None
    approved_accounts: List[str] = field(default_factory=list)
    app_roots: List[str] = field(default_factory=list)
    patch_records: List[Dict[str, Any]] = field(default_factory=list)
    expects_web: bool = True

    @property
    def patch_active(self) -> bool:
        return bool(
            self.patch_installed_at
            and self.rebooted_at
            and self.rebooted_at >= self.patch_installed_at
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hostname": self.hostname,
            "role": self.role,
            "os": {"product": self.os_product, "build": self.os_build},
            "iis_version": self.iis_version,
            "aspnet_version": self.aspnet_version,
            "exposure": self.exposure,
            "criticality": self.criticality,
            "patch_installed_at": iso(self.patch_installed_at),
            "rebooted_at": iso(self.rebooted_at),
            "patch_active": self.patch_active,
            "collected_at": iso(self.collected_at),
            "expects_web": self.expects_web,
            "approved_accounts": list(self.approved_accounts),
            "app_roots": list(self.app_roots),
            "patch_records": list(self.patch_records),
        }


@dataclass
class BundleFile:
    rel: str
    path: str
    mtime: Optional[datetime]
    size: int


@dataclass
class Event:
    ts: Optional[datetime]
    event_id: Optional[int]
    data: Dict[str, Any] = field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    @property
    def image(self) -> str:
        return basename(str(self.data.get("image", "")))

    @property
    def image_name(self) -> str:
        """File name as written, for display in evidence."""
        raw = str(self.data.get("image", "")).replace("/", "\\")
        return raw.rsplit("\\", 1)[-1]

    @property
    def parent_image(self) -> str:
        return basename(str(self.data.get("parent_image", "")))

    @property
    def user(self) -> str:
        return str(self.data.get("user", "") or "")

    @property
    def command_line(self) -> str:
        return str(self.data.get("command_line", "") or "")

    def ref(self) -> str:
        return "event %s at %s" % (self.event_id, iso(self.ts) or "unknown time")


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    evidence: List[str] = field(default_factory=list)
    detail: str = ""
    artifact: str = ""
    mitre: List[str] = field(default_factory=list)
    category: str = ""

    @property
    def weight_key(self) -> str:
        return self.severity

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "mitre": list(self.mitre),
            "artifact": self.artifact,
            "detail": self.detail,
            "evidence": list(self.evidence),
        }


@dataclass
class Assessment:
    host: HostFacts
    findings: List[Finding] = field(default_factory=list)
    coverage: Dict[str, bool] = field(default_factory=dict)
    score: int = 0
    verdict: str = "INSUFFICIENT"
    priority: str = "P3"
    plan: List[Dict[str, str]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    mode: str = "full"

    def counts(self) -> Dict[str, int]:
        out = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            if finding.severity in out:
                out[finding.severity] += 1
        return out

    def rule_ids(self) -> List[str]:
        seen = []
        for finding in self.findings:
            if finding.rule_id not in seen:
                seen.append(finding.rule_id)
        return seen

    def has(self, rule_id: str) -> bool:
        return any(f.rule_id == rule_id for f in self.findings)

    def top_findings(self, limit: int = 3) -> List[Finding]:
        ordered = sorted(
            self.findings,
            key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id),
        )
        return ordered[:limit]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host.to_dict(),
            "verdict": self.verdict,
            "priority": self.priority,
            "score": self.score,
            "counts": self.counts(),
            "coverage": dict(self.coverage),
            "findings": [f.to_dict() for f in self.findings],
            "plan": list(self.plan),
            "notes": list(self.notes),
        }
