"""Load a host triage bundle from disk.

A bundle is the folder an incident responder collects from one host. PostPatch
never talks to the host; it only reads what is in the folder.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .model import BundleFile, Event, HostFacts, parse_ts

TEXT_SKIP_EXTENSIONS = {
    ".dll", ".exe", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2",
    ".zip", ".gz", ".7z", ".pdb", ".cache", ".pfx", ".cer", ".der", ".bin",
    ".mp4", ".mp3", ".wav", ".pdf", ".ttf", ".eot", ".so", ".lib", ".obj",
}

MAX_TEXT_BYTES = 262144


class BundleError(Exception):
    """Raised when a bundle cannot be read at all."""


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _walk(root: Path, base: Path) -> List[BundleFile]:
    out: List[BundleFile] = []
    if not base.exists():
        return out
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            try:
                size = full.stat().st_size
            except OSError:
                continue
            out.append(BundleFile(rel=_rel(root, full), path=str(full), mtime=None, size=size))
    return out


class Bundle:
    """One collected host folder."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.name = self.root.name
        self.host = HostFacts(hostname=self.name)
        self.manifest: Dict[str, Any] = {}
        self.web_files: List[BundleFile] = []
        self.cache_files: List[BundleFile] = []
        self.config_files: List[BundleFile] = []
        self.events: List[Event] = []
        self.accounts: List[Dict[str, Any]] = []
        self.services: List[Dict[str, Any]] = []
        self.tasks: List[Dict[str, Any]] = []
        self.warnings: List[str] = []
        self.present: Dict[str, bool] = {}

    # -- loading ---------------------------------------------------------
    @classmethod
    def load(cls, path: str) -> "Bundle":
        root = Path(path)
        if not root.exists() or not root.is_dir():
            raise BundleError("bundle folder not found: %s" % path)
        if not (root / "host.json").exists():
            raise BundleError("bundle has no host.json: %s" % path)
        bundle = cls(root)
        bundle._load_host()
        bundle._load_manifest()
        bundle._load_files()
        bundle._load_events()
        bundle.accounts = bundle._load_json_list("accounts.json")
        bundle.services = bundle._load_json_list("services.json")
        bundle.tasks = bundle._load_json_list("tasks.json")
        bundle.present = {
            "host": True,
            "webroot": bool(bundle.web_files),
            "aspnet_cache": bool(bundle.cache_files),
            "config": bool(bundle.config_files),
            "events": bool(bundle.events),
            "accounts": bool(bundle.accounts),
            "services": bool(bundle.services),
            "tasks": bool(bundle.tasks),
        }
        return bundle

    def _load_host(self) -> None:
        try:
            data = json.loads((self.root / "host.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise BundleError("host.json is not valid JSON: %s" % exc)
        os_info = data.get("os") or {}
        iis = data.get("iis") or {}
        aspnet = data.get("aspnet") or {}
        patches = data.get("patches") or data.get("patch_history") or []
        installed = [parse_ts(p.get("installed_at")) for p in patches if isinstance(p, dict)]
        reboots = [parse_ts(p.get("rebooted_at")) for p in patches if isinstance(p, dict)]
        installed = [d for d in installed if d]
        reboots = [d for d in reboots if d]
        self.host = HostFacts(
            hostname=str(data.get("hostname") or self.name),
            role=str(data.get("role") or "iis-web"),
            os_product=str(os_info.get("product") or data.get("os_product") or ""),
            os_build=str(os_info.get("build") or data.get("os_build") or ""),
            iis_version=str(iis.get("version") or data.get("iis_version") or ""),
            aspnet_version=str(aspnet.get("version") or data.get("aspnet_version") or ""),
            exposure=str(data.get("exposure") or "unknown").lower(),
            criticality=str(data.get("criticality") or "unknown").lower(),
            patch_installed_at=max(installed) if installed else None,
            rebooted_at=max(reboots) if reboots else None,
            collected_at=parse_ts(data.get("collected_at")),
            approved_accounts=[str(a) for a in (data.get("approved_accounts") or [])],
            app_roots=[str(a) for a in (data.get("app_roots") or [])],
            patch_records=[p for p in patches if isinstance(p, dict)],
            expects_web=bool(data.get("expects_web", True)),
        )

    def _load_manifest(self) -> None:
        path = self.root / "files.json"
        if not path.exists():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.warnings.append("files.json is not valid JSON; falling back to filesystem times")
            return
        if isinstance(data, dict):
            self.manifest = data

    def _load_files(self) -> None:
        self.web_files = _walk(self.root, self.root / "webroot")
        self.cache_files = _walk(self.root, self.root / "aspnet-temp")
        self.config_files = _walk(self.root, self.root / "config")
        for group in (self.web_files, self.cache_files, self.config_files):
            for item in group:
                item.mtime = self._mtime(item)

    def _mtime(self, item: BundleFile):
        entry = self.manifest.get(item.rel)
        if isinstance(entry, dict):
            parsed = parse_ts(entry.get("mtime"))
            if parsed:
                return parsed
        try:
            stamp = os.path.getmtime(item.path)
        except OSError:
            return None
        return datetime.fromtimestamp(stamp, tz=timezone.utc)

    def _load_events(self) -> None:
        path = self.root / "events.jsonl"
        if not path.exists():
            return
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            self.warnings.append("events.jsonl could not be read: %s" % exc)
            return
        for number, line in enumerate(lines, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except ValueError:
                self.warnings.append("events.jsonl line %d is not valid JSON" % number)
                continue
            if not isinstance(data, dict):
                continue
            event_id = data.get("id", data.get("event_id"))
            try:
                event_id = int(event_id) if event_id is not None else None
            except (TypeError, ValueError):
                event_id = None
            self.events.append(Event(ts=parse_ts(data.get("ts")), event_id=event_id, data=data))

    def _load_json_list(self, name: str) -> List[Dict[str, Any]]:
        path = self.root / name
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self.warnings.append("%s is not valid JSON: %s" % (name, exc))
            return []
        if isinstance(data, dict):
            for key in ("items", "entries", "list"):
                if isinstance(data.get(key), list):
                    return [row for row in data[key] if isinstance(row, dict)]
            return [data]
        if isinstance(data, list):
            return [row for row in data if isinstance(row, dict)]
        return []

    # -- reading ---------------------------------------------------------
    def read_text(self, item: BundleFile, limit: int = MAX_TEXT_BYTES) -> str:
        if Path(item.rel).suffix.lower() in TEXT_SKIP_EXTENSIONS:
            return ""
        try:
            with open(item.path, "rb") as handle:
                raw = handle.read(limit)
        except OSError:
            return ""
        return raw.decode("utf-8", errors="replace")

    def coverage(self) -> Dict[str, bool]:
        return dict(self.present)

    def config_texts(self) -> List[tuple]:
        return [(item, self.read_text(item)) for item in self.config_files]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "root": str(self.root),
            "host": self.host.to_dict(),
            "counts": {
                "web_files": len(self.web_files),
                "cache_files": len(self.cache_files),
                "config_files": len(self.config_files),
                "events": len(self.events),
                "accounts": len(self.accounts),
                "services": len(self.services),
                "tasks": len(self.tasks),
            },
            "present": dict(self.present),
            "warnings": list(self.warnings),
        }
