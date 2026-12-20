"""Helpers for building throwaway bundles inside tests."""

import json
import os
import tempfile
from pathlib import Path


def base_host(**over):
    host = {
        "hostname": "TEST-01",
        "role": "iis-web",
        "os": {"product": "Windows Server 2022", "build": "10.0.20348"},
        "iis": {"version": "10.0"},
        "aspnet": {"version": "4.8"},
        "exposure": "internet",
        "criticality": "high",
        "expects_web": True,
        "approved_accounts": ["Administrator", "DefaultAppPool"],
        "app_roots": ["Default Web Site"],
        "patches": [
            {"kb": "KB5072234", "installed_at": "2026-12-11T02:14:00Z", "rebooted_at": "2026-12-11T02:40:00Z"}
        ],
        "collected_at": "2026-12-16T05:10:00Z",
    }
    host.update(over)
    return host


class TempBundle:
    def __init__(self, host=None, files=None, events=None, accounts=None, services=None, tasks=None):
        self.dir = tempfile.mkdtemp(prefix="pp-test-")
        self.root = Path(self.dir)
        (self.root / "host.json").write_text(json.dumps(host or base_host()), encoding="utf-8")
        manifest = {}
        for rel, value in (files or {}).items():
            if isinstance(value, tuple):
                mtime, content = value
            else:
                mtime, content = "2026-12-10T00:00:00Z", value
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            manifest[rel] = {"mtime": mtime}
        (self.root / "files.json").write_text(json.dumps(manifest), encoding="utf-8")
        if events is not None:
            with open(self.root / "events.jsonl", "w", encoding="utf-8") as handle:
                for row in events:
                    handle.write(json.dumps(row) + "\n")
        for name, rows in (("accounts.json", accounts), ("services.json", services), ("tasks.json", tasks)):
            if rows is not None:
                (self.root / name).write_text(json.dumps(rows), encoding="utf-8")

    @property
    def path(self):
        return self.dir

    def cleanup(self):
        for dirpath, dirnames, filenames in os.walk(self.root, topdown=False):
            for name in filenames:
                os.remove(os.path.join(dirpath, name))
            for name in dirnames:
                os.rmdir(os.path.join(dirpath, name))
        os.rmdir(self.root)
