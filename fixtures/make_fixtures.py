"""Generate the synthetic triage bundles used by PostPatch's tests and harness.

Every bundle is invented. Hostnames, accounts, keys and payload fragments are
placeholders, and the "shell" files are inert text that is never served or run.
Run:  python3 fixtures/make_fixtures.py
"""

import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "bundles"


def write_bundle(name, host, files, events=None, accounts=None, services=None, tasks=None):
    base = ROOT / name
    if base.exists():
        for dirpath, dirnames, filenames in os.walk(base, topdown=False):
            for f in filenames:
                os.remove(os.path.join(dirpath, f))
            for d in dirnames:
                os.rmdir(os.path.join(dirpath, d))
        os.rmdir(base)
    base.mkdir(parents=True)
    (base / "host.json").write_text(json.dumps(host, indent=2) + "\n", encoding="utf-8")
    manifest = {}
    for rel, (mtime, content) in files.items():
        path = base / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        manifest[rel] = {"mtime": mtime}
    (base / "files.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if events is not None:
        with open(base / "events.jsonl", "w", encoding="utf-8") as handle:
            for row in events:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
    if accounts is not None:
        (base / "accounts.json").write_text(json.dumps(accounts, indent=2) + "\n", encoding="utf-8")
    if services is not None:
        (base / "services.json").write_text(json.dumps(services, indent=2) + "\n", encoding="utf-8")
    if tasks is not None:
        (base / "tasks.json").write_text(json.dumps(tasks, indent=2) + "\n", encoding="utf-8")
    print("wrote", base)


def host(name, **over):
    base = {
        "hostname": name,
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
    base.update(over)
    return base


BENIGN_PAGE = """<%@ Page Language="C#" %>
<html><head><title>Contoso intranet</title></head>
<body><% Response.Write("service status: ok"); %></body></html>
"""

BENIGN_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <customErrors mode="On" />
    <compilation debug="false" targetFramework="4.8" />
    <machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />
  </system.web>
</configuration>
"""

STATIC_KEY_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="portal" connectionString="Server=sql01;Database=portal;User Id=portal_app;Password=Contoso!Fixture9;" />
  </connectionStrings>
  <system.web>
    <customErrors mode="Off" />
    <machineKey validationKey="7F3A9C1E5B2D8A4F6C0E9B3D7A1F5C2E8B4D6A0F3C9E7B1D5A2F8C4E6B0D9A3F" decryptionKey="2B8E4C6A1D9F3B7E5A0C2D8F6B4E1A9C3D7F5B2E8A0C6D4F1B9E7A3C5D0F2B8E" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>
"""

SHELL_PAGE = """<%@ Page Language="C#" %>
<%-- synthetic fixture for PostPatch tests; inert text, never served or executed --%>
<%
    string c = Request["cmd"];
    // an execution sink would follow here (Process.Start) in a real shell
    Response.Write("synthetic fixture: " + c.Length);
%>
"""

CACHE_SOURCE = """// synthetic fixture for PostPatch tests; inert text, never compiled or run
using System;
public class Loader
{
    public string Run()
    {
        string input = Request["data"];
        byte[] raw = Convert.FromBase64String(input);
        // Assembly.Load(raw) would run the decoded bytes here
        return raw.Length.ToString();
    }
}
"""


def main():
    # 1. Clean host: patched, rebooted, nothing unusual.
    write_bundle(
        "clean-baseline",
        host("WEB-PRD-01"),
        {
            "webroot/Default.aspx": ("2026-11-20T09:00:00Z", BENIGN_PAGE),
            "webroot/content/site.css": ("2026-11-20T09:00:00Z", "body{font-family:sans-serif}\n"),
            "config/web.config": ("2026-11-20T09:00:00Z", BENIGN_CONFIG),
            "config/applicationHost.config": ("2026-11-20T09:00:00Z", "<configuration><system.applicationHost /></configuration>\n"),
        },
        events=[
            {"ts": "2026-12-12T06:00:00Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\services.exe",
             "image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "user": "IIS APPPOOL\\DefaultAppPool"},
            {"ts": "2026-12-13T06:00:00Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\svchost.exe",
             "image": "C:\\Windows\\System32\\svchost.exe", "user": "NT AUTHORITY\\SYSTEM"},
        ],
        accounts=[
            {"name": "Administrator", "enabled": True, "groups": ["Administrators"]},
            {"name": "Guest", "enabled": False, "groups": ["Guests"]},
            {"name": "DefaultAppPool", "enabled": True, "groups": ["IIS_IUSRS"]},
        ],
        services=[
            {"name": "W3SVC", "image": "c:\\windows\\system32\\svchost.exe -k iissvcs", "start": "auto"},
            {"name": "Winmgmt", "image": "C:\\Windows\\system32\\svchost.exe -k netsvcs", "start": "auto"},
        ],
        tasks=[],
    )

    # 2. The 57-second chain: exploited before the patch, then patched.
    write_bundle(
        "weaxor-57s",
        host("WEB-PRD-05", criticality="critical"),
        {
            "webroot/Default.aspx": ("2026-11-20T09:00:00Z", BENIGN_PAGE),
            "webroot/uploads/logo.jpg": ("2026-11-20T09:00:00Z", "synthetic placeholder for an image\n"),
            "webroot/uploads/photo.jpg.aspx": ("2026-12-10T08:38:12Z", SHELL_PAGE),
            "webroot/portal/update.aspx": ("2026-12-12T03:10:00Z", SHELL_PAGE),
            "aspnet-temp/root/9f2c1a8b/App_Web_k3j9x.cs": ("2026-12-10T08:38:20Z", CACHE_SOURCE),
            "aspnet-temp/root/9f2c1a8b/App_Web_k3j9x.dll": ("2026-12-10T08:38:21Z", "MZ synthetic placeholder\n"),
            "config/web.config": ("2026-12-10T08:39:30Z", STATIC_KEY_CONFIG),
        },
        events=[
            {"ts": "2026-12-10T08:38:12Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
             "image": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\vbc.exe", "user": "NT AUTHORITY\\SYSTEM"},
            {"ts": "2026-12-10T08:38:20Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
             "image": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\cvtres.exe", "user": "NT AUTHORITY\\SYSTEM"},
            {"ts": "2026-12-10T08:38:40Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
             "image": "C:\\Windows\\System32\\notepad.exe", "user": "NT AUTHORITY\\SYSTEM"},
            {"ts": "2026-12-10T08:38:52Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\notepad.exe",
             "image": "C:\\Windows\\System32\\svchost.eJqZs.exe", "user": "NT AUTHORITY\\SYSTEM"},
            {"ts": "2026-12-10T08:39:10Z", "id": 1102, "channel": "Security", "user": "NT AUTHORITY\\SYSTEM"},
            {"ts": "2026-12-10T08:41:00Z", "id": 7045, "service": "WinIISHelper",
             "image": "C:\\ProgramData\\WinIISHelper\\w.exe", "user": "NT AUTHORITY\\SYSTEM"},
            {"ts": "2026-12-10T09:02:00Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\services.exe",
             "image": "C:\\ProgramData\\WinIISHelper\\w.exe", "user": "NT AUTHORITY\\SYSTEM"},
        ],
        accounts=[
            {"name": "Administrator", "enabled": True, "groups": ["Administrators"]},
            {"name": "Guest", "enabled": False, "groups": ["Guests"]},
            {"name": "DefaultAppPool", "enabled": True, "groups": ["IIS_IUSRS"]},
            {"name": "svc_iis", "enabled": True, "groups": ["Administrators"]},
        ],
        services=[
            {"name": "W3SVC", "image": "c:\\windows\\system32\\svchost.exe -k iissvcs", "start": "auto"},
            {"name": "WinIISHelper", "image": "C:\\ProgramData\\WinIISHelper\\w.exe", "start": "auto"},
        ],
        tasks=[
            {"name": "UpdaterTask", "action": "C:\\ProgramData\\WinIISHelper\\run.bat", "created_at": "2026-12-10T08:45:00Z"},
        ],
    )

    # 3. MSBuild hosting: a signed binary used to run the payload.
    write_bundle(
        "msbuild-sorry",
        host("WEB-APP-02", exposure="internal", criticality="medium"),
        {
            "webroot/Default.aspx": ("2026-12-12T10:05:00Z", BENIGN_PAGE),
            "webroot/index.html.sorry": ("2026-12-12T10:20:00Z", "synthetic placeholder for an encrypted file\n"),
            "config/web.config": ("2026-11-20T09:00:00Z", BENIGN_CONFIG),
        },
        events=[
            {"ts": "2026-12-12T10:00:00Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\cmd.exe",
             "image": "C:\\Program Files\\Microsoft Visual Studio\\2022\\BuildTools\\MSBuild\\Current\\Bin\\MSBuild.exe",
             "user": "NT AUTHORITY\\SYSTEM", "command_line": "MSBuild.exe C:\\Users\\Public\\build.proj"},
            {"ts": "2026-12-12T10:14:00Z", "id": 7045, "service": "WinUpdateSvc",
             "image": "C:\\Windows\\Temp\\wus.exe", "user": "NT AUTHORITY\\SYSTEM"},
            {"ts": "2026-12-12T10:15:00Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\services.exe",
             "image": "C:\\Windows\\Temp\\wus.exe", "user": "NT AUTHORITY\\SYSTEM"},
        ],
        accounts=[
            {"name": "Administrator", "enabled": True, "groups": ["Administrators"]},
            {"name": "Guest", "enabled": False, "groups": ["Guests"]},
            {"name": "DefaultAppPool", "enabled": True, "groups": ["IIS_IUSRS"]},
        ],
        services=[
            {"name": "W3SVC", "image": "c:\\windows\\system32\\svchost.exe -k iissvcs", "start": "auto"},
            {"name": "WinUpdateSvc", "image": "C:\\Windows\\Temp\\wus.exe", "start": "auto"},
        ],
        tasks=[],
    )

    # 4. A shell that predates the patch and survived it. No event telemetry.
    write_bundle(
        "webshell-survivor",
        host("WEB-DMZ-03", patches=[{"kb": "KB5072234", "installed_at": "2026-12-12T04:00:00Z", "rebooted_at": "2026-12-12T04:20:00Z"}]),
        {
            "webroot/Default.aspx": ("2026-11-20T09:00:00Z", BENIGN_PAGE),
            "webroot/images/logo.png.aspx": ("2026-12-09T22:14:00Z", SHELL_PAGE),
            "aspnet-temp/root/aa11bb/App_Web_zz.dll": ("2026-12-13T01:00:00Z", "MZ synthetic placeholder\n"),
            "config/web.config": ("2026-12-09T22:20:00Z", STATIC_KEY_CONFIG),
        },
        accounts=None,
        services=None,
        tasks=None,
    )

    # 5. A hidden administrator, no web shell.
    write_bundle(
        "hidden-admin",
        host("APP-INT-04", exposure="internal", criticality="high"),
        {
            "webroot/Default.aspx": ("2026-11-20T09:00:00Z", BENIGN_PAGE),
            "config/web.config": ("2026-11-20T09:00:00Z", BENIGN_CONFIG),
        },
        events=[
            {"ts": "2026-12-13T14:02:00Z", "id": 4720, "account": "support2", "user": "NT AUTHORITY\\SYSTEM"},
            {"ts": "2026-12-13T14:03:00Z", "id": 4732, "account": "support2", "group": "Administrators",
             "user": "NT AUTHORITY\\SYSTEM"},
            {"ts": "2026-12-13T14:10:00Z", "id": 1102, "channel": "Security", "user": "NT AUTHORITY\\SYSTEM"},
        ],
        accounts=[
            {"name": "Administrator", "enabled": True, "groups": ["Administrators"]},
            {"name": "Guest", "enabled": False, "groups": ["Guests"]},
            {"name": "DefaultAppPool", "enabled": True, "groups": ["IIS_IUSRS"]},
            {"name": "support2", "enabled": True, "groups": ["Administrators"]},
        ],
        services=[{"name": "W3SVC", "image": "c:\\windows\\system32\\svchost.exe -k iissvcs", "start": "auto"}],
        tasks=[],
    )

    # 6. A collection that is too thin to judge.
    write_bundle(
        "incomplete-bundle",
        host("LEGACY-01", exposure="internal", criticality="low", patches=[], collected_at="2026-12-16T05:00:00Z"),
        {},
        events=None,
        accounts=None,
        services=None,
        tasks=None,
    )

    # 7. A build server where compilers are normal: the false-positive control.
    write_bundle(
        "benign-build",
        host(
            "BUILD-01",
            role="build-server",
            exposure="internal",
            criticality="medium",
            expects_web=False,
            approved_accounts=["Administrator", "builder"],
            app_roots=[],
        ),
        {"config/applicationHost.config": ("2026-11-20T09:00:00Z", "<configuration />\n")},
        events=[
            {"ts": "2026-12-14T09:00:00Z", "id": 4688,
             "parent_image": "C:\\Windows\\System32\\cmd.exe",
             "image": "C:\\Program Files\\Microsoft Visual Studio\\2022\\BuildTools\\MSBuild\\Current\\Bin\\MSBuild.exe",
             "user": "CONTOSO\\builder", "command_line": "MSBuild.exe C:\\build\\portal.csproj"},
            {"ts": "2026-12-14T09:01:00Z", "id": 4688,
             "parent_image": "C:\\Program Files\\Microsoft Visual Studio\\2022\\BuildTools\\MSBuild\\Current\\Bin\\MSBuild.exe",
             "image": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\vbc.exe",
             "user": "CONTOSO\\builder"},
        ],
        accounts=[
            {"name": "Administrator", "enabled": True, "groups": ["Administrators"]},
            {"name": "builder", "enabled": True, "groups": ["Users"]},
        ],
        services=[{"name": "Winmgmt", "image": "C:\\Windows\\system32\\svchost.exe -k netsvcs", "start": "auto"}],
        tasks=[],
    )


if __name__ == "__main__":
    main()
