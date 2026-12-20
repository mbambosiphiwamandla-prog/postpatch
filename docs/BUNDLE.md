# The bundle format

PostPatch reads a folder. Nothing in this tool contacts a host, so the quality of the answer depends on the quality of the collection. This page defines the layout and the fields.

```
WEB-PRD-05/
  host.json
  files.json
  webroot/            export of the site content
  aspnet-temp/        export of Temporary ASP.NET Files
  config/             copies of web.config and applicationHost.config
  events.jsonl        exported process, account, service and log events
  accounts.json       local users and groups
  services.json       services and drivers
  tasks.json          scheduled tasks
```

Only `host.json` is required. Everything else is optional, and a missing piece lowers coverage instead of failing the run.

## host.json

```json
{
  "hostname": "WEB-PRD-05",
  "role": "iis-web",
  "os": {"product": "Windows Server 2022", "build": "10.0.20348"},
  "iis": {"version": "10.0"},
  "aspnet": {"version": "4.8"},
  "exposure": "internet",
  "criticality": "high",
  "expects_web": true,
  "approved_accounts": ["Administrator", "DefaultAppPool"],
  "app_roots": ["Default Web Site"],
  "patches": [
    {"kb": "KB5072234", "installed_at": "2026-12-11T02:14:00Z", "rebooted_at": "2026-12-11T02:40:00Z"}
  ],
  "collected_at": "2026-12-16T05:10:00Z"
}
```

`patches` is the timeline anchor. The latest `installed_at` is the moment the closing update landed, and the latest `rebooted_at` decides whether it is active. `approved_accounts` is what makes the account rules possible: without it, PostPatch does not guess which accounts belong.

## files.json

```json
{"webroot/uploads/photo.jpg.aspx": {"mtime": "2026-12-10T08:38:12Z"}}
```

File timestamps come from this manifest, not from the filesystem, because copying or cloning a folder changes file times. A bundle without a manifest still works, using filesystem times, and the report notes the weaker timeline.

## events.jsonl

One JSON object per line. Only the fields the rules need are required:

```json
{"ts": "2026-12-10T08:38:12Z", "id": 4688, "parent_image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
 "image": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\vbc.exe", "user": "NT AUTHORITY\\SYSTEM"}
{"ts": "2026-12-10T08:39:10Z", "id": 1102, "channel": "Security"}
{"ts": "2026-12-13T14:02:00Z", "id": 4720, "account": "support2"}
{"ts": "2026-12-13T14:03:00Z", "id": 4732, "account": "support2", "group": "Administrators"}
{"ts": "2026-12-12T10:14:00Z", "id": 7045, "service": "WinUpdateSvc", "image": "C:\\Windows\\Temp\\wus.exe"}
```

Useful event IDs: 4688 process creation, 4720 account created, 4732 added to a local group, 7045 service installed, 1102 log cleared.

## accounts.json, services.json, tasks.json

```json
[{"name": "svc_iis", "enabled": true, "groups": ["Administrators"]}]
[{"name": "WinIISHelper", "image": "C:\\ProgramData\\WinIISHelper\\w.exe", "start": "auto"}]
[{"name": "UpdaterTask", "action": "C:\\ProgramData\\WinIISHelper\\run.bat", "created_at": "2026-12-10T08:45:00Z"}]
```

## Collecting

Collect to a folder, not to the analyst's machine's live paths, and take the memory image before anything is stopped. The usual sources are `C:\inetpub`, `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files`, `%windir%\System32\inetsrv\config`, `Get-WinEvent` for the event IDs above, `Get-LocalUser`, `Get-LocalGroupMember`, `Get-Service` and `Get-ScheduledTask`.

## Handling

A bundle holds exactly what an attacker would want: configuration secrets, account names and the map of the site. Store it like evidence. PostPatch masks credential values in every report, but the bundle itself is not masked, and it should not be committed to a repository.
