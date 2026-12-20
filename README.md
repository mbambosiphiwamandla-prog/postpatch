# PostPatch

**Inspired by the December 2026 NemesIIS week: CVE-2026-142748, and what patching left behind.**

Microsoft closed CVE-2026-142748 on 8 December 2026. Mass exploitation of internet-facing IIS servers began within 24 hours. Ransomware followed: one intrusion went from the first web request to file encryption in 57 seconds, and researchers counted 150 web shells on 92 hosts, 38 of them running as SYSTEM. The shells survived the patch, because a patch closes the door and does not evict anyone already inside.

SOCRadar put the follow-up problem plainly: *"Any server that was reachable while unpatched needs a web shell hunt, a MachineKey rotation and a review of secrets stored on the host."*

PostPatch is that follow-up step. It takes the folder an incident responder already collected from a host and answers three questions:

1. Is there evidence of compromise in the web root, the ASP.NET cache, the event log, the account list or the configuration?
2. Did that evidence survive the patch, or arrive after it?
3. What has to be evicted and rotated before the host can be trusted, and is cleaning in place even enough?

It reads files. It does not scan, probe, contact or exploit any host.

```
$ python3 -m postpatch assess --bundle fixtures/bundles
PostPatch 1.0.0
Bundles: 7

SUMMARY
 P0  WEB-PRD-05         COMPROMISED   score 100  critical 8 high 4 medium 6
 P0  WEB-DMZ-03         COMPROMISED   score 100  critical 2 high 4 medium 1
 P1  APP-INT-04         COMPROMISED   score 89   critical 1 high 2 medium 0
 P1  WEB-APP-02         COMPROMISED   score 52   critical 0 high 1 medium 3
 P2  LEGACY-01          INSUFFICIENT  score 0    critical 0 high 0 medium 0
 P3  BUILD-01           CLEAN         score 0    critical 0 high 0 medium 0
 P3  WEB-PRD-01         CLEAN         score 0    critical 0 high 0 medium 0
```

## Why another tool

PatchWarden, the project before this one, answers "which servers are actually patched, and which are already being attacked" from an inventory and logs. That is the wrong question after the patch lands. A patched host can still hold a web shell, a loader compiled into the ASP.NET cache, a hidden administrator and a static MachineKey the attacker already read.

| Question | Tool |
| --- | --- |
| Is the closing update installed, and did the host reboot after it? | PatchWarden |
| What survived the patch, and what has to be evicted and rotated? | **PostPatch** |

PostPatch works from the other end of the incident: the collected artifacts. That also means it can run days later, on a copy, with no access to the host.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `COMPROMISED` | At least one critical finding, two high findings, or one high plus two medium. Treat the host as owned. |
| `SUSPECT` | Something needs an answer before the host can be trusted. |
| `CLEAN` | Nothing in the bundle fired. This is a statement about the bundle, not a guarantee about the host. |
| `INSUFFICIENT` | The bundle is too thin to judge. An incomplete collection is not a clean host. |

Priority runs P0 (internet-facing and compromised) to P3 (clean).

## What it does

- 25 rules in six categories: web content, ASP.NET compilation cache, process and account events, local inventory, configuration, and correlation. Every rule carries its MITRE ATT&CK mapping.
- Rebuilds the process chain from the event export, including `w3wp.exe` starting a compiler, a masquerading `svchost.<random>.exe`, MSBuild outside a build context, log clearing, and a new local administrator.
- Correlates artifacts with the patch timeline: anything suspicious that predates the closing update is flagged as having survived the patch, and anything written after it is flagged as continuing access.
- Treats a static MachineKey as stolen when there is any compromise indicator, because ViewState and authentication tickets can be forged with it.
- Turns the findings into an ordered eviction plan: isolate, preserve, rebuild or remove, rotate keys and credentials, disable accounts, recover logs, recollect and re-run.
- Writes console, JSON, SARIF 2.1.0 and a self-contained HTML report, and exits non-zero on a chosen priority so it can gate a pipeline.
- Standard library only, Python 3.9 or newer. Deterministic: the same bundle always gives the same report.

## What it does not do

- No scanning, no HTTP requests, no credential use, no exploitation. Every input is a file in a folder.
- No live host query. If the collection missed something, the report says the coverage is thin instead of guessing.
- It cannot prove a host is clean. `CLEAN` means nothing in this bundle fired.
- No automatic remediation. It names what to remove and rotate; a person does it.
- No malware unpacking and no YARA engine. Content rules are heuristics with named evidence, not signatures. YaraLite, an earlier project, is the pattern engine.

## Install

Python 3.9 or newer, standard library only.

```
git clone https://github.com/mbambosiphiwamandla-prog/postpatch
cd postpatch
python3 -m postpatch --help
```

## Use

Assess the seven synthetic fixture bundles:

```
python3 -m postpatch assess --bundle fixtures/bundles
```

Assess one host and write an HTML report:

```
python3 -m postpatch assess --bundle fixtures/bundles/weaxor-57s --format html --out report.html
```

Web content and ASP.NET cache only, when there is no event export:

```
python3 -m postpatch hunt --bundle fixtures/bundles/webshell-survivor
```

Machine-readable output, and a pipeline gate:

```
python3 -m postpatch assess --bundle fixtures/bundles --format json --out report.json
python3 -m postpatch assess --bundle fixtures/bundles --format sarif --out report.sarif
python3 -m postpatch assess --bundle fixtures/bundles --fail-on P1
```

List the rules:

```
python3 -m postpatch rules
```

Run the fixture harness:

```
python3 -m postpatch harness
```

## Commands

| Command | Purpose |
| --- | --- |
| `assess` | Full assessment of one bundle or a folder of bundles |
| `hunt` | Web content and ASP.NET cache only |
| `rules` | Every rule with severity and MITRE mapping |
| `harness` | Run the fixture bundles against their recorded expectations |

## Rules

| Rule | Severity | What it looks for |
| --- | --- | --- |
| `PP-SHELL-001` | critical | Request input passed to an execution sink in a server-side page |
| `PP-SHELL-002` | high | Base64 payload decoded and loaded or run |
| `PP-SHELL-003` | medium | Character codes, split strings, long identifiers or a high-entropy literal |
| `PP-SHELL-004` | medium | Server-side script in an upload directory, or a double extension |
| `PP-SHELL-005` | medium | Suspicious server-side file written after the patch |
| `PP-CACHE-001` | critical | Compiled source in the ASP.NET cache that reads request input or runs code |
| `PP-CACHE-002` | high | Assembly compiled in the cache after the patch |
| `PP-PROC-001` | critical | `w3wp.exe` started `vbc.exe` or `csc.exe` |
| `PP-PROC-002` | critical | Masquerading system binary, such as `svchost.eJqZs.exe` |
| `PP-PROC-003` | high | Web worker started a shell or download utility |
| `PP-PROC-004` | high | MSBuild used outside a build context |
| `PP-PROC-005` | high | Security or system log cleared |
| `PP-PROC-006` | high | Local account created and added to Administrators |
| `PP-PROC-007` | medium | Service installed from a user-writable path |
| `PP-PROC-008` | medium | Process running from ProgramData, Temp, Users or Public |
| `PP-ACC-001` | high | Enabled local account outside the approved baseline |
| `PP-ACC-002` | critical | Unexpected account in Administrators |
| `PP-SVC-001` | medium | Service binary outside the standard directories, or an unquoted path |
| `PP-TASK-001` | medium | Scheduled task from a user-writable path, or created after the patch |
| `PP-KEY-001` | high | Static ASP.NET MachineKey |
| `PP-SECRET-001` | high | Plaintext credential in a configuration file |
| `PP-CONFIG-001` | low | Detailed errors exposed to clients |
| `PP-CORR-001` | critical | Static MachineKey on a host with compromise indicators |
| `PP-CORR-002` | high | Suspicious artifact predates the patch |
| `PP-CORR-003` | critical | System-level execution from a web process |

Severity weights, verdict thresholds and the false-positive notes for every rule are in [docs/METHODOLOGY.md](docs/METHODOLOGY.md) and [docs/RULES.md](docs/RULES.md). Evidence is summarised: a request parameter name or a token, never the payload itself, and credential values are masked.

## How a verdict is reached

Scope first, then evidence, then correlation. `INSUFFICIENT` is a first-class result, and a static MachineKey on a host with any compromise indicator escalates to critical because it is the difference between "an attacker had a shell" and "an attacker can still authenticate". The full reasoning is in [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Collecting a bundle

A bundle is one folder per host: `host.json`, `webroot/`, `aspnet-temp/`, `config/`, `events.jsonl`, `accounts.json`, `services.json`, `tasks.json` and a `files.json` manifest that carries the original timestamps so a copy keeps its timeline. What to collect, and what each file must contain, is in [docs/BUNDLE.md](docs/BUNDLE.md).

All seven fixtures are synthetic: invented hostnames, documentation addresses, placeholder keys and inert payload fragments that are never served or executed.

## Tests

```
python3 -m unittest discover -s tests -t .
python3 -m postpatch harness
```

94 unit tests and a seven-bundle harness covering a clean host, the 57-second ransomware chain, MSBuild hosting, a web shell that survived the patch, a hidden administrator, an incomplete collection and a build server where compilers are normal.

Built with AI assistance, and the reasoning is written down in `docs/` so you can check the work. I hold the ISC2 Certified in Cybersecurity (CC) certification and I am building these projects as a portfolio for a first cybersecurity role. This one uses synthetic data only.

## Credits

The patch-state question and the fleet-level view come from PatchWarden, the previous project in this series. The detection-as-code idea comes from DetectForge, and the pattern-matching engine from YaraLite. Web shell scanners such as NeoPI and the public web shell collections established the content heuristics used here; PostPatch adds the patch timeline, the ASP.NET cache check, the rotation plan and the rebuild decision.

Sources for the incident context:

- SANS NewsBites, 15 December 2026: https://www.sans.org/newsletters/newsbites/xxviii-92
- CSO Online, 15 December 2026: https://www.csoonline.com/article/4261231/hackers-turn-nemesiis-exploit-into-ransomware-attack-in-57-seconds.html
- Cybersecurity Dive, 15 December 2026: https://www.cybersecuritydive.com/news/multiple-ransomware-microsoft-nemesiis-vulnerability/885914/

## License

MIT. See [LICENSE](LICENSE).
