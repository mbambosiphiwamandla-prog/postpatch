# Methodology

PostPatch is a decision tool, not a scanner. This page records how each decision is made so the output can be checked line by line.

## Pipeline

1. **Load the bundle.** `host.json` gives the host facts and the patch history. `files.json` gives the original timestamp of every collected file, so a copy keeps its timeline. A missing or invalid file is a warning, not a crash.
2. **Run the rules.** Content, cache, events, inventory and configuration each produce findings against a fixed catalogue.
3. **Correlate.** Three rules read the findings and the patch timeline together: static keys plus compromise, artifacts that predate the patch, and SYSTEM-level execution from a web process.
4. **Score and verdict.** Severity weights, then the verdict thresholds below.
5. **Plan.** The findings decide the eviction order: isolate, preserve, rebuild or remove, rotate, disable, recover logs, recollect.

## Coverage

A verdict is only as good as the collection. Coverage is recorded for the web root, the ASP.NET cache, the event export, the configuration, the account list, the service list and the task list.

A bundle is judged **INSUFFICIENT** when:

- the host is a web host and there is no web root export, or
- there is no event export, account export or configuration export at all.

A host that is not a web host (role `build-server`, `expects_web: false`) is not penalised for a missing web root. An incomplete collection is never reported as clean.

## Scoring

| Severity | Weight |
| --- | --- |
| critical | 45 |
| high | 22 |
| medium | 10 |
| low | 4 |

The total is capped at 100, and any critical finding lifts the score to at least 75. The score orders hosts; the verdict decides what happens to them.

## Verdict

| Condition | Verdict |
| --- | --- |
| Coverage insufficient | `INSUFFICIENT` |
| Any critical, or two high, or one high plus two medium | `COMPROMISED` |
| Any high or medium | `SUSPECT` |
| Nothing fired | `CLEAN` |

Priority: `COMPROMISED` on an internet-facing host is P0, `COMPROMISED` elsewhere is P1, `SUSPECT` and `INSUFFICIENT` are P2, `CLEAN` is P3.

## Correlation

**PP-CORR-001, static MachineKey plus compromise.** A static `validationKey` and `decryptionKey` let anyone who read them forge ViewState and authentication tickets without an account. On a host with any critical or high finding, the keys are treated as stolen and the rule is critical. The plan rotates the keys and invalidates sessions.

**PP-CORR-002, artifacts that predate the patch.** Every suspicious web or cache artifact is compared with the closing update's install time. Anything older was written before the patch and survived it. This is the rule the project is named for: the patch closes the door, it does not remove the intruder.

**PP-CORR-003, SYSTEM from a web process.** When a `w3wp.exe` child runs as `NT AUTHORITY\SYSTEM`, the web process was the path to full control of the host. File removal cannot establish that every persistence mechanism is gone, so the plan requires a rebuild from a known-good image instead of a clean-in-place.

## The plan

The plan is ordered by what protects the evidence and the rest of the network first:

1. Isolate the host, then preserve memory, disk and logs.
2. Rebuild from a known-good image when SYSTEM was reached; otherwise remove the named artifacts after the evidence copy is taken.
3. Rotate the MachineKey when it was static, then invalidate sessions.
4. Rotate every credential found in the configuration files.
5. Disable unexpected accounts and review their logons.
6. Recover the log window from the forwarder when the local log was cleared.
7. Confirm the closing update is installed and the host rebooted after it.
8. Recollect and run PostPatch again. One clean scan does not close an incident.

A clean host gets one step: keep the bundle, run again after the next patch cycle.

## Determinism

Bundle timestamps come from `files.json`, not from the filesystem, because a copy or a clone changes file times. The same bundle therefore produces the same report on any machine. The tool sorts its findings, never samples, and makes no network call.

## Masking

Reports carry evidence, not payloads. A content finding names the request parameter and the sink it reached, not the code. A configuration finding names the file and shows a credential as `xx****`. A report can be attached to a ticket without leaking the secret it is asking someone to rotate.

## Limits

- A bundle only proves what it contains. `CLEAN` is a statement about the collection.
- Content rules are heuristics. An obfuscated loader that does not use a known token can pass; the cache and timeline rules exist to catch the cases content alone misses.
- Event correlation depends on process creation auditing being enabled. When it is not, `hunt` is the honest mode, and the report says the event coverage is missing.
- The tool does not decide whether an incident is closed. It decides what a host still owes before it can be.
