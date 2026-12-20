# Rules

Every rule has a fixed identifier, a severity, a MITRE ATT&CK mapping and a named evidence line. This page records what fires each rule, what the evidence shows and where a false positive is likely.

## Web content

### PP-SHELL-001, request input passed to an execution sink (critical, T1505.003)

Fires when a server-side file (`.aspx`, `.ashx`, `.asmx`, `.asp`, `.php`, `.jsp` and similar) contains both a request-input token (`Request[...]`, `Request.Form`, `Request.QueryString`, `$_GET` and similar) and an execution token (`Process.Start`, `Assembly.Load`, `eval`, `cmd.exe`, `WScript.Shell` and similar). A file with a server-side `<script runat="server">` block outside those extensions also fires it.

Evidence: the token names only, never the surrounding code.
False positives: an administrative page that intentionally runs a fixed command can match. The evidence names the tokens so a reviewer can see which one it was.

### PP-SHELL-002, encoded payload decoded and executed (high, T1027, T1505.003)

Fires when a server-side file decodes base64 and also loads or runs the result.

### PP-SHELL-003, obfuscated code (medium, T1027)

Fires when three or more obfuscation signals appear in one server-side file: character-code construction, hex escapes, long split-string concatenations, very long identifiers, or a quoted literal of 80 characters or more with entropy above 4.6 bits per character.

False positives: minified bundles and generated pages. The rule only applies to server-side extensions.

### PP-SHELL-004, script in an upload or static directory (medium, T1505.003)

Fires when a server-side script sits in a directory named upload, uploads, files, images, media, temp, docs or similar, or when a file carries a double extension such as `photo.jpg.aspx`.

### PP-SHELL-005, suspicious file written after the patch (medium, T1505.003)

Fires when a server-side file that already looks suspicious (double extension, upload directory, or request input plus execution) has a timestamp later than the closing update. A benign page deployed after the patch does not fire it.

## ASP.NET cache

### PP-CACHE-001, compiled source in the cache (critical, T1505.003, T1027.004)

Fires when a `.cs` or `.vb` file in the exported `Temporary ASP.NET Files` tree reads request input or calls an execution sink. The compilation pipeline turns injected source into a loaded assembly without a web shell on disk.

### PP-CACHE-002, assembly compiled after the patch (high, T1027.004)

Fires when a cached `.dll` is newer than the closing update. A deployment can produce this; the finding says so and asks for the deployment record.

## Process and account events

### PP-PROC-001, web worker started a compiler (critical, T1027.004, T1059)

`w3wp.exe` starting `vbc.exe` or `csc.exe`. This is the compile-in-IIS technique observed in the December 2026 intrusions. A build server where MSBuild starts the compiler does not fire it.

### PP-PROC-002, masquerading system binary (critical, T1036.005)

A process name that imitates a Windows system binary with a suffix, such as `svchost.eJqZs.exe`, or a `svchost.exe`, `lsass.exe` or `services.exe` running from outside `System32`.

### PP-PROC-003, web worker started a shell or download utility (high, T1059, T1105)

`w3wp.exe` starting `cmd.exe`, PowerShell, `certutil.exe`, `bitsadmin.exe`, `mshta.exe`, `rundll32.exe`, `wscript.exe`, `net.exe`, `whoami.exe` or similar.

### PP-PROC-004, MSBuild outside a build context (high, T1127.001)

`msbuild.exe` with a project path under ProgramData, Temp, Users or Public. Attackers use signed build tools to host a payload.

### PP-PROC-005, event log cleared (high, T1070.001)

Event 1102, or the older 104. The forwarder copy is then the only timeline.

### PP-PROC-006, account created and promoted (high, T1136.001, T1098)

A 4720 account-created event together with a 4732 add-to-Administrators event.

### PP-PROC-007, service installed from a user-writable path (medium, T1543.003)

Event 7045 with a binary under ProgramData, Temp, Users or Public.

### PP-PROC-008, process from a user-writable directory (medium, T1036, T1059)

Any process image under ProgramData, Windows Temp, Users, Public, PerfLogs or the recycle bin.

## Local inventory

### PP-ACC-001, account outside the baseline (high, T1136.001)

An enabled local account not listed in `approved_accounts`. Built-in disabled accounts and the standard Administrator, Guest, DefaultAccount and WDAGUtilityAccount names are excluded.

### PP-ACC-002, unexpected administrator (critical, T1098)

An enabled account outside the baseline that is a member of Administrators.

### PP-SVC-001, service binary outside the standard directories (medium, T1543.003)

A service image outside `System32`, `SysWOW64` and `Program Files`, or an unquoted path that contains spaces.

### PP-TASK-001, scheduled task from a user-writable path (medium, T1053.005)

A task action under a user-writable directory, or a task created after the closing update.

## Configuration

### PP-KEY-001, static MachineKey (high, T1552.001)

`<machineKey>` with `AutoGenerate="false"`, or explicit validation and decryption keys that are not generated per application.

### PP-SECRET-001, plaintext credential (high, T1552.001)

A password in a configuration file or connection string. The value is masked in every output. Integrated Security connection strings do not fire it.

### PP-CONFIG-001, detailed errors (low, T1592)

`customErrors mode="Off"` or `debug="true"`.

## Correlation

### PP-CORR-001, static MachineKey plus compromise (critical, T1552.001, T1606)

A static key on a host with any critical or high finding. The keys must be rotated and sessions invalidated.

### PP-CORR-002, artifact predates the patch (high, T1505.003)

A suspicious web or cache artifact written before the closing update was installed. The patch did not remove it.

### PP-CORR-003, SYSTEM from a web worker (critical, T1068)

A `w3wp.exe` child running as SYSTEM. The plan requires a rebuild rather than a clean-in-place.
