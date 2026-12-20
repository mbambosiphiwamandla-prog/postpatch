"""Static analysis of the exported web root.

Everything here is a text read of files that were already collected. No file is
executed and no request is made.
"""

import math
import re
from typing import List, Tuple

from . import rules
from .bundle import Bundle
from .model import BundleFile, Finding, iso

SERVER_EXTENSIONS = {
    ".aspx", ".ashx", ".asmx", ".ascx", ".asp", ".asa", ".cer",
    ".php", ".php3", ".php4", ".php5", ".phtml", ".phar",
    ".jsp", ".jspx", ".jsw", ".cfm", ".cfml",
}

STATIC_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".ico", ".webp",
    ".txt", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".zip", ".rar",
    ".css", ".js", ".json", ".xml", ".html", ".htm",
}

UPLOAD_DIRS = {"upload", "uploads", "files", "file", "images", "image", "media",
               "temp", "tmp", "docs", "documents", "attachments", "cache"}

REQUEST_SOURCES = (
    "request[", "request.form", "request.querystring", "request.params",
    "request.cookies", "request.headers", "request.servervariables",
    "context.request", "$_get", "$_post", "$_request", "$_cookie",
    "httprequest", "request.binaryread",
)

EXEC_SINKS = (
    "process.start", "processstartinfo", "system.diagnostics.process",
    "assembly.load", "loadfrom(", "compileassemblyfromsource",
    "invoke-expression", "iex(", "invoke-command", "eval(",
    "shell.application", "wscript.shell", "createobject(",
    "cmd.exe", "powershell", "/c ", "runtime.getruntime().exec",
    "os.system", "os.popen", "subprocess", "system(",
)

BASE64_TOKENS = ("frombase64string", "base64_decode", "atob(", "convert.frombase64",
                 "base64.b64decode")

OBFUSCATION_PATTERNS = (
    ("character codes", re.compile(r"\bchar\s*\(", re.I)),
    ("hex escapes", re.compile(r"(?:\\x[0-9a-f]{2}){4,}", re.I)),
    ("string splitting", re.compile(r"(?:\"\s*\+\s*\"){4,}")),
    ("long identifiers", re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{24,}\b")),
)

QUOTED_LITERAL = re.compile(r'"([^"\\]{40,})"')
SCRIPT_BLOCK = re.compile(r"<script[^>]*runat\s*=\s*[\"']?server", re.I)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = float(len(text))
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log(p, 2)
    return entropy


def _tokens_present(lower: str, tokens) -> List[str]:
    return [token for token in tokens if token in lower]


def _extension_chain(name: str) -> Tuple[str, str]:
    parts = name.lower().split(".")
    if len(parts) < 2:
        return "", ""
    ext = "." + parts[-1]
    previous = "." + parts[-2] if len(parts) > 2 else ""
    return ext, previous


def _in_upload_dir(rel: str) -> bool:
    parts = rel.lower().split("/")
    return any(part in UPLOAD_DIRS for part in parts[:-1])


def _masked_evidence(label: str, tokens: List[str]) -> str:
    return "%s: %s" % (label, ", ".join(sorted(set(tokens))))


def analyze_web_file(bundle: Bundle, item: BundleFile) -> List[Finding]:
    text = bundle.read_text(item)
    if not text:
        return []
    lower = text.lower()
    name = item.rel.rsplit("/", 1)[-1]
    ext, previous_ext = _extension_chain(name)
    findings: List[Finding] = []

    server_side = ext in SERVER_EXTENSIONS
    double_extension = server_side and previous_ext in STATIC_EXTENSIONS

    if server_side:
        sources = _tokens_present(lower, REQUEST_SOURCES)
        sinks = _tokens_present(lower, EXEC_SINKS)
        if sources and sinks:
            findings.append(
                rules.make(
                    "PP-SHELL-001",
                    evidence=[
                        _masked_evidence("request input", sources),
                        _masked_evidence("execution sink", sinks),
                        "file: %s" % item.rel,
                    ],
                    artifact=item.rel,
                )
            )
        if _tokens_present(lower, BASE64_TOKENS) and (
            "assembly" in lower or "eval" in lower or "process.start" in lower or "exec" in lower
        ):
            findings.append(
                rules.make(
                    "PP-SHELL-002",
                    evidence=[
                        _masked_evidence("decode", _tokens_present(lower, BASE64_TOKENS)),
                        "file: %s" % item.rel,
                    ],
                    artifact=item.rel,
                )
            )

        signals = []
        for label, pattern in OBFUSCATION_PATTERNS:
            if pattern.search(text):
                signals.append(label)
        literals = QUOTED_LITERAL.findall(text)
        if literals:
            longest = max(literals, key=len)
            entropy = shannon_entropy(longest)
            if entropy >= 4.6 and len(longest) >= 80:
                signals.append("high-entropy literal (%.2f bits/char)" % entropy)
        if len(signals) >= 3:
            findings.append(
                rules.make(
                    "PP-SHELL-003",
                    evidence=["obfuscation signals: %s" % ", ".join(signals),
                              "file: %s" % item.rel],
                    artifact=item.rel,
                )
            )

        if double_extension:
            findings.append(
                rules.make(
                    "PP-SHELL-004",
                    evidence=["double extension: %s" % name, "file: %s" % item.rel],
                    artifact=item.rel,
                )
            )
        elif _in_upload_dir(item.rel):
            findings.append(
                rules.make(
                    "PP-SHELL-004",
                    evidence=["server-side script in an upload directory: %s" % item.rel],
                    artifact=item.rel,
                )
            )

        suspicious_context = double_extension or _in_upload_dir(item.rel) or (sources and sinks)
        if (
            suspicious_context
            and bundle.host.patch_installed_at
            and item.mtime
            and item.mtime > bundle.host.patch_installed_at
        ):
            findings.append(
                rules.make(
                    "PP-SHELL-005",
                    evidence=[
                        "file written %s, after the closing update at %s"
                        % (iso(item.mtime), iso(bundle.host.patch_installed_at)),
                        "file: %s" % item.rel,
                    ],
                    artifact=item.rel,
                )
            )

    if SCRIPT_BLOCK.search(text) and not server_side:
        findings.append(
            rules.make(
                "PP-SHELL-001",
                evidence=["inline server-side script block in %s" % item.rel],
                artifact=item.rel,
                detail="A static-looking file contains a server-side script block.",
            )
        )
    return findings


def analyze(bundle: Bundle) -> List[Finding]:
    findings: List[Finding] = []
    for item in bundle.web_files:
        findings.extend(analyze_web_file(bundle, item))
    return findings


def suspicious_artifacts(bundle: Bundle, findings: List[Finding]) -> List[Tuple[str, object]]:
    """Web-root artifacts that fired a content rule, with their timestamps."""
    by_path = {}
    for item in bundle.web_files:
        by_path[item.rel] = item.mtime
    out = []
    for finding in findings:
        if finding.category == "web-content" and finding.artifact in by_path:
            out.append((finding.artifact, by_path[finding.artifact]))
    return out
