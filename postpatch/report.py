"""Render assessments as console text, JSON, SARIF 2.1.0 or a self-contained HTML page."""

import html
import json
from typing import Any, Dict, List

from . import __version__, rules
from .model import SEVERITY_ORDER, Assessment, iso

SEVERITY_TO_SARIF = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SEVERITY_TO_SECURITY = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0", "info": "0.0"}


def _pad(text: str, width: int) -> str:
    text = str(text)
    return text + " " * max(0, width - len(text))


def summary_line(assessment: Assessment) -> str:
    host = assessment.host
    counts = assessment.counts()
    return "%s %s %s score %s %s" % (
        _pad(assessment.priority, 3),
        _pad(host.hostname, 18),
        _pad(assessment.verdict, 13),
        _pad(str(assessment.score), 4),
        "critical %d high %d medium %d" % (counts["critical"], counts["high"], counts["medium"]),
    )


def console(assessments: List[Assessment]) -> str:
    lines: List[str] = []
    lines.append("PostPatch %s" % __version__)
    lines.append("Bundles: %d" % len(assessments))
    lines.append("")
    lines.append("SUMMARY")
    for assessment in sorted(assessments, key=lambda a: (a.priority, -a.score)):
        lines.append(" " + summary_line(assessment))
    for assessment in sorted(assessments, key=lambda a: (a.priority, -a.score)):
        host = assessment.host
        lines.append("")
        lines.append("=" * 78)
        lines.append("%s  %s  %s  score %s" % (host.hostname, assessment.verdict, assessment.priority, assessment.score))
        lines.append(
            "role %s | exposure %s | criticality %s | patch %s"
            % (
                host.role,
                host.exposure,
                host.criticality,
                "active" if host.patch_active else ("installed, no reboot" if host.patch_installed_at else "not recorded"),
            )
        )
        coverage = assessment.coverage
        lines.append(
            "coverage: web %s | cache %s | events %s | config %s | accounts %s"
            % (
                "yes" if coverage.get("webroot") else "no",
                "yes" if coverage.get("aspnet_cache") else "no",
                "yes" if coverage.get("events") else "no",
                "yes" if coverage.get("config") else "no",
                "yes" if coverage.get("accounts") else "no",
            )
        )
        if assessment.findings:
            lines.append("")
            lines.append("FINDINGS")
            for finding in assessment.findings:
                lines.append("%s %s %s" % (_pad(finding.severity.upper(), 8), _pad(finding.rule_id, 13), finding.title))
                if finding.mitre:
                    lines.append("         MITRE: %s" % ", ".join(finding.mitre))
                for evidence in finding.evidence[:6]:
                    lines.append("         - %s" % evidence)
        else:
            lines.append("")
            lines.append("FINDINGS: none")
        lines.append("")
        lines.append("PLAN")
        for step in assessment.plan:
            lines.append("%s. %s" % (step["step"], step["action"]))
            lines.append("   why: %s" % step["why"])
        if assessment.notes:
            lines.append("")
            lines.append("NOTES")
            for note in assessment.notes:
                lines.append(" - %s" % note)
    return "\n".join(lines) + "\n"


def to_json(assessments: List[Assessment]) -> str:
    payload = {
        "tool": "PostPatch",
        "version": __version__,
        "bundles": len(assessments),
        "assessments": [a.to_dict() for a in assessments],
    }
    return json.dumps(payload, indent=2, sort_keys=False)


def to_sarif(assessments: List[Assessment]) -> str:
    used: List[str] = []
    for assessment in assessments:
        for rule_id in assessment.rule_ids():
            if rule_id not in used:
                used.append(rule_id)
    rule_rows = []
    for rule_id in used:
        entry = rules.meta(rule_id)
        rule_rows.append({
            "id": rule_id,
            "name": entry.get("title", rule_id),
            "shortDescription": {"text": entry.get("title", rule_id)},
            "fullDescription": {"text": entry.get("detail", "")},
            "helpUri": "https://github.com/mbambosiphiwamandla-prog/postpatch/blob/main/docs/RULES.md#" + rule_id.lower(),
            "properties": {
                "security-severity": SEVERITY_TO_SECURITY.get(entry.get("severity", "medium"), "5.0"),
                "tags": list(entry.get("mitre", [])),
            },
        })
    results = []
    for assessment in assessments:
        for finding in assessment.findings:
            result = {
                "ruleId": finding.rule_id,
                "level": SEVERITY_TO_SARIF.get(finding.severity, "warning"),
                "message": {
                    "text": "%s: %s. %s" % (finding.title, " ".join(finding.evidence[:3]), finding.detail)
                },
                "properties": {
                    "host": assessment.host.hostname,
                    "verdict": assessment.verdict,
                    "priority": assessment.priority,
                    "mitre": list(finding.mitre),
                },
            }
            if finding.artifact:
                result["locations"] = [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.artifact.replace("\\", "/")},
                    }
                }]
            results.append(result)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "PostPatch", "version": __version__, "informationUri": "https://github.com/mbambosiphiwamandla-prog/postpatch", "rules": rule_rows}},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #f6f7f9; color: #1c1f23; }
header { background: #101418; color: #f4f6f8; padding: 28px 32px; }
header h1 { margin: 0 0 6px; font-size: 26px; letter-spacing: .2px; }
header p { margin: 0; color: #a9b3bd; font-size: 14px; }
main { max-width: 1080px; margin: 0 auto; padding: 24px 20px 60px; }
section { background: #fff; border: 1px solid #e2e6ea; border-radius: 10px; padding: 20px 22px; margin: 18px 0; }
h2 { margin: 0 0 4px; font-size: 20px; }
.meta { color: #5d6772; font-size: 13px; margin-bottom: 14px; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; letter-spacing: .3px; }
.COMPROMISED { background: #fde8e8; color: #9b1c1c; }
.SUSPECT { background: #fdf1d8; color: #8a5a00; }
.CLEAN { background: #e3f4e8; color: #1f6b37; }
.INSUFFICIENT { background: #e8ecf2; color: #3c4a5a; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th { text-align: left; font-size: 12px; text-transform: uppercase; letter-spacing: .4px; color: #6a7480; border-bottom: 1px solid #e2e6ea; padding: 8px 10px 8px 0; }
td { vertical-align: top; padding: 9px 10px 9px 0; border-bottom: 1px solid #f0f2f4; }
td.sev { font-weight: 600; white-space: nowrap; }
.sev-critical { color: #9b1c1c; } .sev-high { color: #a35100; } .sev-medium { color: #6b5a00; } .sev-low { color: #3c4a5a; }
.rule { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #4a5460; }
td.rule { white-space: nowrap; }
.ev { margin: 4px 0 0; padding-left: 16px; color: #3c454f; font-size: 13px; }
ol.plan { padding-left: 20px; margin: 0; }
ol.plan li { margin-bottom: 12px; }
.why { color: #5d6772; font-size: 13px; }
.notes { color: #5d6772; font-size: 13px; }
.gaps { font-size: 13px; color: #8a5a00; }
footer { text-align: center; color: #7a848e; font-size: 12px; margin-top: 26px; }
"""


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def to_html(assessments: List[Assessment]) -> str:
    parts: List[str] = []
    parts.append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    parts.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    parts.append("<title>PostPatch report</title><style>%s</style></head><body>" % CSS)
    parts.append("<header><h1>PostPatch</h1><p>Post-patch compromise assessment &middot; %d bundle(s) &middot; generated by PostPatch %s</p></header><main>" % (len(assessments), _esc(__version__)))
    parts.append("<section><h2>Summary</h2><table><tr><th>Priority</th><th>Host</th><th>Verdict</th><th>Score</th><th>Findings</th></tr>")
    for assessment in sorted(assessments, key=lambda a: (a.priority, -a.score)):
        counts = assessment.counts()
        parts.append(
            "<tr><td>%s</td><td>%s</td><td><span class=\"badge %s\">%s</span></td><td>%d</td>"
            "<td>%d critical, %d high, %d medium</td></tr>"
            % (_esc(assessment.priority), _esc(assessment.host.hostname), _esc(assessment.verdict),
               _esc(assessment.verdict), assessment.score, counts["critical"], counts["high"], counts["medium"])
        )
    parts.append("</table></section>")

    for assessment in sorted(assessments, key=lambda a: (a.priority, -a.score)):
        host = assessment.host
        parts.append("<section>")
        parts.append("<h2>%s <span class=\"badge %s\">%s</span></h2>" % (_esc(host.hostname), _esc(assessment.verdict), _esc(assessment.verdict)))
        parts.append(
            "<div class=\"meta\">Priority %s &middot; score %d &middot; role %s &middot; exposure %s &middot; criticality %s &middot; patch %s</div>"
            % (_esc(assessment.priority), assessment.score, _esc(host.role), _esc(host.exposure),
               _esc(host.criticality),
               "active" if host.patch_active else ("installed, no reboot" if host.patch_installed_at else "not recorded"))
        )
        if host.patch_installed_at:
            parts.append("<div class=\"meta\">Closing update installed %s &middot; collected %s</div>" % (_esc(iso(host.patch_installed_at)), _esc(iso(host.collected_at) or "unknown")))
        if assessment.findings:
            parts.append("<table><tr><th>Severity</th><th>Rule</th><th>Finding</th></tr>")
            for finding in assessment.findings:
                evidence = "".join("<li>%s</li>" % _esc(e) for e in finding.evidence[:6])
                parts.append(
                    "<tr><td class=\"sev sev-%s\">%s</td><td class=\"rule\">%s</td>"
                    "<td>%s<div class=\"rule\">MITRE %s</div><ul class=\"ev\">%s</ul></td></tr>"
                    % (_esc(finding.severity), _esc(finding.severity.upper()), _esc(finding.rule_id),
                       _esc(finding.title), _esc(", ".join(finding.mitre) or "n/a"), evidence)
                )
            parts.append("</table>")
        else:
            parts.append("<p>No findings in this bundle.</p>")
        parts.append("<h3>Eviction plan</h3><ol class=\"plan\">")
        for step in assessment.plan:
            parts.append("<li><strong>%s</strong><div class=\"why\">%s</div></li>" % (_esc(step["action"]), _esc(step["why"])))
        parts.append("</ol>")
        if assessment.notes:
            parts.append("<h3>Notes</h3><ul class=\"notes\">")
            for note in assessment.notes:
                parts.append("<li>%s</li>" % _esc(note))
            parts.append("</ul>")
        parts.append("</section>")

    parts.append("<footer>PostPatch reads collected files only. It does not scan, probe or contact a host.</footer>")
    parts.append("</main></body></html>")
    return "".join(parts)


def render(assessments: List[Assessment], fmt: str) -> str:
    if fmt == "json":
        return to_json(assessments)
    if fmt == "sarif":
        return to_sarif(assessments)
    if fmt == "html":
        return to_html(assessments)
    return console(assessments)
