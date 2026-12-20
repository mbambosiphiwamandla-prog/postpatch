"""Command line interface."""

import argparse
import sys
from pathlib import Path

from . import __version__, harness, report, rules
from .assess import assess_path
from .bundle import BundleError

PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=["console", "json", "sarif", "html"], default="console",
                        help="report format (default: console)")
    parser.add_argument("--out", help="write the report to this file instead of stdout")
    parser.add_argument("--fail-on", choices=["P0", "P1", "P2", "P3"],
                        help="exit 1 when any host reaches this priority or higher")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="postpatch",
        description="Post-patch compromise assessment for IIS and ASP.NET hosts. "
                    "Reads a collected triage bundle; never contacts a host.",
    )
    parser.add_argument("--version", action="version", version="PostPatch %s" % __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    assess = sub.add_parser("assess", help="full assessment of one bundle or a folder of bundles")
    assess.add_argument("--bundle", action="append", required=True, metavar="PATH")
    _add_output_options(assess)

    hunt = sub.add_parser("hunt", help="web content and ASP.NET cache only")
    hunt.add_argument("--bundle", action="append", required=True, metavar="PATH")
    _add_output_options(hunt)

    sub.add_parser("rules", help="list every rule with severity and MITRE mapping")

    run_harness = sub.add_parser("harness", help="run the fixture bundles against their expectations")
    run_harness.add_argument("--bundles", default="fixtures/bundles")
    run_harness.add_argument("--expected", default="fixtures/expected.json")

    return parser


def _rules_text() -> str:
    lines = ["PostPatch rule catalogue", ""]
    for rule_id, entry in rules.RULES.items():
        lines.append("%s %s %s" % (rule_id.ljust(13), entry["severity"].ljust(9), entry["title"]))
        lines.append("%s MITRE %s | %s" % (" " * 13, ", ".join(entry.get("mitre", [])) or "n/a", entry.get("module", "")))
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(_rules_text())
        return 0

    if args.command == "harness":
        ok, lines = harness.run(args.bundles, args.expected)
        for line in lines:
            print(line)
        print("")
        print("harness: %s" % ("PASS" if ok else "FAIL"))
        return 0 if ok else 1

    categories = ["web-content", "aspnet-cache"] if args.command == "hunt" else None
    assessments = []
    try:
        for path in args.bundle:
            assessments.extend(assess_path(path, categories))
    except BundleError as exc:
        sys.stderr.write("postpatch: %s\n" % exc)
        return 2

    text = report.render(assessments, args.format)
    if args.out:
        out = Path(args.out)
        if out.parent and not out.parent.exists():
            out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        if args.format == "console":
            sys.stdout.write(text)
        else:
            print("wrote %s (%s, %d bundle(s))" % (args.out, args.format, len(assessments)))
    else:
        sys.stdout.write(text)

    if args.fail_on:
        threshold = PRIORITY_RANK[args.fail_on]
        if any(PRIORITY_RANK.get(a.priority, 9) <= threshold for a in assessments):
            return 1
    return 0
