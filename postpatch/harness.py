"""Fixture harness: every bundle must match its recorded expectation."""

import json
from pathlib import Path
from typing import Dict, List, Tuple

from .assess import assess_bundle
from .bundle import Bundle


def load_expected(path: Path) -> Dict[str, dict]:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def run(bundles_dir: str = "fixtures/bundles", expected_path: str = "fixtures/expected.json") -> Tuple[bool, List[str]]:
    base = Path(bundles_dir)
    expected = load_expected(Path(expected_path))
    lines: List[str] = []
    ok = True
    for name in sorted(expected):
        folder = base / name
        if not folder.exists():
            lines.append("MISSING %s (no bundle folder)" % name)
            ok = False
            continue
        assessment = assess_bundle(Bundle.load(str(folder)))
        want = expected[name]
        problems = []
        if assessment.verdict != want["verdict"]:
            problems.append("verdict %s, expected %s" % (assessment.verdict, want["verdict"]))
        if assessment.priority != want["priority"]:
            problems.append("priority %s, expected %s" % (assessment.priority, want["priority"]))
        fired = set(assessment.rule_ids())
        for rule_id in want.get("must_fire", []):
            if rule_id not in fired:
                problems.append("missing rule %s" % rule_id)
        for rule_id in want.get("must_not_fire", []):
            if rule_id in fired:
                problems.append("unexpected rule %s" % rule_id)
        if problems:
            ok = False
            lines.append("FAIL %s: %s" % (name, "; ".join(problems)))
        else:
            lines.append(
                "PASS %s: %s %s score %d (%d findings)"
                % (name, assessment.verdict, assessment.priority, assessment.score, len(assessment.findings))
            )
    return ok, lines
