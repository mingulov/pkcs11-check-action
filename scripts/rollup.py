#!/usr/bin/env python3
"""Roll up per-leg report artifacts into one summary table (R3.7).

Stdlib only. Reads local artifact dirs downloaded by rollup/action.yml
(actions/download-artifact with `pattern:` and `merge-multiple: false` puts
each matching artifact in its own subdir; a single match downloads directly
into the root, which then counts as one leg); never touches the network.

Levels derive from report.py's policy verdict codes: 0 is pass (clean or
not gating), 1 is fail (findings, regressions, lost evidence), anything
else is error (setup and usage errors, no evidence). `worst` is the maximum
by pass < fail < error. A leg dir without a usable results.json is listed
as "no report" and ranks as error. Legs with no artifact at all are
invisible to a pattern download and cannot be listed.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path

from report import escape_cell, load_counts

NO_REPORT = "no report"

_RANK = {"pass": 0, "fail": 1, "error": 2, NO_REPORT: 2}
_LEVEL = ("pass", "fail", "error")
_FAIL_ON = ("fail", "error", "never")


def level_of_code(code: int) -> str:
    """A policy exit code (report.py decide()) -> rollup level."""
    if code == 0:
        return "pass"
    if code == 1:
        return "fail"
    return "error"


def _read_json(path: Path) -> object:
    """Parsed JSON, or None when missing/unreadable/invalid/pathologically nested."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None


def _identity_of(leg: Path) -> str:
    """The `identity=` line of a leg's identity.txt, or "" when absent."""
    try:
        text = (leg / "identity.txt").read_text(encoding="utf-8")
    except (OSError, ValueError):
        return ""
    for line in text.splitlines():
        if line.startswith("identity="):
            return line[len("identity=") :]
    return ""


def read_leg(path: Path) -> dict:
    """One artifact dir -> leg record; shape surprises degrade, never raise."""
    record: dict = {
        "name": path.name,
        "verdict": NO_REPORT,
        "code": None,
        "message": "",
        "counts": None,
        "reference": "",
        "identity": _identity_of(path),
    }
    verdict = _read_json(path / "verdict.json")
    if isinstance(verdict, dict):
        code = verdict.get("code")
        if isinstance(code, int) and not isinstance(code, bool):
            record["code"] = code
        for key in ("message", "reference"):
            value = verdict.get(key, "")
            if isinstance(value, str):
                record[key] = value
    results = _read_json(path / "results.json")
    if not isinstance(results, dict) or not isinstance(results.get("summary"), dict):
        # A partial setup-failure upload: listed as "no report" (the verdict
        # file, when present, still explains why in the message).
        return record
    counts, _ = load_counts(path / "results.json")
    record["counts"] = {
        key: counts[key]
        for key in ("passed", "failed", "crashed", "xfailed", "skipped", "total")
    }
    if record["code"] is None:
        record["verdict"] = "error"
        record["message"] = "verdict.json missing or invalid"
    else:
        record["verdict"] = level_of_code(record["code"])
    return record


def worst_of(records: list[dict]) -> str:
    """Worst level by pass < fail < error; empty (nothing matched) is error."""
    if not records:
        return "error"
    return _LEVEL[max(_RANK[record["verdict"]] for record in records)]


def _verdict_cell(record: dict) -> str:
    verdict = record["verdict"]
    if record["message"]:
        verdict += f" — {record['message']}"
    return escape_cell(verdict)


def _counts_cell(record: dict) -> str:
    counts = record["counts"]
    if counts is None:
        return "—"
    return (
        f"{counts['passed']} passed, {counts['failed']} failed, "
        f"{counts['crashed']} crashed, {counts['xfailed']} xfailed, "
        f"{counts['skipped']} skipped, {counts['total']} total"
    )


def render_table(records: list[dict], worst: str) -> str:
    """ONE summary table across legs (verdict, counts, reference status)."""
    if not records:
        return "## pkcs11-check rollup: no legs matched the pattern\n"
    out = [
        f"## pkcs11-check rollup: {worst}",
        "",
        "| Leg | Verdict | Counts | Reference |",
        "|---|---|---|---|",
    ]
    for record in records:
        out.append(
            f"| {escape_cell(record['name'])} | {_verdict_cell(record)} "
            f"| {_counts_cell(record)} | {escape_cell(record['reference'] or '—')} |"
        )
    return "\n".join(out) + "\n"


def _append(path: str | None, text: str) -> None:
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)


def main(env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    fail_on = (env.get("P11CA_FAIL_ON") or "fail").strip().lower()
    if fail_on not in _FAIL_ON:
        print(
            f"::error::rollup: fail-on must be one of {', '.join(_FAIL_ON)}, "
            f"got {fail_on!r}",
            flush=True,
        )
        return 2
    root = env.get("P11CA_ROLLUP_DIR", "")
    if not root:
        print("::error::rollup: P11CA_ROLLUP_DIR is not set", flush=True)
        return 2
    root_path = Path(root)
    try:
        entries = sorted(root_path.iterdir())
    except OSError:
        entries = []
    if (root_path / "results.json").is_file() or (root_path / "verdict.json").is_file():
        # A single pattern match downloads DIRECTLY into `path` (v8.0.2:
        # `artifacts.length === 1 ? resolvedPath`), so the root holds one
        # leg's report files instead of subdirs. Exactly one artifact
        # matched, so no other legs can exist: the root is the ONLY row,
        # named by its identity= (fallback "(single)"); subdirs inside it
        # are that leg's content, not legs, and are ignored.
        single = read_leg(root_path)
        single["name"] = single["identity"] or "(single)"
        records = [single]
    else:
        # Files are single-file legs: they list as rows instead of being
        # silently skipped. An empty root keeps the "no legs matched"
        # behavior below.
        records = [read_leg(entry) for entry in entries]
    worst = worst_of(records)
    output = env.get("GITHUB_OUTPUT", "")
    if output:
        with open(output, "a", encoding="utf-8") as fh:
            # json.dumps never emits raw newlines, so both values stay one line.
            fh.write(f"worst={worst}\nlegs={json.dumps(records)}\n")
    _append(env.get("GITHUB_STEP_SUMMARY"), render_table(records, worst))
    print(f"rollup: {len(records)} legs, worst={worst}", flush=True)
    if fail_on == "never":
        return 0
    return 1 if _RANK[worst] >= _RANK[fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
