"""What each failed test found, in the words of the tool: for the job summary.

Stdlib only. A report of another shape gives fewer details, never an error.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

# The tool's own order, worst first. A failure without a record sorts after "HIGH".
SEVERITIES = ("CRITICAL", "HIGH", "", "MEDIUM", "LOW")
TEXT_LIMIT = 300

# What the review of `--expected-failures` compares, besides the reason.
_SIGNATURE = ("kind", "mechanism", "operation", "actual_ckr", "source", "vector_id")
# The reasons that such a file may name. A crash, for example, can never be a known failure.
_REVIEWABLE = frozenset(
    (
        "not_operational",
        "nonspec_reject",
        "honest_deviation",
        "undeclared_capability",
        "wrong_result",
        "accepted_invalid",
        "self_contradiction",
    )
)


@dataclass
class Finding:
    """One failed test."""

    nodeid: str
    text: str = ""
    severity: str = ""
    standard: str = ""
    # The classification, if an entry of a known-failures file can describe this failure.
    record: Mapping | None = None


@dataclass
class Group:
    """The failed tests of one test function that found the same kind of problem."""

    function: str
    severity: str
    text: str
    standard: str
    nodeids: list[str]
    # Whether all of them say the same as the first.
    same: bool = True


def _one_line(text: object) -> str:
    """The message of a finding without the empty output sections that some carry."""
    if not isinstance(text, str):
        return ""
    lines = (re.sub(r"^(stdout|stderr):\s*", "", line.strip()) for line in text.splitlines())
    joined = " ".join(" ".join(filter(None, lines)).split())
    joined = re.sub(r"\S*/pkcs11_check/(?=testcases/)", "", joined)
    return joined if len(joined) <= TEXT_LIMIT else joined[: TEXT_LIMIT - 1].rstrip() + "…"


def _message(record: Mapping) -> str:
    """The message of a failure that has no classification: that of its exception."""
    longrepr = record.get("longrepr")
    crash = longrepr.get("reprcrash") if isinstance(longrepr, dict) else None
    message = crash.get("message") if isinstance(crash, dict) else longrepr
    return _one_line(message)


def _classifications(record: Mapping) -> list[Mapping]:
    properties = record.get("user_properties")
    for entry in properties if isinstance(properties, list) else []:
        if isinstance(entry, list) and len(entry) == 2 and entry[0] == "pkcs11_classification":
            found = entry[1] if isinstance(entry[1], list) else [entry[1]]
            return [each for each in found if isinstance(each, dict)]
    return []


def _rank(severity: str) -> int:
    return SEVERITIES.index(severity) if severity in SEVERITIES else SEVERITIES.index("")


def read_findings(records: Iterable[Mapping], shorten=lambda nodeid: nodeid) -> list[Finding]:
    """The failed tests of a report.jsonl in its order, each one once."""
    found: dict[str, Finding] = {}
    for record in records:
        nodeid = record.get("nodeid")
        if (
            record.get("$report_type") != "TestReport"
            or record.get("outcome") != "failed"
            or not isinstance(nodeid, str)
        ):
            continue
        first = shorten(nodeid) not in found
        finding = found.setdefault(shorten(nodeid), Finding(shorten(nodeid)))
        rows = _classifications(record)
        # The tool matches a failure only if it is the only one of its test, in the test itself.
        alone = first and len(rows) == 1 and record.get("when") == "call"
        finding.record = rows[0] if alone else None
        failing = [row for row in rows if row.get("outcome") in ("fail", None)]
        worst = min(failing, key=lambda c: _rank(str(c.get("severity"))), default=None)
        if worst is None:
            finding.text = finding.text or _message(record)
        elif not finding.severity or _rank(str(worst.get("severity"))) < _rank(finding.severity):
            finding.severity = str(worst.get("severity") or "")
            finding.text = _one_line(worst.get("summary")) or _message(record)
            finding.standard = _one_line(worst.get("spec_ref"))
    return list(found.values())


def group(findings: Iterable[Finding], function_of) -> list[Group]:
    """One entry for each test function and severity: the worst first, then the largest."""
    groups: dict[tuple[str, str], Group] = {}
    for one in findings:
        key = (function_of(one.nodeid), one.severity)
        if key in groups:
            groups[key].nodeids.append(one.nodeid)
            groups[key].same &= (one.text, one.standard) == (groups[key].text, groups[key].standard)
        else:
            groups[key] = Group(key[0], one.severity, one.text, one.standard, [one.nodeid])
    return sorted(
        groups.values(), key=lambda g: (_rank(g.severity), -len(g.nodeids), g.function)
    )


def _toml(value: str) -> str:
    """A TOML basic string."""
    out = []
    for char in value:
        if char in '"\\':
            out.append("\\" + char)
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


def _printable(record: Mapping) -> bool:
    """The tool refuses a file with other characters."""
    texts = [record.get(key) for key in _SIGNATURE]
    texts += record.get("expected_ckr") or []
    texts += [part for pair in (record.get("params") or {}).items() for part in pair]
    return all(isinstance(t, str) and t.strip() and t.isprintable() for t in texts if t is not None)


def known_failures_toml(findings: Iterable[Finding], note: str) -> tuple[str, list[str]]:
    """A file for `--expected-failures` with these failures, and those that it cannot name.

    A test that crashed, or that failed for several reasons at once, never matches an entry.
    """
    lines = [
        "# Known failures of this module, for the input `known-failures`.",
        "# Look at each one, write into `note` why it is accepted, and delete the others.",
        "version = 1",
    ]
    left: list[str] = []
    for one in findings:
        record = one.record
        if record is None or record.get("reason") not in _REVIEWABLE or not _printable(record):
            left.append(one.nodeid)
            continue
        lines += [
            "",
            "# " + "".join(c if c.isprintable() else " " for c in one.text),
            "[[case]]",
            f"nodeid = {_toml('testcases/' + one.nodeid)}",
            f"note = {_toml(note)}",
            f"reason = {_toml(record['reason'])}",
        ]
        for key in _SIGNATURE:
            if isinstance(record.get(key), str):
                lines.append(f"{key} = {_toml(record[key])}")
        expected = record.get("expected_ckr")
        if isinstance(expected, list) and expected:
            lines.append("expected_ckr = [" + ", ".join(_toml(str(e)) for e in expected) + "]")
        params = record.get("params")
        if isinstance(params, dict) and params:
            pairs = ", ".join(f"{_toml(str(k))} = {_toml(str(v))}" for k, v in params.items())
            lines.append("params = { " + pairs + " }")
    return "\n".join(lines) + "\n", left
