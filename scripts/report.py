"""pkcs11-check-action reporting: outputs, job summary, annotations, failure policy.

Stdlib only; runs under the setup-python interpreter. Every input arrives via
environment variables (P11CA_*), never via text pasted into a shell script.
Reading is shape-tolerant: a surprise in an artifact degrades to a missing
section, never to a failed step.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import findings

COUNT_KEYS = (
    "passed",
    "failed",
    "crashed",
    "timeout",
    "xfailed",
    "xpassed",
    "skipped",
    "error",
    "total",
)

_BAD_UNIT_STATUSES = ("crashed", "timeout", "crash_limited")
# Failed tests that caught a crash or a hang of the module in a child process of their own.
_CAUGHT_KEYS = ("child_crash", "child_timeout")


def _read_json(path: Path) -> object:
    """Parsed JSON, or None when missing/unreadable/invalid."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_counts(results_path: Path) -> tuple[dict[str, int], bool]:
    """Summary counts (0 when absent or not an int) and the incomplete flag."""
    counts = {key: 0 for key in COUNT_KEYS}
    doc = _read_json(results_path)
    if not isinstance(doc, dict):
        return counts, False
    summary = doc.get("summary")
    incomplete = False
    if isinstance(summary, dict):
        for key in COUNT_KEYS:
            value = summary.get(key)
            # bool is an int subclass; a boolean count is a shape surprise.
            if isinstance(value, int) and not isinstance(value, bool):
                counts[key] = value
        incomplete = summary.get("incomplete") is True
    units = doc.get("units")
    if isinstance(units, list):
        for unit in units:
            if isinstance(unit, dict) and unit.get("completion_verified") is False:
                incomplete = True
                break
    return counts, incomplete


def extra_counts(results_path: Path) -> dict[str, int]:
    """Integer summary counts beyond COUNT_KEYS (crash_limited, child_crash, ...)."""
    doc = _read_json(results_path)
    summary = doc.get("summary") if isinstance(doc, dict) else None
    if not isinstance(summary, dict):
        return {}
    return {
        key: value
        for key, value in summary.items()
        if key not in COUNT_KEYS and isinstance(value, int) and not isinstance(value, bool)
    }


def result_from_exit(exit_code: str) -> str:
    """Map the tool's exit code to pass / findings / error."""
    return {"0": "pass", "1": "findings"}.get(exit_code.strip(), "error")


def _iter_records(report_jsonl: Path) -> Iterator[dict]:
    """Stream report.jsonl records; skip lines that are not JSON objects."""
    try:
        # Binary + per-line decode: one bad byte costs one record, not the whole report.
        with report_jsonl.open("rb") as fh:
            for raw in fh:
                try:
                    record = json.loads(raw.decode("utf-8"))
                except ValueError:  # includes UnicodeDecodeError
                    continue
                if isinstance(record, dict):
                    yield record
    except OSError:
        return


def failing_nodeids(report_jsonl: Path, results_path: Path) -> list[str]:
    """Failed TestReport nodeids (deduplicated, in order) + crashed/timed-out units.

    Collection and harness records are not provider findings (integration
    contract), so only TestReport records count.
    """
    seen: dict[str, None] = {}
    for record in _iter_records(report_jsonl):
        nodeid = record.get("nodeid")
        if (
            record.get("$report_type") == "TestReport"
            and record.get("outcome") == "failed"
            and isinstance(nodeid, str)
        ):
            seen.setdefault(nodeid, None)
    doc = _read_json(results_path)
    units = doc.get("units") if isinstance(doc, dict) else None
    if isinstance(units, list):
        for unit in units:
            if not isinstance(unit, dict):
                continue
            status, target = unit.get("status"), unit.get("target")
            if status in _BAD_UNIT_STATUSES and isinstance(target, str):
                seen.setdefault(f"{target} [{status}]", None)
    return list(seen)


def _function_of(nodeid: str) -> str:
    """Nodeid without its [...] parametrization suffix (nested brackets included)."""
    head, sep, _ = nodeid.partition("[")
    if sep and nodeid.endswith("]") and head:
        return head
    return nodeid


def _badness(status: str) -> int:
    """Severity rank: _BAD_UNIT_STATUSES order first, anything else (failed) last."""
    try:
        return _BAD_UNIT_STATUSES.index(status)
    except ValueError:
        return len(_BAD_UNIT_STATUSES)


def failing_groups(
    report_jsonl: Path, results_path: Path, limit: int | None = 20
) -> list[tuple[str, int, str]]:
    """Failing groups: (function nodeid without parameters, count, worst status).

    Failed TestReport records count as "failed"; crashed, timed-out and
    crash-limited units join the group of their target with their own status.
    Each distinct test counts once per group: a repeat record (another failed
    phase of the same nodeid) or a unit for an already-counted test only
    raises the group's worst status. Streams report.jsonl keeping a count and
    the worst status per function plus one seen entry per failing test.
    Crashed and timed-out groups sort first, then most failures, then function
    name. `limit` caps the returned groups (None: all).
    """
    counts: dict[str, int] = {}
    worst: dict[str, str] = {}
    seen: set[str] = set()

    def note(nodeid: str, status: str) -> None:
        norm = normalize_target(nodeid)
        func = _function_of(norm)
        if norm not in seen:
            seen.add(norm)
            counts[func] = counts.get(func, 0) + 1
        if func not in worst or _badness(status) < _badness(worst[func]):
            worst[func] = status

    for record in _iter_records(report_jsonl):
        nodeid = record.get("nodeid")
        if (
            record.get("$report_type") == "TestReport"
            and record.get("outcome") == "failed"
            and isinstance(nodeid, str)
        ):
            note(nodeid, "failed")
    doc = _read_json(results_path)
    units = doc.get("units") if isinstance(doc, dict) else None
    if isinstance(units, list):
        for unit in units:
            if not isinstance(unit, dict):
                continue
            status, target = unit.get("status"), unit.get("target")
            if status in _BAD_UNIT_STATUSES and isinstance(target, str):
                note(target, status)
    groups = sorted(
        ((func, counts[func], worst[func]) for func in counts),
        key=lambda group: (_badness(group[2]), -group[1], group[0]),
    )
    return groups if limit is None else groups[:limit]


def escape_annotation(text: str) -> str:
    """Escape workflow-command data (%, CR, LF)."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_cell(text: str) -> str:
    """Make text safe inside a markdown table cell."""
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def read_quality(quality_path: Path) -> list[tuple[int, str, str]]:
    """The most frequent reasons for a skip: count, category, reason."""
    doc = _read_json(quality_path)
    buckets = doc.get("framework_skip_candidates") if isinstance(doc, dict) else None
    rows: list[tuple[int, str, str]] = []
    for bucket in buckets if isinstance(buckets, list) else []:
        if len(rows) == 10:
            break
        if not isinstance(bucket, dict):
            continue
        count = bucket.get("count", 0)
        if not isinstance(count, int) or isinstance(count, bool):
            count = 0
        reason = str(bucket.get("reason", "?"))
        reason = reason if len(reason) <= 160 else reason[:159].rstrip() + "…"
        rows.append((count, str(bucket.get("category", "?")), reason))
    return rows


# --- baseline and provenance helpers -------------------------------------------------


def resolve_results_path(path: Path) -> Path:
    """A directory (e.g. a downloaded artifact) means its results.json."""
    return path / "results.json" if path.is_dir() else path


def baseline_shape_ok(path: Path) -> bool:
    """True only for a JSON object with a dict summary and a list of units."""
    doc = _read_json(path)
    return (
        isinstance(doc, dict)
        and isinstance(doc.get("summary"), dict)
        and isinstance(doc.get("units"), list)
    )


def _whole(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def evidence_ok(path: Path) -> bool:
    """Whether this run left results that can be judged: whole counts and named units.

    Stricter than baseline_shape_ok, because an empty or damaged file with exit code 0 would
    read as a clean run.
    """
    if not baseline_shape_ok(path):
        return False
    doc = _read_json(path)
    assert isinstance(doc, dict)
    summary = doc["summary"]
    return (
        "total" in summary
        and all(_whole(summary[key]) for key in (*COUNT_KEYS, *_CAUGHT_KEYS) if key in summary)
        and all(
            isinstance(unit, dict) and isinstance(unit.get("target"), str)
            for unit in doc["units"]
        )
    )


def normalize_target(target: str) -> str:
    """A unit target keyed testcases-relative, as pkcs11-check compare-results keys it.

    Targets embed the absolute checkout path, so two runs of the same suite from different
    machines only match once that prefix is dropped.
    """
    head, sep, rest = target.partition("::")
    segments = head.replace("\\", "/").split("/")
    if "testcases" in segments:
        head = "/".join(segments[segments.index("testcases") + 1 :])
    return head + sep + rest if sep else head


def incomplete_markers(results_path: Path) -> set[str]:
    """What makes a run incomplete, keyed so two runs can be compared.

    pkcs11-check marks a run incomplete for timed-out or crash-limited units (provider
    findings) as well as for units whose completion it could not verify (lost evidence).
    """
    doc = _read_json(results_path)
    if not isinstance(doc, dict):
        return set()
    markers: set[str] = set()
    units = doc.get("units")
    for unit in units if isinstance(units, list) else []:
        if isinstance(unit, dict) and (
            unit.get("status") in ("timeout", "crash_limited")
            or unit.get("incomplete") is True
            or unit.get("completion_verified") is False
        ):
            markers.add(normalize_target(str(unit.get("target", ""))))
    summary = doc.get("summary")
    if isinstance(summary, dict):
        for key in ("timeout", "crash_limited"):
            value = summary.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                markers.add(f"<summary {key}>")
        # Tests without a result: by name, or only how many. One more is one more marker.
        named, number = doc.get("unfinished_tests"), doc.get("unfinished_units")
        for name in named if isinstance(named, list) else []:
            markers.add(f"<unfinished {normalize_target(str(name))}>")
        for one in range(number if isinstance(number, int) and _whole(number) else 0):
            markers.add(f"<unfinished number {one}>")
        if summary.get("incomplete") is True and not markers:
            markers.add("<summary incomplete>")
    return markers


def lost_evidence(results_path: Path, baseline_path: Path | None) -> bool:
    """Incomplete run; with a baseline, only incompleteness the baseline did not have.

    A provider whose known hang is in the baseline would otherwise never pass a baseline
    gate; compare-results already reports new timeouts and crashes as regressions.
    """
    if not load_counts(results_path)[1]:
        return False
    if baseline_path is None:
        return True
    return bool(incomplete_markers(results_path) - incomplete_markers(baseline_path))


def caught_crashes(results_path: Path) -> tuple[int, int]:
    """How many failed tests caught a crash, and how many a hang, in a child process.

    Their unit is "failed", not "crashed", and they are part of the count of failed tests.
    """
    doc = _read_json(results_path)
    summary = doc.get("summary") if isinstance(doc, dict) else None
    values = [summary.get(key) if isinstance(summary, dict) else 0 for key in _CAUGHT_KEYS]
    crashes, hangs = (value if _whole(value) else 0 for value in values)
    return crashes, hangs


def crashed_units(results_path: Path) -> bool:
    """True when the module crashed or hung: a whole unit, or in a child process of a test."""
    if any(caught_crashes(results_path)):
        return True
    doc = _read_json(results_path)
    units = doc.get("units") if isinstance(doc, dict) else None
    if not isinstance(units, list):
        return False
    return any(
        isinstance(unit, dict) and unit.get("status") in _BAD_UNIT_STATUSES for unit in units
    )


def _crash_signal(unit: dict) -> str:
    """Human signal for a bad unit: status label first, else from returncode.

    Unit returncode is stored absolute (a SIGSEGV arrives as 11, a SIGABRT as
    6); anything else renders as rc=<n>. Timeout and crash-limited units keep
    their status label: the tool writes returncode=0 for crash-limited units,
    which would otherwise read as a clean exit. A missing, non-integer, or
    zero code likewise falls back to the unit status.
    """
    status = unit.get("status")
    if status in ("timeout", "crash_limited"):
        return status
    for one in unit.get("executions") or []:
        end = one.get("termination") if isinstance(one, dict) else None
        name = end.get("signal_name") if isinstance(end, dict) else None
        if name == "SIGKILL":
            return "SIGKILL: ended from outside, often because the machine ran out of memory"
        if isinstance(name, str):
            return name
    rc = unit.get("returncode")
    if isinstance(rc, int) and not isinstance(rc, bool) and rc != 0:
        if rc == 11:
            return "SIGSEGV"
        if rc == 6:
            return "SIGABRT"
        return f"rc={rc}"
    return str(status)


def crashed_unit_details(results_path: Path) -> list[tuple[str, str]]:
    """(target, signal) for crashed/timed-out/crash-limited units with string targets."""
    doc = _read_json(results_path)
    units = doc.get("units") if isinstance(doc, dict) else None
    if not isinstance(units, list):
        return []
    details = []
    for unit in units:
        if not isinstance(unit, dict):
            continue
        status, target = unit.get("status"), unit.get("target")
        if status in _BAD_UNIT_STATUSES and isinstance(target, str):
            details.append((target, _crash_signal(unit)))
    return details


_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x1b\\|\x07)"  # OSC, BEL- or ST-terminated
    r"|\x9d[^\x07\x1b]*(?:\x1b\\|\x07)"  # 8-bit OSC
    r"|\x1b\[[0-?]*[ -/]*[@-~]"  # CSI: params, intermediates, final
    r"|\x9b[0-?]*[ -/]*[@-~]"  # 8-bit CSI
    r"|\x1b[ -/]+[0-~]"  # ESC + intermediates + final, e.g. ESC(B
    r"|\x1b[0-~]"  # bare ESC + one Fp/Fe/Fs byte, e.g. ESC7 ESC= ESC>
)

_C0_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def strip_ansi(text: str) -> str:
    """Text with ANSI escape sequences and leftover controls removed.

    Covers full 7- and 8-bit CSI, BEL- or ST-terminated OSC, and bare ESC
    sequences; a safety net then strips leftover C0 controls (except tab
    and newline, which the stderr excerpt keeps) plus DEL.
    """
    return _C0_RE.sub("", _ANSI_RE.sub("", text))


_CRASH_STDERR_LINES = 10
_CRASH_SUMMARY_CAP = 30
_CRASH_LINE_CAP = 300
# The stack of the interpreter that ran the test: no line of it is about the module.
_INTERPRETER_RE = re.compile(
    r"""\s*(Binary\ file\ ".*\bpython[\d.]*"|File\ ".*\.py",\ line\ \d+|<truncated\ rest
    |Extension\ modules:|Current\ thread's\ C\ stack|Current\ thread\ 0x|Thread\ 0x)""",
    re.VERBOSE,
)


def crash_detail_rows(results_path: Path) -> list[tuple[str, str, list[str], list[str]]]:
    """Per-unit crash rows: (target, signal, crashed test nodeids, stderr lines).

    One row per crashed/timed-out/crash-limited unit with a string target, with
    the signal from _crash_signal. Test nodeids are the unit's tests entries
    with a bad outcome (uncapped here; the summary caps them like the failing
    list). Stderr is the ANSI-stripped tail of up to _CRASH_STDERR_LINES lines,
    or [] when absent, non-string, or blank.
    """
    doc = _read_json(results_path)
    units = doc.get("units") if isinstance(doc, dict) else None
    if not isinstance(units, list):
        return []
    rows = []
    for unit in units:
        if not isinstance(unit, dict):
            continue
        status, target = unit.get("status"), unit.get("target")
        if status not in _BAD_UNIT_STATUSES or not isinstance(target, str):
            continue
        tests: list[str] = []
        raw_tests = unit.get("tests")
        if isinstance(raw_tests, list):
            for entry in raw_tests:
                if (
                    isinstance(entry, dict)
                    and entry.get("outcome") in _BAD_UNIT_STATUSES
                    and isinstance(entry.get("nodeid"), str)
                ):
                    tests.append(entry["nodeid"])
        stderr_lines: list[str] = []
        stderr = unit.get("stderr")
        if isinstance(stderr, str):
            cleaned = strip_ansi(stderr).strip()
            if cleaned:
                stderr_lines = [
                    line
                    for line in cleaned.splitlines()
                    if line.strip() and not _INTERPRETER_RE.match(line)
                ][-_CRASH_STDERR_LINES:]
        rows.append((target, _crash_signal(unit), tests, stderr_lines))
    return rows


def non_gating_crash_reason(
    fail_on_findings: bool | str, reference_missing: bool
) -> str | None:
    """Why crashed units would not gate, or None when they gate normally.

    Mirrors decide()'s inputs: a missing reference wins (decide checks it
    first), then fail-on-findings false. Every other mode lets crashes fail
    the verdict — directly, as regressions, or as lost evidence.
    """
    if reference_missing:
        return "no baseline reference was found"
    if isinstance(fail_on_findings, bool):
        mode = "true" if fail_on_findings else "false"
    else:
        mode = str(fail_on_findings)
    if mode == "false":
        return "fail-on-findings is false"
    return None


def _provenance(results_path: Path) -> dict:
    doc = _read_json(results_path)
    prov = doc.get("provenance") if isinstance(doc, dict) else None
    return prov if isinstance(prov, dict) else {}


def tool_version_of(results_path: Path) -> str | None:
    """provenance.framework.version of a results.json, if recorded."""
    framework = _provenance(results_path).get("framework")
    version = framework.get("version") if isinstance(framework, dict) else None
    return version.removeprefix("v") if isinstance(version, str) else None


def missing_vectors(results_path: Path, requested: list[str]) -> list[str]:
    """Requested vector sources the run reports as not present."""
    entries = _provenance(results_path).get("test_data")
    absent = set()
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, dict) and entry.get("present") is False:
                absent.add(entry.get("name"))
    return [name for name in requested if name in absent]


def log_tail(path: Path, lines: int = 20) -> str:
    """Last `lines` lines of a phase log, or '' when missing/unreadable."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.splitlines()[-lines:])


def doctor_tail(path: Path, lines: int = 40) -> str:
    """Last `lines` lines of the doctor transcript, or '' when absent."""
    return log_tail(path, lines)


_PHASE_LOGS = {
    "install": "install.log",
    "vectors": "vectors.log",
    "doctor": "doctor.log",
    "test": "test.log",
    "selection": "test.log",
}


def _logs_dir(env: Mapping[str, str]) -> Path:
    """Where the phase logs live ($work_dir/logs); never the cwd."""
    return Path(env.get("P11CA_WORK_DIR") or os.devnull) / "logs"


def failed_phase(env: Mapping[str, str]) -> str | None:
    """First failed phase (install/vectors/doctor/test), or selection on 0 tests.

    `selection` needs no failed outcome: run.sh exits 0 and records the tool's
    code, so an empty selection (marker/match matched nothing) shows up only as
    the zero-selection marker line run.sh appends to the test log. A tool
    crash (exit 2/3/...) likewise arrives as outcome success + a non-0/1
    exit code — that run failed in `test`.
    """
    if env.get("P11CA_OUTCOME_INSTALL") == "failure":
        return "install"
    if env.get("P11CA_OUTCOME_VFETCH") == "failure":
        return "vectors"
    if env.get("P11CA_OUTCOME_DOCTOR") == "failure":
        return "doctor"
    # Exact whole-line match against the marker run.sh writes (scripts/run.sh
    # line 107: note="0 tests selected: check marker and match"). A substring
    # match on "0 tests" would also fire on tool output like "120 tests
    # collected" or "Collected 40 tests"; keep this text in sync with run.sh.
    try:
        selected_none = any(
            line.strip() == "0 tests selected: check marker and match"
            for line in (_logs_dir(env) / "test.log").read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
        )
    except OSError:
        selected_none = False
    if selected_none:
        return "selection"
    # run.sh test mode records the tool's exit code and exits 0 (policy
    # decides later), so a tool crash arrives as outcome success with a
    # non-0/1 exit code. success proves the step ran (a skipped step must
    # never report test); a missing exit code is phantom state, not a
    # failure.
    exit_code = env.get("P11CA_EXIT_CODE", "").strip()
    if env.get("P11CA_OUTCOME_TEST") == "success" and exit_code not in ("", "0", "1"):
        return "test"
    if env.get("P11CA_OUTCOME_TEST") == "failure":
        return "test"
    return None


# "Error: ..." of the tool, "ERROR: ..." of pip, "::error::..." of the scripts of this action.
_ERROR_LINE_RE = re.compile(r"::error[^:]*::|(?=error\b)", re.IGNORECASE)
# The cross that the tool puts before a failed check. A Windows console may get "\\u2717".
_CROSS_RE = re.compile(r"(?:✗|\\u2717)\s*")


def failure_cause(phase: str, log: str) -> str:
    """One line that says why a phase failed, for the annotation.

    The first line of a log is often no cause: doctor begins with its title, and the tool may
    say first that it found no test vectors. So this looks for the checks that the tool marks
    with a cross, and then for an error message. The tool wraps long messages, so the lines up
    to the next empty one belong to it.
    """
    lines = [line.strip() for line in strip_ansi(log).splitlines()]
    if phase == "selection":
        return "0 tests selected: check marker and match"
    marks = [(match, line) for line in lines if (match := _CROSS_RE.match(line))]
    if marks and phase in ("doctor", "test"):
        crossed = [" ".join(line[match.end():].split()) for match, line in marks]
        return "; ".join(crossed).replace(":; ", ": ")
    for number, line in enumerate(lines):
        match = _ERROR_LINE_RE.match(line)
        if match:
            message = [line[match.end():]]
            for more in lines[number + 1 : number + 4]:
                if not more or phase != "test":
                    break
                message.append(more)
            return " ".join(message)
    return next(filter(None, lines), f"{phase} did not run (no log captured)")


def _identity_line(identity_file: Path, key: str) -> str | None:
    """The value of `key` in an identity.txt, or None when absent or unreadable."""
    try:
        text = identity_file.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    for line in text.splitlines():
        if line.startswith(f"{key}="):
            return line[len(key) + 1:]
    return None


def _baseline_dir(baseline: str) -> Path:
    """Directory holding a baseline: itself, or the parent of a results.json path."""
    path = Path(baseline)
    return path if path.is_dir() else path.parent


def reference_mismatch(baseline_dir: Path, report_dir: Path) -> str | None:
    """Why a found reference cannot be paired with this run, or None when it can.

    Both reports carry an identity.txt (see prepare.sh); when their `config` lines differ
    the reference is from a different check that happens to share the artifact name
    (another matrix leg, other inputs). A missing file on either side (a reference from
    before identity.txt existed) is not a mismatch.
    """
    if (
        _identity_line(report_dir / "identity.txt", "pin") == "no"
        and _identity_line(baseline_dir / "identity.txt", "pin") == "yes"
    ):
        return (
            "the reference run had a PIN and this one has none "
            "(a pull request from a fork gets no secrets)"
        )
    current = _identity_line(report_dir / "identity.txt", "config")
    baseline = _identity_line(baseline_dir / "identity.txt", "config")
    if current is None or baseline is None or current == baseline:
        return None
    return (
        "the reference report is from a different check "
        "(same artifact-name, different matrix leg or inputs)"
    )


# --- failure policy ------------------------------------------------------------------


@dataclass
class Known:
    """What `--expected-failures` found: the block `expected_failures` of results.json."""

    reviewed: bool = False
    unlisted: int = 0
    # The node ids by decision: expected, changed, now_passing, not_observed and so on.
    cases: dict[str, list[str]] = field(default_factory=dict)

    @property
    def expected(self) -> list[str]:
        return self.cases.get("expected", [])

    def broken(self, fail_on_now_passing: bool) -> str:
        """Why the list itself is wrong, whatever a baseline says; empty if it is right."""
        changed, repaired = (len(self.cases.get(key, [])) for key in ("changed", "now_passing"))
        if changed:
            what = "failure is another one" if changed == 1 else "failures are other ones"
            return f"{changed} listed {what} now, so the entry does not fit"
        if repaired and fail_on_now_passing:
            what = "failure passes" if repaired == 1 else "failures pass"
            return f"{repaired} listed {what} now (--fail-on-now-passing)"
        return ""


def read_known(results_path: Path, asked: bool = False) -> Known | None:
    """The review of the known failures; None if the run had no list.

    asked: the job has a list. Then a result without a review is one that failed.
    """
    doc = _read_json(results_path)
    block = doc.get("expected_failures") if isinstance(doc, dict) else None
    if not isinstance(block, dict):
        return Known() if asked else None
    known = Known(reviewed=block.get("status") == "reviewed")
    remaining = block.get("remaining")
    failed = remaining.get("failed") if isinstance(remaining, dict) else None
    if isinstance(failed, int) and not isinstance(failed, bool):
        # A test that ended with an error is no failed test, and no list can name it.
        known.unlisted = failed + load_counts(results_path)[0]["error"]
    else:
        known.reviewed = False
    for case in block.get("cases") or []:
        if isinstance(case, dict) and isinstance(case.get("nodeid"), str):
            name = normalize_target(case["nodeid"])
            known.cases.setdefault(str(case.get("decision")), []).append(name)
    return known


def _tests(number: int) -> str:
    return "1 test" if number == 1 else f"{number} tests"


def decide(
    exit_code: str,
    fail_on_findings: bool | str,
    baseline_set: bool,
    baseline_exit: str,
    evidence_ok: bool,
    lost: bool,
    *,
    crashed: bool = False,
    reference_missing: bool = False,
    version_mismatch: bool = False,
    from_reference: bool = False,
    known: Known | None = None,
    fail_on_now_passing: bool = False,
) -> tuple[int, str]:
    """Final step verdict: (process exit code, message). See the design's policy table.

    fail_on_findings is "true", "false" or "auto" (True and False still work): "auto"
    gates like "true" with a baseline, while without one only crashes, timeouts and lost
    evidence fail. crashed: see crashed_units(). evidence_ok: results.json is a readable
    results document. lost: see lost_evidence().
    reference_missing: `baseline` named a reference (branch/release) that was not available;
    nothing about findings gates then. version_mismatch: baseline and run used different
    pkcs11-check versions; the comparison is reported but never gates.
    from_reference: the baseline is a report the action found by itself; if it cannot be
    compared (its run failed early, the tool changed format) that does not gate either.
    known: the review of a `known-failures` file. A failure is new if neither this file nor a
    baseline that can be compared has it. For regressions, _decide_from_env has already
    taken out those that the file names.
    """
    code = exit_code.strip()
    if isinstance(fail_on_findings, bool):
        mode = "true" if fail_on_findings else "false"
    else:
        mode = str(fail_on_findings)
    if not code:
        return 1, "pkcs11-check did not run (a previous step failed)"
    if code in ("2", "3"):
        return int(code), f"pkcs11-check could not produce evidence (exit {code})"
    if code not in ("0", "1"):
        return 2, f"pkcs11-check returned an unexpected exit code {code}"
    if not evidence_ok:
        return 2, (
            f"pkcs11-check exited {code} but left no readable results.json "
            "(see the log of the step `Run pkcs11-check`)"
        )
    if known is not None and mode != "false":
        if not known.reviewed:
            return 1, "the list of known failures could not be checked (see the job summary)"
        if broken := known.broken(fail_on_now_passing):
            return 1, broken
        compared = baseline_set and baseline_exit in ("0", "1") and not version_mismatch
        if known.unlisted and not compared:
            are = "test is" if known.unlisted == 1 else "tests are"
            return 1, f"{known.unlisted} failed {are} not in the list of known failures"
    if reference_missing:
        if known is not None and mode != "false":
            return 0, "only known failures; no reference report to compare with"
        return 0, "no reference report to compare with: findings not gating"
    if baseline_set and baseline_exit not in ("0", "1"):
        if version_mismatch:
            return 0, (
                "baseline comparison invalid, not gating: the baseline used a different "
                "pkcs11-check version"
            )
        if from_reference:
            return 0, (
                "reference report could not be compared, not gating "
                "(see the baseline-compare.txt report file)"
            )
        return 2, "baseline comparison invalid (see the baseline-compare.txt report file)"
    if baseline_set and version_mismatch:
        if baseline_exit == "1" or lost:
            return 0, (
                "regressions vs baseline, not gating: the baseline used a different "
                "pkcs11-check version"
            )
        return 0, "no regressions vs baseline (the baseline used a different pkcs11-check version)"
    if lost and mode in ("true", "auto"):
        if baseline_set:
            return 1, "run incomplete beyond the baseline: evidence lost (see the job summary)"
        return 1, "run incomplete: evidence lost (see the job summary)"
    if mode == "auto" and not baseline_set and crashed:
        return 1, "crashes or timeouts (fail-on-findings is auto)"
    if baseline_set:
        if baseline_exit == "1":
            if mode in ("true", "auto"):
                return 1, "regressions vs baseline"
            return 0, "regressions vs baseline (not gating: fail-on-findings is false)"
        return 0, "no regressions vs baseline"
    if known is not None and mode != "false":
        if crashed:
            return 1, "crashes or timeouts, which cannot be known failures"
        if code == "1" and not known.expected:
            return 1, "findings that are not in the list of known failures"
        return 0, "only known failures" if known.expected else "clean"
    if code == "1":
        if mode == "auto":
            return 0, "findings, not gating without a baseline (fail-on-findings: auto)"
        if mode == "true":
            return 1, "findings (fail-on-findings is true)"
        return 0, "findings (fail-on-findings is false)"
    return 0, "clean"


# --- job summary ---------------------------------------------------------------------

_FAILING_SUMMARY_CAP = 20


@dataclass
class Changes:
    """The tests that `compare-results` names as changed."""

    failing: list[str] = field(default_factory=list)
    crashing: list[str] = field(default_factory=list)
    # Tests that passed before: name, what they are now, and how many (without names, of a file).
    no_longer_passing: list[tuple[str, str, int]] = field(default_factory=list)
    gone_files: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    # Tests that passed in the baseline and are not in this run: also in no_longer_passing.
    vanished: list[str] = field(default_factory=list)
    # Whether the newly failing tests are all that got worse.
    only_failing: bool = False

    def counts(self) -> list[str]:
        """What got worse, in numbers."""
        worse = (
            (len(self.failing), "newly failing"),
            (len(self.crashing), "newly crashing"),
            (self.lost, "no longer passing"),
            (len(self.gone_files), "test files not run"),
        )
        return [f"{number} {what}" for number, what in worse if number]

    @property
    def lost(self) -> int:
        return sum(number for _, _, number in self.no_longer_passing)

    def listed(self, known: list[str]) -> bool:
        """Whether nothing got worse but tests that the project lists as known failures."""
        return self.only_failing and set(self.failing) <= set(known)


def _only_failing(doc: dict, failing: list[str]) -> bool:
    """Whether the newly failing tests explain the whole verdict of the comparison.

    Anything else that can be a regression, and anything unclear, gives False: the caller lets
    a known failure pass then, and must not hide a crash or a test file that is gone.
    """
    named = {name.partition("::")[0] for name in failing}

    def explained(file: str, change: dict) -> bool:
        if change["current"] == "failed":
            return normalize_target(file).partition("::")[0] in named
        if change["current"] is None:
            return change["baseline"] != "passed"
        return change["current"] in ("passed", "skipped")

    try:
        counts = {key: doc["counts"][key]["delta"] for key in ("failed", "crash", "child_crash")}
        return (
            bool(failing)
            and not doc["unknown_statuses"]
            # Failures that the tool could not compare by name.
            and not doc.get("earlier_result_unknown")
            and all(explained(file, change) for file, change in doc["transitions"].items())
            and counts["failed"] <= len(failing)
            and counts["crash"] <= 0
            and counts["crash"] + counts["child_crash"] <= 0
            and not any(
                file["lost"] or file["cases"] == "unknown" for file in doc.get("moved_files", [])
            )
        )
    except (AttributeError, KeyError, TypeError):
        return False


def _gone_files(doc: dict) -> list[str]:
    """The test files that passed in the baseline and did not run now."""
    transitions = doc.get("transitions")
    return [
        name
        for name, change in (transitions.items() if isinstance(transitions, dict) else ())
        if isinstance(change, dict)
        and change.get("baseline") == "passed"
        and change.get("current") is None
    ]


def _vanished(doc: dict) -> list[str]:
    """The tests that passed in the baseline and are gone, although the tool is the same.

    `compare-results` lists them but does not count them as a regression, because another
    version has other tests. With one version they are gone because the module lost something:
    a mechanism that it no longer has has no tests.
    """
    versions, rows = doc.get("tool_version"), doc.get("missing_tests")
    if not isinstance(versions, dict) or not isinstance(rows, list):
        return []
    if not versions.get("baseline") or versions.get("baseline") != versions.get("current"):
        return []
    return [
        normalize_target(row["target"])
        for row in rows
        if isinstance(row, dict)
        and row.get("baseline") == "passed"
        and isinstance(row.get("target"), str)
    ]


def _no_longer_passing(
    doc: dict, vanished: list[str], named: set[str]
) -> list[tuple[str, str, int]]:
    """What became of the tests that passed in the baseline, without those in *named*."""
    found: dict[tuple[str, str], int] = {}
    rows = doc.get("no_longer_passing")
    for row in rows if isinstance(rows, list) else []:
        row = row if isinstance(row, dict) else {"target": row}
        name, number = row.get("target"), row.get("number")
        if isinstance(name, str) and normalize_target(name) not in named:
            key = (normalize_target(name), str(row.get("current") or "not run"))
            found[key] = found.get(key, 0) + (number if _whole(number) and number else 1)
    for name in vanished:
        found.setdefault((name, "not run"), 1)
    return [(name, now, number) for (name, now), number in found.items()]


def comparison_exit(code: str, changes: Changes | None, baseline: str) -> str:
    """The exit code of `compare-results`, with a passed test that is gone as a regression.

    A baseline without any test is no baseline.
    """
    path = resolve_results_path(Path(baseline)) if baseline else None
    if code in ("0", "1") and path is not None and evidence_ok(path):
        if not load_counts(path)[0]["total"]:
            return "2"
    return "1" if code == "0" and changes is not None and changes.vanished else code


def read_changes(path: Path) -> Changes | None:
    """The changes in the JSON output of `compare-results`; None without a comparison."""
    doc = _read_json(path)
    if not isinstance(doc, dict) or "verdict" not in doc:
        return None

    def names(key: str) -> list[str]:
        rows = doc.get(key)
        found = [r.get("target") if isinstance(r, dict) else r for r in rows or []]
        return list(dict.fromkeys(normalize_target(n) for n in found if isinstance(n, str)))

    failing, crashing = names("new_failing_tests"), names("newly_crashing_tests")
    named = {*failing, *crashing}
    vanished = _vanished(doc)
    lost = _no_longer_passing(doc, vanished, named)
    return Changes(
        failing=failing,
        crashing=crashing,
        no_longer_passing=lost,
        gone_files=_gone_files(doc),
        fixed=names("no_longer_failing"),
        vanished=vanished,
        only_failing=not crashing and not lost and _only_failing(doc, failing),
    )


_FAILING_ANNOTATION_CAP = 10
_EXCERPT_LINES = 60
_PROFILE_LINES = 150
_COMPARE_DETAILS_CAP_BYTES = 512 * 1024
# GitHub refuses the whole summary of a step above 1 MiB.
_SUMMARY_CAP_BYTES = 1000 * 1000


@dataclass
class SummaryContext:
    result: str
    exit_code: str
    counts: dict[str, int]
    incomplete: bool
    module: str
    slot: str
    marker: str
    tool_version: str
    failing: list[tuple[str, int, str]]
    skip_rows: list[tuple[int, str, str]]
    doctor_failed: bool
    doctor_text: str
    baseline_path: str
    baseline_exit: str
    baseline_text: str
    baseline_version: str | None
    vectors: str
    missing_vectors: list[str]
    match: str = ""
    extra_counts: dict[str, int] = field(default_factory=dict)
    baseline_spec: str = ""
    reference_note: str = ""
    verdict: tuple[int, str] = (0, "")
    failed_phase: str = ""
    failed_tail: str = ""
    call_number: str = ""
    call_name: str = ""
    worker_mode: bool = False
    shard_index: str = ""
    pinless: bool = False
    crash_banner: str = ""
    crash_details: list[tuple[str, str, list[str], list[str]]] = field(default_factory=list)
    caught: tuple[int, int] = (0, 0)
    findings: list[findings.Finding] = field(default_factory=list)
    changes: Changes | None = None
    known: Known | None = None
    starter_file: str = ""
    unlistable: int = 0
    profile_text: str = ""
    profile_differences: str = ""
    profile_exit: str = ""
    #: The page that pkcs11-check made itself. Then this file only says what the action decided.
    page: str = ""
    since: str = ""
    since_note: str = ""


def _caught_lines(caught: tuple[int, int]) -> list[str]:
    """The crashes and hangs that a test caught in a child process of its own."""
    return [
        f"{number} failed test{'' if number == 1 else 's'} {what}"
        for number, what in zip(caught, ("with a crash", "that hung"), strict=True)
        if number
    ]


def _basename(path: str) -> str:
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or path


def _code(text: str) -> str:
    return "`" + text.replace("`", "") + "`"


def _fence_for(text: str) -> str:
    """A text fence longer than any backtick run in `text` (at least ````)."""
    longest = run = 0
    for char in text:
        if char == "`":
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    return "`" * max(4, longest + 1)


_COLUMNS = ("passed", "failed", "crashed", "timeout", "error", "xfailed", "skipped", "total")
_ALWAYS = ("passed", "failed", "crashed", "xfailed", "skipped", "total")
_XFAILED_NOTE = (
    "`xfailed`: the module does something else than the standard says, without a wrong result. "
    "For example, it returns another error code."
)


def _count_table(counts: Mapping[str, int]) -> list[str]:
    shown = [key for key in _COLUMNS if key in _ALWAYS or counts.get(key)]
    # A count that only a newer pkcs11-check has.
    shown += [key for key in counts if key not in _COLUMNS and counts[key]]
    return [
        "| " + " | ".join(shown) + " |",
        "|" + "---|" * len(shown),
        "| " + " | ".join(str(counts.get(key, 0)) for key in shown) + " |",
    ]


def _plain(text: str) -> str:
    """Text of a module or a test as Markdown shows it, without a meaning of its own."""
    return re.sub(r"([\\`*_\[\]<>|#~])", r"\\\1", text)


def _finding_lines(found: list[findings.Finding], cap: int = _FAILING_SUMMARY_CAP) -> list[str]:
    """One entry for each test function: what was wrong, how often, where to look."""
    groups = findings.group(found, _function_of)
    lines = []
    for one in groups[:cap]:
        severity = f"**{one.severity.lower()}** · " if one.severity else ""
        more = len(one.nodeids) - 1
        times = ""
        if more and one.same:
            times = f" (×{more + 1})"
        elif more:
            times = f" (and {more} more failure{'s' if more > 1 else ''} of this test)"
        lines.append(f"- {severity}{_plain(one.text or 'failed')}{times}  ")
        where = f"{_plain(one.standard)} · " if one.standard else ""
        lines.append(f"  {where}{_code(one.nodeids[0])}")
    if len(groups) > cap:
        rest = sum(len(one.nodeids) for one in groups[cap:])
        lines.append(f"- … and {rest} more failed tests, see `report.jsonl` in the report")
    return lines


def _folded(title: str, lines: list[str]) -> list[str]:
    return ["", f"<details><summary>{title}</summary>", "", *lines, "", "</details>"]


def _change_lines(ctx: SummaryContext) -> list[str]:
    """What is new and what is gone since the baseline, by name, with its sentence."""
    changes = ctx.changes
    if changes is None:
        return []
    by_name = {one.nodeid: one for one in ctx.findings}
    out: list[str] = []
    if changes.failing:
        out += ["", f"#### Newly failing ({len(changes.failing)})", ""]
        out += _finding_lines([by_name.get(n) or findings.Finding(n) for n in changes.failing])
    if changes.no_longer_passing:
        out += ["", f"#### Passed before, not now ({changes.lost})", ""]
        for name, now, number in changes.no_longer_passing[:_FAILING_SUMMARY_CAP]:
            out.append(f"- {_code(name)}: {now}" + (f" (×{number})" if number > 1 else ""))
        if len(changes.no_longer_passing) > _FAILING_SUMMARY_CAP:
            out.append(f"- … and {len(changes.no_longer_passing) - _FAILING_SUMMARY_CAP} more")
    for title, names in (
        ("Newly crashing", changes.crashing),
        ("Test files that passed before and did not run now", changes.gone_files),
        ("No longer failing or xfailed", changes.fixed),
    ):
        if names:
            out += ["", f"#### {title} ({len(names)})", ""]
            out += [f"- {_code(name)}" for name in names[:_FAILING_SUMMARY_CAP]]
            if len(names) > _FAILING_SUMMARY_CAP:
                out.append(f"- … and {len(names) - _FAILING_SUMMARY_CAP} more")
    return out


def _known_lines(ctx: SummaryContext) -> list[str]:
    """The failures against the list of the project, and what the list should lose."""
    known = ctx.known
    if known is None:
        return []
    if not known.reviewed:
        why = "The run is incomplete, or its result has no review of the list."
        return ["", f"The list of known failures could not be checked. {why}"]
    out = ["", f"Known failures: {_tests(len(known.expected))} ended as listed."]
    listed = set(known.expected)
    fresh = [one for one in ctx.findings if one.nodeid not in listed]
    if fresh:
        out += ["", f"#### Not in the list of known failures ({len(fresh)})", ""]
        out += _finding_lines(fresh)
    for title, decision in (
        ("Fails in another way than listed", "changed"),
        ("Now passing, remove from the list", "now_passing"),
        ("In the list, but not run", "not_observed"),
    ):
        names = known.cases.get(decision, [])
        if names:
            out += ["", f"#### {title} ({len(names)})", ""]
            out += [f"- {_code(name)}" for name in names[:_FAILING_SUMMARY_CAP]]
            if len(names) > _FAILING_SUMMARY_CAP:
                out.append(f"- … and {len(names) - _FAILING_SUMMARY_CAP} more")
    return out


def _profile_missing(code: str) -> str:
    return (
        f"The profile was not measured (exit {code}). "
        "The log of the step `Measure the behavior (profile)` says why."
    )


def _profile_lines(ctx: SummaryContext) -> list[str]:
    """What the module does with each mechanism, and what changed since the baseline."""
    if not ctx.profile_text:
        if not ctx.profile_exit:
            return []
        return ["", "#### Behavior profile", "", _profile_missing(ctx.profile_exit)]
    result, _, rest = ctx.profile_text.partition("\n\n")
    lead, _, wrong = result.strip().partition("\n")
    out = ["", "#### Behavior profile", "", _plain(lead) or "The profile has no result."]
    fence = _fence_for(ctx.profile_text + ctx.profile_differences)
    if wrong.strip():
        out += ["", f"{fence}text", wrong, fence]
    for title, text in (
        ("What changed since the baseline", ctx.profile_differences),
        ("The whole profile", rest),
    ):
        lines = text.strip("\n").splitlines()
        if not lines:
            continue
        shown = [line[:240] for line in lines[:_PROFILE_LINES]]
        if len(lines) > _PROFILE_LINES:
            shown.append(f"… {len(lines) - _PROFILE_LINES} more lines, see the report")
        out += _folded(title, [f"{fence}text", *shown, fence])
    return out


def _gate_lines(ctx: SummaryContext) -> list[str]:
    """What the result of the job was compared with."""
    out: list[str] = []
    if ctx.missing_vectors:
        out += [
            "",
            "**Vectors requested but not visible to the run:** " + ", ".join(ctx.missing_vectors),
        ]
    if ctx.baseline_spec and not ctx.baseline_path:
        note = ctx.reference_note or "no reference"
        out += ["", f"Not compared with {_code(ctx.baseline_spec)}: {note}"]
    if ctx.since_note:
        out += ["", f"No changes since {_code(ctx.since)} to show: {ctx.since_note}"]
    if ctx.baseline_path:
        verdict = {"0": "no regressions", "1": "regressions found", "": "comparison not run"}.get(
            ctx.baseline_exit, "comparison invalid"
        )
        label = _code(ctx.baseline_path)
        if ctx.baseline_spec:
            label = f"{_code(ctx.baseline_spec)} ({ctx.reference_note})"
        out += ["", f"Compared with {label}: **{verdict}**"]
        if ctx.baseline_version and ctx.tool_version and ctx.baseline_version != ctx.tool_version:
            out += [
                "",
                f"> The baseline is from pkcs11-check {ctx.baseline_version}, this run used "
                f"{ctx.tool_version}: counts can change for reasons other than the provider, "
                "so regressions do not gate. Pin `pkcs11-check-version` to compare like with like.",
            ]
    return out


def _starter_lines(ctx: SummaryContext) -> list[str]:
    """How to accept the failures of today."""
    lines = []
    if ctx.starter_file:
        lines += [
            "",
            f"{_code(ctx.starter_file)} in the report has these failures in the format of the "
            "input `known-failures`.",
        ]
    if ctx.unlistable:
        lines += [
            "",
            f"{_tests(ctx.unlistable)} cannot be in such a file, because the test crashed or "
            "failed in several ways. Use a `baseline` for them, or leave them out.",
        ]
    return lines


def _page_lines(ctx: SummaryContext) -> list[str]:
    """The page of pkcs11-check, after what only the action knows."""
    out = _gate_lines(ctx)
    changes = _change_lines(ctx) if ctx.since else []  # Else the page has them.
    if changes:
        out += _folded("The changed tests since the baseline", changes)
    out += _known_lines(ctx) + _starter_lines(ctx)
    lines = ctx.page.splitlines()
    if lines and lines[0].startswith("## "):  # The title of the summary has the name already.
        lines = lines[1:]
    return [*out, "", *lines]


def build_summary(ctx: SummaryContext) -> str:
    """Markdown for $GITHUB_STEP_SUMMARY."""
    status = "PASS" if ctx.verdict[0] == 0 else "FAIL"
    name = (ctx.call_name or _basename(ctx.module)).replace("\r", " ").replace("\n", " ")
    # Several calls in one job can test the same module.
    again = f" (call {ctx.call_number})" if ctx.call_number not in ("", "1") else ""
    level = "##" if ctx.page else "###"
    title = f"{level} pkcs11-check {status}: {_plain(name)}{again}"
    out = [title + (f", {ctx.verdict[1]}" if ctx.verdict[1] else ""), ""]
    if ctx.crash_banner:
        out += [ctx.crash_banner, ""]
    if ctx.failed_phase:
        out += [f"**Failed in: {ctx.failed_phase}**", ""]
        if ctx.failed_phase == "selection":
            out += ["0 tests selected: check `marker` and `match`", ""]
        if ctx.failed_tail.strip():
            fence = _fence_for(ctx.failed_tail)
            out += [f"{fence}text", ctx.failed_tail, fence, ""]
        else:
            out += [f"{ctx.failed_phase} did not run (no log captured)", ""]
        # A doctor failure already leads with its own lines.
        if ctx.failed_phase != "doctor" and ctx.doctor_text:
            fence = _fence_for(ctx.doctor_text)
            out += _folded(
                "Setup diagnosis (doctor), last 40 lines", [f"{fence}text", ctx.doctor_text, fence]
            )
            out.append("")
    if ctx.incomplete and not ctx.page:
        out += [
            "> **Run incomplete:** some evidence could not be verified or was lost; "
            "treat the counts as a lower bound.",
            "",
        ]
    if ctx.pinless:
        out += [
            "> **PIN-less run:** empty `pin` input and no job `P11TEST_PIN`; "
            "login-dependent tests skip.",
            "",
        ]
    target = "worker targets" if ctx.worker_mode else f"slot {ctx.slot or '0'}"
    if ctx.shard_index:
        target += f" · shard {_code(ctx.shard_index)}"
    out += [
        f"{_code(_basename(ctx.module))} · {target} · "
        f"tests: {', '.join(_code(one) for one in (ctx.marker, ctx.match) if one) or 'all'}"
        f" · vectors: {ctx.vectors} · pkcs11-check {ctx.tool_version or '?'}",
        "",
    ]
    if ctx.page:
        return fit_summary("\n".join(out[:-1] + _page_lines(ctx)) + "\n")
    out += _count_table({**ctx.counts, **ctx.extra_counts})
    if ctx.counts.get("xfailed"):
        out += ["", _XFAILED_NOTE]
    out += _gate_lines(ctx)
    if ctx.baseline_path:
        out += _change_lines(ctx)
    out += _known_lines(ctx)
    if any(ctx.caught):
        out += ["", "The module crashed or hung: " + " and ".join(_caught_lines(ctx.caught)) + "."]
    if ctx.crash_details:
        out += ["", f"#### Crashed or timed out ({len(ctx.crash_details)})", ""]
        for unit, signal, tests, stderr_lines in ctx.crash_details[:_CRASH_SUMMARY_CAP]:
            shown = [_code(normalize_target(nodeid)) for nodeid in tests[:_FAILING_SUMMARY_CAP]]
            if len(tests) > _FAILING_SUMMARY_CAP:
                shown.append(f"… and {len(tests) - _FAILING_SUMMARY_CAP} more tests")
            row = f"- {_code(normalize_target(unit))} ({signal})"
            out.append(row + (": " + ", ".join(shown) if shown else ""))
            if stderr_lines:
                cut = [line[:_CRASH_LINE_CAP] for line in stderr_lines]
                fence = _fence_for("\n".join(cut))
                out += [f"  {fence}text", *("  " + line for line in cut), f"  {fence}"]
        if len(ctx.crash_details) > _CRASH_SUMMARY_CAP:
            rest = len(ctx.crash_details) - _CRASH_SUMMARY_CAP
            out.append(f"- … and {rest} more, see `results.json` in the report")
    if ctx.findings:
        lines = _finding_lines(ctx.findings, cap=100)
        total = f"All failed tests ({len(ctx.findings)})"
        lines += _starter_lines(ctx)
        folded = ctx.changes is not None or ctx.known is not None
        out += _folded(total, lines) if folded else ["", f"#### {total}", "", *lines]
    elif ctx.failing:
        out += ["", "#### Failed tests", ""]
        for func, count, status in ctx.failing[:_FAILING_SUMMARY_CAP]:
            out.append(f"- {_code(func)} ×{count} ({status})")
        if len(ctx.failing) > _FAILING_SUMMARY_CAP:
            extra = len(ctx.failing) - _FAILING_SUMMARY_CAP
            out.append(f"- … and {extra} more functions")
    out += _profile_lines(ctx)
    if ctx.baseline_path and ctx.baseline_text:
        lines = ctx.baseline_text.splitlines()
        if len(lines) > _EXCERPT_LINES:
            left = len(lines) - _EXCERPT_LINES
            lines[_EXCERPT_LINES:] = [
                f"… {left} more lines, see `baseline-compare.txt` in the report"
            ]
        excerpt = "\n".join(lines)
        fence = _fence_for(excerpt)
        out += _folded("The whole comparison", [f"{fence}text", excerpt, fence])
    if ctx.skip_rows:
        out += _folded(
            "Why tests were skipped, most frequent first",
            ["| tests | reason |", "|---|---|"]
            + [f"| {count} | {escape_cell(reason)} |" for count, _, reason in ctx.skip_rows],
        )
    return fit_summary("\n".join(out) + "\n")


def fit_summary(text: str, cap: int = _SUMMARY_CAP_BYTES) -> str:
    """`text`, or as many of its first lines as fit, with a note and all blocks closed."""
    if len(text.encode("utf-8")) <= cap:
        return text
    note = "The summary was too long for GitHub. The report has the rest."
    # Room for the note and for what closes an open block.
    left = cap - len(note) - 200
    kept: list[str] = []
    fence, folded = "", 0
    for line in text.splitlines():
        size = len(line.encode("utf-8")) + 1
        if size > left:
            break
        left -= size
        kept.append(line)
        mark = re.match(r"\s*(`{4,})", line)
        if mark and not fence:
            fence = mark[1]
        elif mark and mark[1] == fence:
            fence = ""
        if not fence:
            folded += line.startswith("<details>") - line.startswith("</details>")
    kept += [fence] * bool(fence) + ["", "</details>"] * folded + ["", note]
    return "\n".join(kept) + "\n"


# --- CLI -----------------------------------------------------------------------------


def _append(path: str | None, text: str) -> None:
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)


def _annotate(level: str, title: str, message: str) -> None:
    print(f"::{level} title={title}::{escape_annotation(message)}", flush=True)


def _reference_note(env: Mapping[str, str]) -> str:
    """Why a named reference (baseline: branch/release) was or was not compared."""
    note = env.get("P11CA_REFERENCE_NOTE", "")
    if env.get("P11CA_REFERENCE_DOWNLOAD") == "failure":
        return f"reference download failed ({note})"
    return note or "not looked up (the run did not complete)"


def reference_status(
    *,
    spec: str,
    lookup: str,
    mismatch: str,
    baseline: str,
    baseline_exit: str,
    download: str,
) -> str:
    """Final `reference` output value (R1.4): why there is (or is not) a usable reference.

    Empty without a keyword baseline. Otherwise the lookup status (none-*) passes
    through; a found reference is compared, unusable (download failed, comparison
    invalid) or mismatch (another check's report). A keyword baseline with no lookup
    outcome at all means the run failed before the lookup ran.
    """
    if not spec:
        return ""
    if lookup:
        return lookup
    if mismatch:
        return "mismatch"
    if baseline and baseline_exit in ("0", "1"):
        return "compared"
    if baseline or download == "failure":
        return "unusable"
    return "none-error"


def _all_named(results: Path, baseline_path: Path | None, known: Known) -> bool:
    """Whether each failure of this run is a listed one, or failed in the baseline as well."""

    def failed(path: Path) -> set[str]:
        names = failing_nodeids(path.with_name("report.jsonl"), path)
        # results.json names them too, and a committed baseline is often only this file.
        doc = _read_json(path)
        units = doc.get("units") if isinstance(doc, dict) else None
        for unit in units if isinstance(units, list) else []:
            tests = unit.get("tests") if isinstance(unit, dict) else None
            for test in tests if isinstance(tests, list) else []:
                if isinstance(test, dict) and test.get("outcome") in ("failed", "error"):
                    names.append(str(test.get("nodeid")))
        return {normalize_target(name) for name in names}

    if baseline_path is None:
        return False
    return failed(results) <= {*known.expected, *failed(baseline_path)}


def _decide_from_env(env: Mapping[str, str]) -> tuple[int, str]:
    """Policy verdict from env, shared by the policy step and the summary."""
    results = Path(env.get("P11CA_REPORT_DIR") or os.devnull) / "results.json"
    baseline = env.get("P11CA_BASELINE", "")
    spec = env.get("P11CA_BASELINE_SPEC", "")
    mismatch = ""
    if spec and baseline:
        mismatch = reference_mismatch(_baseline_dir(baseline), results.parent) or ""
    if mismatch:
        # A reference from another check is no reference at all: nothing gates.
        baseline = ""
    baseline_path = resolve_results_path(Path(baseline)) if baseline else None
    lost = lost_evidence(results, baseline_path)
    current_version = tool_version_of(results) or env.get("P11CA_TOOL_VERSION", "")
    # A damaged baseline is not excused by its version.
    base_version = (
        tool_version_of(baseline_path)
        if baseline_path is not None and evidence_ok(baseline_path)
        else None
    )
    known = read_known(results, bool(env.get("P11CA_KNOWN_FAILURES")))
    changes = read_changes(results.parent / "baseline-compare.json")
    baseline_exit = comparison_exit(env.get("P11CA_BASELINE_EXIT", "").strip(), changes, baseline)
    listed = 0  # new failures that this change itself lists as known
    if baseline_exit == "1" and known is not None and known.reviewed:
        if (
            changes is not None
            and changes.listed(known.expected)
            and _all_named(results, baseline_path, known)
        ):
            listed = len(changes.failing)
            baseline_exit = "0"
    code, message = decide(
        env.get("P11CA_EXIT_CODE", ""),
        env.get("P11CA_FAIL_ON_FINDINGS", "auto"),
        bool(baseline),
        baseline_exit,
        evidence_ok(results),
        lost,
        crashed=crashed_units(results),
        reference_missing=bool(spec) and not baseline,
        from_reference=bool(spec) and bool(baseline),
        version_mismatch=bool(current_version and base_version and current_version != base_version),
        known=known,
        fail_on_now_passing="--fail-on-now-passing" in env.get("P11CA_ARGS", "").split(),
    )
    counts = load_counts(results)[0]
    if message == "clean" and 0 < counts["total"] == counts["skipped"]:
        message = f"nothing was tested: all {counts['total']} tests were skipped"
    if listed and message == "no regressions vs baseline":
        message = f"{listed} newly failing, all in the list of known failures"
    if message == "regressions vs baseline":
        parts = changes.counts() if changes else []
        message += ": " + ", ".join(parts) if parts else ""
    if spec and not baseline and code == 0:
        message += f" ({mismatch or _reference_note(env)})"
    if code == 0 and baseline_path is not None and not lost and load_counts(results)[1]:
        message += " (run incomplete, as in the baseline)"
    return code, message


def _read_text(path: Path) -> str:
    try:
        return strip_ansi(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""


def _write_starter_file(
    report_dir: Path, found: list[findings.Finding], known: Known | None
) -> tuple[str, int]:
    """Write the failures that are not listed yet as a `known-failures` file.

    Returns its name, or "" without one, and how many of them no such file can name.
    """
    listed = set(known.expected) if known else set()
    fresh = [one for one in found if one.nodeid not in listed]
    text, left = findings.known_failures_toml(fresh, "not reviewed yet")
    if len(left) == len(fresh):
        return "", len(left)
    try:
        (report_dir / "known-failures.toml").write_text(text, encoding="utf-8")
    except OSError:
        return "", len(left)
    return "known-failures.toml", len(left)


def _summarize(env: Mapping[str, str]) -> int:
    # No report dir means prepare failed. Read nothing (never the cwd): every path under
    # os.devnull fails to open with OSError, which the readers treat as "absent".
    report_dir = Path(env.get("P11CA_REPORT_DIR") or os.devnull)
    results = report_dir / "results.json"
    counts, incomplete = load_counts(results)
    exit_code = env.get("P11CA_EXIT_CODE", "").strip()
    result = result_from_exit(exit_code)
    if not evidence_ok(results):
        result = "error"  # an exit code without evidence is not a pass
    # Shown testcases-relative: the installed venv path would crowd out the test name.
    failing = list(dict.fromkeys(
        normalize_target(n) for n in failing_nodeids(report_dir / "report.jsonl", results)
    ))
    groups = failing_groups(report_dir / "report.jsonl", results, limit=None)
    known = read_known(results, bool(env.get("P11CA_KNOWN_FAILURES")))
    skip_rows = read_quality(report_dir / "quality.json")
    found = findings.read_findings(_iter_records(report_dir / "report.jsonl"), normalize_target)
    baseline = env.get("P11CA_BASELINE", "")
    changes = read_changes(report_dir / "baseline-compare.json") if baseline else None
    baseline_exit = comparison_exit(env.get("P11CA_BASELINE_EXIT", "").strip(), changes, baseline)
    baseline_spec = env.get("P11CA_BASELINE_SPEC", "")
    mismatch = ""
    if baseline_spec and baseline:
        mismatch = reference_mismatch(_baseline_dir(baseline), report_dir) or ""
    reference = reference_status(
        spec=baseline_spec,
        lookup=env.get("P11CA_REFERENCE_STATUS", ""),
        mismatch=mismatch,
        baseline=baseline,
        baseline_exit=baseline_exit,
        download=env.get("P11CA_REFERENCE_DOWNLOAD", ""),
    )
    if mismatch:
        # A reference from another check is no reference at all: nothing was compared.
        baseline, baseline_exit, changes = "", "", None
    crash_details = crashed_unit_details(results)
    crash_rows = crash_detail_rows(results)
    crash_reason = non_gating_crash_reason(
        env.get("P11CA_FAIL_ON_FINDINGS", "auto"),
        bool(baseline_spec) and not baseline,
    )
    caught = caught_crashes(results)
    crash_banner = ""
    if crash_reason and crash_details:
        crash_banner = (
            f"⚠ {len(crash_details)} crashed/timed-out units — not gating because {crash_reason}"
        )
    elif crash_reason and any(caught):
        crash_banner = f"⚠ {sum(caught)} crashes or timeouts — not gating because {crash_reason}"
    regressions = {"1": "true", "0": "false"}.get(baseline_exit, "") if baseline else ""
    requested = env.get("P11CA_FETCH_DATA", "").replace(",", " ").split()
    vectors = env.get("P11CA_VECTORS") or "none"
    try:
        baseline_text = (report_dir / "baseline-compare.txt").read_text(
            encoding="utf-8", errors="replace"
        )
    except OSError:
        baseline_text = ""
    profile_exit = env.get("P11CA_PROFILE_EXIT", "").strip()
    if profile_exit and not (report_dir / "profile.txt").exists():
        _annotate("warning", "pkcs11-check profile", _profile_missing(profile_exit))
    failed = failed_phase(env)
    failed_tail = log_tail(_logs_dir(env) / _PHASE_LOGS[failed]) if failed else ""
    starter_file, unlistable = _write_starter_file(report_dir, found, known)
    ctx = SummaryContext(
        result=result,
        exit_code=exit_code,
        counts=counts,
        incomplete=incomplete,
        module=env.get("P11CA_MODULE", ""),
        slot=env.get("P11CA_SLOT", ""),
        marker=env.get("P11CA_MARKER", ""),
        match=env.get("P11CA_MATCH", ""),
        tool_version=tool_version_of(results) or env.get("P11CA_TOOL_VERSION", ""),
        failing=groups,
        skip_rows=skip_rows,
        doctor_failed=env.get("P11CA_DOCTOR_OUTCOME") == "failure",
        doctor_text=doctor_tail(report_dir / "doctor.txt"),
        baseline_path=baseline,
        baseline_exit=baseline_exit,
        baseline_text=baseline_text,
        baseline_version=tool_version_of(resolve_results_path(Path(baseline)))
        if baseline
        else None,
        vectors=vectors,
        missing_vectors=missing_vectors(results, requested) if requested else [],
        extra_counts=extra_counts(results),
        baseline_spec=baseline_spec,
        reference_note=(mismatch or _reference_note(env)) if baseline_spec else "",
        verdict=_decide_from_env(env),
        failed_phase=failed or "",
        failed_tail=failed_tail,
        call_number=env.get("P11CA_CALL", ""),
        call_name=env.get("P11CA_ARTIFACT_NAME", ""),
        worker_mode=bool(env.get("P11CA_WORKER_CONFIG")),
        shard_index=env.get("P11CA_SHARD_INDEX", ""),
        pinless=not env.get("P11CA_WORKER_CONFIG")
        and env.get("P11CA_PIN_SET") != "true"
        and env.get("P11CA_JOB_PIN_SET") != "true",
        crash_banner=crash_banner,
        crash_details=crash_rows,
        caught=caught,
        findings=found,
        changes=changes,
        known=known,
        starter_file=starter_file,
        unlistable=unlistable,
        profile_text=_read_text(report_dir / "profile.txt"),
        profile_differences=""
        if mismatch
        else _read_text(report_dir / "profile-differences.txt"),
        profile_exit=profile_exit,
        page=_read_text(report_dir / "page.md"),
        since=env.get("P11CA_SINCE", ""),
        since_note=env.get("P11CA_SINCE_NOTE", ""),
    )

    # The rollup sub-action reads this (R3.7): the policy verdict plus the
    # reference status, written before the upload step runs. No report dir
    # (prepare failed) means nothing is uploaded either, so skip quietly.
    try:
        (report_dir / "verdict.json").write_text(
            json.dumps(
                {
                    "code": ctx.verdict[0],
                    "message": ctx.verdict[1],
                    "reference": reference,
                }
            )
            + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass

    lines = [f"{key}={value}" for key, value in counts.items()]
    lines += [
        f"result={result}",
        f"incomplete={'true' if incomplete else 'false'}",
        f"regressions={regressions}",
        f"vectors={vectors}",
        f"reference={reference}",
        f"unknown-failures={known.unlisted if known and known.reviewed else ''}",
    ]
    _append(env.get("GITHUB_OUTPUT"), "\n".join(lines) + "\n")

    if failed:
        _annotate("error", f"pkcs11-check {failed}", failure_cause(failed, failed_tail)[:1000])
    level = "notice" if result == "pass" else "warning"
    _annotate(
        level,
        "pkcs11-check results",
        f"result={result} exit={exit_code or 'n/a'} "
        + " ".join(f"{k}={v}" for k, v in counts.items()),
    )
    if ctx.changes and ctx.changes.failing:
        by_name = {one.nodeid: one for one in found}
        fresh = [by_name.get(n) or findings.Finding(n) for n in ctx.changes.failing]
        groups = findings.group(fresh, _function_of)
        shown = "\n".join(
            f"{g.text or 'failed'} [{g.nodeids[0]}]" for g in groups[:_FAILING_ANNOTATION_CAP]
        )
        _annotate("warning", f"pkcs11-check: {len(fresh)} newly failing tests", shown)
    elif failing:
        shown = "; ".join(n[:160] for n in failing[:_FAILING_ANNOTATION_CAP])
        extra = len(failing) - _FAILING_ANNOTATION_CAP
        suffix = f" (+{extra} more)" if extra > 0 else ""
        _annotate("warning", "pkcs11-check failing tests", shown + suffix)
    if incomplete:
        _annotate("warning", "pkcs11-check incomplete run", "some evidence was lost or unverified")
    if crash_banner:
        # One annotation, because GitHub shows at most 10 warnings of a step.
        rows = [f"{normalize_target(target)} ({signal})" for target, signal in crash_details]
        shown = rows[:_FAILING_ANNOTATION_CAP]
        if len(rows) > len(shown):
            shown.append(f"and {len(rows) - len(shown)} more")
        _annotate(
            "warning", "pkcs11-check crashed units", "\n".join(shown + _caught_lines(caught))
        )
    if reference == "none-no-permission":
        # A lookup problem, never a run failure: the step still passes (exit 0).
        _annotate(
            "error", "pkcs11-check reference", ctx.reference_note or "token lacks actions: read"
        )
    if ctx.baseline_spec and env.get("P11CA_REFERENCE_DOWNLOAD") == "failure":
        _annotate("warning", "pkcs11-check reference", ctx.reference_note)
    if mismatch:
        _annotate("warning", "pkcs11-check reference", mismatch)
    if ctx.baseline_spec and baseline and baseline_exit not in ("0", "1", ""):
        _annotate(
            "warning",
            "pkcs11-check reference",
            f"reference report could not be compared, not gating ({ctx.reference_note})",
        )
    if ctx.missing_vectors:
        _annotate(
            "warning",
            "pkcs11-check vectors",
            "requested but not visible to the run: " + ", ".join(ctx.missing_vectors),
        )
    _append(env.get("GITHUB_STEP_SUMMARY"), build_summary(ctx))
    return 0


def _policy(env: Mapping[str, str]) -> int:
    url = env.get("P11CA_ARTIFACT_URL", "")
    if url:
        _append(env.get("GITHUB_STEP_SUMMARY"), f"\nReport artifact: {url}\n")
    code, message = _decide_from_env(env)
    if code:
        print(f"::error::{escape_annotation(message)}", flush=True)
    else:
        print(f"pkcs11-check: {message}", flush=True)
    return code


def _baseline_check(path_arg: str, role: str = "baseline") -> int:
    path = resolve_results_path(Path(path_arg))
    if baseline_shape_ok(path):
        return 0
    problem = "not found" if not path.exists() else "is not a pkcs11-check results.json"
    print(f"::error::{escape_annotation(f'{role} {path}: {problem}')}")
    return 2


def _truncate_bytes(text: str, cap: int) -> tuple[str, int, int]:
    """(display text, total bytes, shown bytes), keeping the start of `text`.

    The byte cap (not a line cap) bounds the summary even for very long
    lines. Decoding with errors="ignore" only drops the trailing incomplete
    sequence: the source was a valid str, so all earlier bytes decode.
    """
    raw = text.encode("utf-8")
    total = len(raw)
    if total <= cap:
        return text, total, total
    shown_text = raw[:cap].decode("utf-8", errors="ignore").rstrip("\n")
    return shown_text, total, len(shown_text.encode("utf-8"))


def _compare_summary(env: Mapping[str, str]) -> int:
    """Outputs, summary section and one annotation for the compare sub-action."""
    compared = Path(env.get("P11CA_COMPARE_FILE") or os.devnull)
    changes = read_changes(compared.with_suffix(".json"))
    baseline, current = env.get("P11CA_BASELINE", ""), env.get("P11CA_CURRENT", "")
    code = comparison_exit(env.get("P11CA_COMPARE_EXIT", "").strip(), changes, baseline)
    fail_on_regressions = env.get("P11CA_FAIL_ON_REGRESSIONS", "false") == "true"
    try:
        text = compared.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    regressions = {"1": "true", "0": "false"}.get(code, "")
    _append(env.get("GITHUB_OUTPUT"), f"regressions={regressions}\nexit-code={code}\n")

    verdict = {"0": "no regressions", "1": "regressions found"}.get(code, "comparison invalid")
    results = [line for line in text.splitlines() if line.startswith("RESULT:")]
    body = (
        f"## pkcs11-check compare: {verdict}\n\n"
        f"Baseline {_code(baseline)} vs current {_code(current)} (exit {code or 'n/a'})\n\n"
    )
    if results:
        body += f"{results[-1]}\n\n"
    if changes is not None and changes.vanished:
        lost = len(changes.vanished)
        body += f"{_tests(lost)} that passed in the baseline {'has' if lost == 1 else 'have'} "
        body += "no result now, although both runs used the same pkcs11-check version.\n\n"
    display, total, shown = _truncate_bytes(
        text.rstrip("\n"), _COMPARE_DETAILS_CAP_BYTES
    )
    body += (
        "<details><summary>Full comparison output</summary>\n\n"
        f"````text\n{display}\n````\n\n"
    )
    if total > _COMPARE_DETAILS_CAP_BYTES:
        body += (
            f"… truncated ({total} bytes total, showing first {shown}); "
            "full output in the Compare step log\n\n"
        )
    body += "</details>\n"
    _append(env.get("GITHUB_STEP_SUMMARY"), body)
    title = "pkcs11-check compare"
    message = f"{verdict}: {baseline} -> {current}"
    if code == "0":
        _annotate("notice", title, message)
        return 0
    if code == "1" and not fail_on_regressions:
        _annotate("warning", title, message + " (report-only: fail-on-regressions is false)")
        return 0
    print(f"::error title={title}::{escape_annotation(message)}", flush=True)
    return 1


def main(argv: list[str] | None = None) -> int:
    # A Windows console code page must never turn a non-ASCII nodeid into a crash.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:] if argv is None else argv
    command = args[0] if args else ""
    if command == "summarize":
        return _summarize(os.environ)
    if command == "policy":
        return _policy(os.environ)
    if command == "baseline-check" and len(args) in (2, 3):
        return _baseline_check(*args[1:])
    if command == "compare-summary":
        return _compare_summary(os.environ)
    print(
        "usage: report.py summarize | policy | baseline-check PATH | compare-summary",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
