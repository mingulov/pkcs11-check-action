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


def read_quality(quality_path: Path) -> tuple[list[tuple[int, str, str]], list[str]]:
    """Top skip reasons (count, category, reason) and data-quality warnings."""
    doc = _read_json(quality_path)
    if not isinstance(doc, dict):
        return [], []
    rows: list[tuple[int, str, str]] = []
    buckets = doc.get("framework_skip_candidates")
    if isinstance(buckets, list):
        for bucket in buckets:
            if len(rows) == 5:
                break
            if not isinstance(bucket, dict):
                continue
            count = bucket.get("count", 0)
            if not isinstance(count, int) or isinstance(count, bool):
                count = 0
            rows.append(
                (count, str(bucket.get("category", "?")), str(bucket.get("reason", "?"))[:120])
            )
    warnings_raw = doc.get("data_quality_warnings")
    warnings = (
        [str(item)[:200] for item in warnings_raw[:10]] if isinstance(warnings_raw, list) else []
    )
    return rows, warnings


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


def crashed_units(results_path: Path) -> bool:
    """True when some unit crashed, timed out or hit the crash limit."""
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
                stderr_lines = cleaned.splitlines()[-_CRASH_STDERR_LINES:]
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
    return version if isinstance(version, str) else None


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


def _identity_config(identity_file: Path) -> str | None:
    """The `config=` line of an identity.txt, or None when absent or unreadable."""
    try:
        text = identity_file.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    for line in text.splitlines():
        if line.startswith("config="):
            return line[len("config="):]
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
    current = _identity_config(report_dir / "identity.txt")
    baseline = _identity_config(baseline_dir / "identity.txt")
    if current is None or baseline is None or current == baseline:
        return None
    return (
        "the reference report is from a different check "
        "(same artifact-name, different matrix leg or inputs)"
    )


# --- failure policy ------------------------------------------------------------------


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
) -> tuple[int, str]:
    """Final step verdict: (process exit code, message). See the design's policy table.

    fail_on_findings is "true", "false" or "auto" (True and False still work): "auto"
    gates like "true" with a baseline, while without one only crashes, timeouts and lost
    evidence fail. crashed: some unit ended "crashed", "timeout" or "crash_limited".
    evidence_ok: results.json is a readable results document. lost: see lost_evidence().
    reference_missing: `baseline` named a reference (branch/release) that was not available;
    nothing about findings gates then. version_mismatch: baseline and run used different
    pkcs11-check versions; the comparison is reported but never gates.
    from_reference: the baseline is a report the action found by itself; if it cannot be
    compared (its run failed early, the tool changed format) that does not gate either.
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
            "(does `args` override --output or --output-file?)"
        )
    if reference_missing:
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
    if code == "1":
        if mode == "auto":
            return 0, "findings, not gating without a baseline (fail-on-findings: auto)"
        if mode == "true":
            return 1, "findings (fail-on-findings is true)"
        return 0, "findings (fail-on-findings is false)"
    return 0, "clean"


# --- job summary ---------------------------------------------------------------------

_FAILING_SUMMARY_CAP = 20
_FAILING_ANNOTATION_CAP = 10
_EXCERPT_LINES = 60
_COMPARE_DETAILS_CAP_BYTES = 512 * 1024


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
    warnings: list[str]
    doctor_failed: bool
    doctor_text: str
    baseline_path: str
    baseline_exit: str
    baseline_text: str
    baseline_version: str | None
    vectors: str
    missing_vectors: list[str]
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


def build_summary(ctx: SummaryContext) -> str:
    """Markdown for $GITHUB_STEP_SUMMARY."""
    status = "PASS" if ctx.verdict[0] == 0 else "FAIL"
    if ctx.verdict[1]:
        out = [f"### pkcs11-check: {status} — {ctx.verdict[1]}", ""]
    else:
        out = [f"### pkcs11-check: {status}", ""]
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
        # R1.2: the doctor tail renders "when doctor ran". A doctor failure
        # already leads with its 20-line failed block, so the collapsed
        # details show only beside a NON-doctor failed phase.
        if ctx.failed_phase != "doctor" and ctx.doctor_text:
            out += [
                "",
                "### Setup diagnosis (doctor)",
                "",
                "<details><summary>doctor output (last 40 lines)</summary>",
                "",
                "````text",
                ctx.doctor_text,
                "````",
                "",
                "</details>",
            ]
    if ctx.incomplete:
        out += [
            "> **Run incomplete:** some evidence could not be verified or was lost; "
            "treat the counts as a lower bound.",
            "",
        ]
    call_no = ctx.call_number or "?"
    name = (ctx.call_name or _basename(ctx.module)).replace("\r", " ").replace("\n", " ")
    out += [f"#### pkcs11-check call {call_no}: {name}", ""]
    if ctx.pinless:
        out += [
            "> **PIN-less run:** empty `pin` input and no job `P11TEST_PIN`; "
            "login-dependent tests skip.",
            "",
        ]
    out += [f"## pkcs11-check: {ctx.result} (exit {ctx.exit_code or 'n/a'})", ""]
    marker = ctx.marker or "(full collection)"
    target = "worker targets" if ctx.worker_mode else f"slot {ctx.slot or '0'}"
    if ctx.shard_index:
        target += f" · shard {_code(ctx.shard_index)}"
    out += [
        f"{_code(_basename(ctx.module))} · {target} · marker {_code(marker)}"
        f" · pkcs11-check {ctx.tool_version or '?'} · vectors: {ctx.vectors}",
        "",
        "| outcome | count |",
        "|---|---|",
    ]
    out += [f"| {key} | {value} |" for key, value in ctx.counts.items()]
    out += [f"| {escape_cell(key)} | {value} |" for key, value in ctx.extra_counts.items()]
    if ctx.failing:
        out += ["", "### Failing tests", ""]
        for func, count, status in ctx.failing[:_FAILING_SUMMARY_CAP]:
            out.append(f"- {_code(func)} ×{count} ({status})")
        if len(ctx.failing) > _FAILING_SUMMARY_CAP:
            extra = len(ctx.failing) - _FAILING_SUMMARY_CAP
            out.append(f"- … and {extra} more functions")
    if ctx.skip_rows:
        out += ["", "### Top skip reasons", "", "| count | category | reason |", "|---|---|---|"]
        out += [
            f"| {count} | {escape_cell(category)} | {escape_cell(reason)} |"
            for count, category, reason in ctx.skip_rows
        ]
    if ctx.warnings:
        out += ["", "### Data-quality warnings", ""]
        out += [f"- {escape_cell(w)}" for w in ctx.warnings]
    if ctx.missing_vectors:
        out += [
            "",
            "**Vectors requested but not visible to the run:** "
            + ", ".join(ctx.missing_vectors),
        ]
    if ctx.baseline_spec and not ctx.baseline_path:
        note = ctx.reference_note or "no reference"
        out += ["", "### Baseline comparison", "",
                f"{_code(ctx.baseline_spec)}: comparison not run: {note}"]
    if ctx.baseline_path:
        verdict = {"0": "no regressions", "1": "regressions found", "": "comparison not run"}.get(
            ctx.baseline_exit, "comparison invalid"
        )
        label = _code(ctx.baseline_path)
        if ctx.baseline_spec:
            label = f"{_code(ctx.baseline_spec)} → {ctx.reference_note}"
        out += ["", "### Baseline comparison", "", f"{label}: {verdict}"]
        if ctx.baseline_version and ctx.tool_version and ctx.baseline_version != ctx.tool_version:
            out += [
                "",
                f"> Baseline was produced by pkcs11-check {ctx.baseline_version}, this run used "
                f"{ctx.tool_version}: counts can change for reasons other than the provider, "
                "so regressions do not gate. Pin `pkcs11-check-version` to compare like with like.",
            ]
        if ctx.baseline_text:
            excerpt = "\n".join(ctx.baseline_text.splitlines()[:_EXCERPT_LINES])
            out += ["", "````text", excerpt, "````"]
    if ctx.crash_details:
        out += [
            "",
            f"<details><summary>Crashed/timed-out units ({len(ctx.crash_details)})</summary>",
            "",
        ]
        for target, signal, tests, stderr_lines in ctx.crash_details:
            shown = [_code(normalize_target(nodeid)) for nodeid in tests[:_FAILING_SUMMARY_CAP]]
            if len(tests) > _FAILING_SUMMARY_CAP:
                shown.append(f"… and {len(tests) - _FAILING_SUMMARY_CAP} more tests")
            row = f"- {_code(normalize_target(target))} ({signal})"
            if shown:
                row += ": " + ", ".join(shown)
            out.append(row)
            if stderr_lines:
                excerpt = "\n".join(stderr_lines)
                fence = _fence_for(excerpt)
                out += [f"{fence}text", excerpt, fence]
        out += ["", "Full output: see the test step log.", "", "</details>"]
    return "\n".join(out) + "\n"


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
    base_version = tool_version_of(baseline_path) if baseline_path is not None else None
    code, message = decide(
        env.get("P11CA_EXIT_CODE", ""),
        env.get("P11CA_FAIL_ON_FINDINGS", "auto"),
        bool(baseline),
        env.get("P11CA_BASELINE_EXIT", "").strip(),
        baseline_shape_ok(results),
        lost,
        crashed=crashed_units(results),
        reference_missing=bool(spec) and not baseline,
        from_reference=bool(spec) and bool(baseline),
        version_mismatch=bool(current_version and base_version and current_version != base_version),
    )
    if spec and not baseline and code == 0:
        message += f" ({mismatch or _reference_note(env)})"
    if code == 0 and baseline_path is not None and not lost and load_counts(results)[1]:
        message += " (run incomplete, as in the baseline)"
    return code, message


def _summarize(env: Mapping[str, str]) -> int:
    # No report dir means prepare failed. Read nothing (never the cwd): every path under
    # os.devnull fails to open with OSError, which the readers treat as "absent".
    report_dir = Path(env.get("P11CA_REPORT_DIR") or os.devnull)
    results = report_dir / "results.json"
    counts, incomplete = load_counts(results)
    exit_code = env.get("P11CA_EXIT_CODE", "").strip()
    result = result_from_exit(exit_code)
    if not baseline_shape_ok(results):
        result = "error"  # an exit code without evidence is not a pass
    # Shown testcases-relative: the installed venv path would crowd out the test name.
    failing = list(dict.fromkeys(
        normalize_target(n) for n in failing_nodeids(report_dir / "report.jsonl", results)
    ))
    groups = failing_groups(report_dir / "report.jsonl", results, limit=None)
    skip_rows, warnings = read_quality(report_dir / "quality.json")
    baseline = env.get("P11CA_BASELINE", "")
    baseline_exit = env.get("P11CA_BASELINE_EXIT", "").strip()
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
        baseline, baseline_exit = "", ""
    crash_details = crashed_unit_details(results)
    crash_rows = crash_detail_rows(results)
    crash_reason = non_gating_crash_reason(
        env.get("P11CA_FAIL_ON_FINDINGS", "auto"),
        bool(baseline_spec) and not baseline,
    )
    crash_banner = (
        f"⚠ {len(crash_details)} crashed/timed-out units — "
        f"not gating because {crash_reason}"
        if crash_details and crash_reason
        else ""
    )
    regressions = {"1": "true", "0": "false"}.get(baseline_exit, "") if baseline else ""
    requested = env.get("P11CA_FETCH_DATA", "").replace(",", " ").split()
    vectors = env.get("P11CA_VECTORS") or "none"
    try:
        baseline_text = (report_dir / "baseline-compare.txt").read_text(
            encoding="utf-8", errors="replace"
        )
    except OSError:
        baseline_text = ""
    failed = failed_phase(env)
    failed_tail = log_tail(_logs_dir(env) / _PHASE_LOGS[failed]) if failed else ""
    ctx = SummaryContext(
        result=result,
        exit_code=exit_code,
        counts=counts,
        incomplete=incomplete,
        module=env.get("P11CA_MODULE", ""),
        slot=env.get("P11CA_SLOT", ""),
        marker=env.get("P11CA_MARKER", ""),
        tool_version=env.get("P11CA_TOOL_VERSION") or tool_version_of(results) or "",
        failing=groups,
        skip_rows=skip_rows,
        warnings=warnings,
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
    if failing:
        shown = "; ".join(n[:160] for n in failing[:_FAILING_ANNOTATION_CAP])
        extra = len(failing) - _FAILING_ANNOTATION_CAP
        suffix = f" (+{extra} more)" if extra > 0 else ""
        _annotate("warning", "pkcs11-check failing tests", shown + suffix)
    if incomplete:
        _annotate("warning", "pkcs11-check incomplete run", "some evidence was lost or unverified")
    if crash_details and crash_reason:
        for target, signal in crash_details:
            _annotate(
                "warning", "pkcs11-check crashed units",
                f"{normalize_target(target)} ({signal})",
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
    code = env.get("P11CA_COMPARE_EXIT", "").strip()
    fail_on_regressions = env.get("P11CA_FAIL_ON_REGRESSIONS", "false") == "true"
    baseline, current = env.get("P11CA_BASELINE", ""), env.get("P11CA_CURRENT", "")
    try:
        text = Path(env.get("P11CA_COMPARE_FILE") or os.devnull).read_text(
            encoding="utf-8", errors="replace"
        )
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
