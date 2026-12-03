"""pkcs11-check-action reporting: outputs, job summary, annotations, failure policy.

Stdlib only; runs under the setup-python interpreter. Every input arrives via
environment variables (P11CA_*), never via text pasted into a shell script.
Reading is shape-tolerant: a surprise in an artifact degrades to a missing
section, never to a failed step.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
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


def result_from_exit(exit_code: str) -> str:
    """Map the tool's exit code to pass / findings / error."""
    return {"0": "pass", "1": "findings"}.get(exit_code.strip(), "error")


def _iter_records(report_jsonl: Path) -> Iterator[dict]:
    """Stream report.jsonl records; skip lines that are not JSON objects."""
    try:
        with report_jsonl.open(encoding="utf-8") as fh:
            for line in fh:
                try:
                    record = json.loads(line)
                except ValueError:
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
