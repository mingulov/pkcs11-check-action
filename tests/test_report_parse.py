"""report.py parsing core: counts, verdict, failing tests, escaping, quality."""

from __future__ import annotations

import json

import report
from conftest import FIXTURES, make_test_report

APT = FIXTURES / "apt-smoke"


def test_load_counts_real_fixture():
    counts, incomplete = report.load_counts(APT / "results.json")
    assert counts["passed"] == 122
    assert counts["skipped"] == 11
    assert counts["total"] == 133
    assert counts["xpassed"] == 0
    assert counts["error"] == 0
    assert incomplete is False
    assert list(counts) == list(report.COUNT_KEYS)


def test_load_counts_missing_file(tmp_path):
    counts, incomplete = report.load_counts(tmp_path / "results.json")
    assert counts == {key: 0 for key in report.COUNT_KEYS}
    assert incomplete is False


def test_load_counts_invalid_json(tmp_path):
    path = tmp_path / "results.json"
    path.write_text('{"summary": {', encoding="utf-8")
    counts, incomplete = report.load_counts(path)
    assert counts == {key: 0 for key in report.COUNT_KEYS}
    assert incomplete is False


def test_load_counts_non_int_values_become_zero(write_run, tmp_path):
    write_run(tmp_path, summary={"passed": "7", "failed": 2, "total": True})
    counts, _ = report.load_counts(tmp_path / "results.json")
    assert counts["passed"] == 0
    assert counts["failed"] == 2
    assert counts["total"] == 0


def test_load_counts_summary_incomplete(write_run, tmp_path):
    write_run(tmp_path, summary={"total": 3, "incomplete": True})
    _, incomplete = report.load_counts(tmp_path / "results.json")
    assert incomplete is True


def test_load_counts_unverified_unit(write_run, tmp_path):
    write_run(
        tmp_path,
        summary={"total": 3, "incomplete": False},
        units=[{"target": "a.py", "status": "passed", "completion_verified": False}],
    )
    _, incomplete = report.load_counts(tmp_path / "results.json")
    assert incomplete is True


def test_result_from_exit():
    assert report.result_from_exit("0") == "pass"
    assert report.result_from_exit("1") == "findings"
    assert report.result_from_exit("2") == "error"
    assert report.result_from_exit("3") == "error"
    assert report.result_from_exit("") == "error"


def test_failing_nodeids_dedup_and_filter(write_run, tmp_path):
    write_run(
        tmp_path,
        units=[
            {"target": "e.py", "status": "crashed"},
            {"target": "f.py", "status": "passed"},
        ],
        records=[
            make_test_report("a::x", "failed", when="setup"),
            make_test_report("a::x", "failed"),
            make_test_report("b::y", "failed"),
            {"$report_type": "CollectReport", "nodeid": "c", "outcome": "failed"},
            make_test_report("d::z", "passed"),
        ],
    )
    got = report.failing_nodeids(tmp_path / "report.jsonl", tmp_path / "results.json")
    assert got == ["a::x", "b::y", "e.py [crashed]"]


def test_failing_nodeids_unit_statuses(write_run, tmp_path):
    write_run(
        tmp_path,
        units=[
            {"target": "t.py", "status": "timeout"},
            {"target": "l.py", "status": "crash_limited"},
            {"target": "s.py", "status": "escalated"},
        ],
    )
    got = report.failing_nodeids(tmp_path / "report.jsonl", tmp_path / "results.json")
    assert got == ["t.py [timeout]", "l.py [crash_limited]"]


def test_failing_nodeids_truncated_last_line(write_run, tmp_path):
    write_run(
        tmp_path,
        records=[make_test_report("a::x", "failed"), '{"$report_type": "TestReport", "nodeid": "b'],
    )
    got = report.failing_nodeids(tmp_path / "report.jsonl", tmp_path / "results.json")
    assert got == ["a::x"]


def test_failing_nodeids_missing_files(tmp_path):
    assert report.failing_nodeids(tmp_path / "report.jsonl", tmp_path / "results.json") == []


def test_escape_annotation():
    assert report.escape_annotation("50% a\r\nb") == "50%25 a%0D%0Ab"


def test_escape_cell():
    assert report.escape_cell("a|b\nc") == "a\\|b c"


def test_read_quality_real_fixture():
    rows, warnings = report.read_quality(APT / "quality.json")
    assert isinstance(rows, list) and isinstance(warnings, list)
    assert len(rows) <= 5
    for row in rows:
        assert len(row) == 3
        assert isinstance(row[0], int)


def test_read_quality_caps_and_truncates(tmp_path):
    path = tmp_path / "quality.json"
    buckets = [{"count": i, "category": "c", "reason": "r" * 500} for i in range(9)]
    path.write_text(
        json.dumps({"framework_skip_candidates": buckets,
                    "data_quality_warnings": ["w" * 900] * 12}),
        encoding="utf-8",
    )
    rows, warnings = report.read_quality(path)
    assert len(rows) == 5
    assert rows[0] == (0, "c", "r" * 120)
    assert len(warnings) == 10
    assert warnings[0] == "w" * 200


def test_read_quality_garbage(tmp_path):
    path = tmp_path / "quality.json"
    path.write_text("[1, 2]", encoding="utf-8")
    assert report.read_quality(path) == ([], [])
