"""report.py failure policy and baseline helpers."""

from __future__ import annotations

import json

import pytest

import report
from conftest import FIXTURES

T, F = True, False


@pytest.mark.parametrize(
    ("exit_code", "fail_on_findings", "baseline_set", "baseline_exit", "incomplete", "want"),
    [
        # did not run / harness and usage errors
        ("", T, F, "", F, 1),
        ("2", T, F, "", F, 2),
        ("3", F, F, "", F, 3),
        ("7", T, F, "", F, 2),
        # invalid baseline comparison is a misconfiguration
        ("0", T, T, "2", F, 2),
        ("1", T, T, "", F, 2),
        # incomplete fails only when gating
        ("1", T, T, "0", T, 1),
        ("1", F, T, "0", T, 1),
        ("1", F, F, "", T, 0),
        ("1", T, F, "", T, 1),
        # baseline gating: only regressions count
        ("1", T, T, "1", F, 1),
        ("1", F, T, "1", F, 0),
        ("0", T, T, "0", F, 0),
        ("1", T, T, "0", F, 0),
        ("0", T, T, "1", F, 1),
        # plain findings gate
        ("1", T, F, "", F, 1),
        ("1", F, F, "", F, 0),
        ("0", T, F, "", F, 0),
    ],
)
def test_decide(exit_code, fail_on_findings, baseline_set, baseline_exit, incomplete, want):
    code, message = report.decide(
        exit_code, fail_on_findings, baseline_set, baseline_exit, incomplete
    )
    assert code == want
    assert message


def test_baseline_shape_ok(tmp_path):
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"summary": {}, "units": []}), encoding="utf-8")
    assert report.baseline_shape_ok(good) is True
    for name, content in [("obj.json", '{"x": 1}'), ("list.json", "[]"), ("bad.json", "{")]:
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
        assert report.baseline_shape_ok(path) is False, name
    assert report.baseline_shape_ok(tmp_path / "missing.json") is False


def test_resolve_results_path_dir(tmp_path):
    assert report.resolve_results_path(tmp_path) == tmp_path / "results.json"
    file_path = tmp_path / "x.json"
    file_path.write_text("{}", encoding="utf-8")
    assert report.resolve_results_path(file_path) == file_path


def test_tool_version_of_real_fixture(tmp_path):
    assert report.tool_version_of(FIXTURES / "apt-smoke" / "results.json") == "0.3.2"
    assert report.tool_version_of(tmp_path / "missing.json") is None


def test_missing_vectors(write_run, tmp_path):
    write_run(
        tmp_path,
        provenance={
            "test_data": [
                {"name": "cctv", "present": False},
                {"name": "wycheproof", "present": True},
                {"name": "acvp", "present": False},
            ]
        },
    )
    got = report.missing_vectors(tmp_path / "results.json", ["cctv", "wycheproof"])
    assert got == ["cctv"]


def test_missing_vectors_no_provenance(write_run, tmp_path):
    write_run(tmp_path)
    assert report.missing_vectors(tmp_path / "results.json", ["cctv"]) == []
