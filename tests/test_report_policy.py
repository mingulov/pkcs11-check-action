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
        # lost evidence (with a baseline: new vs the baseline) fails only with fail-on-findings
        ("1", T, T, "0", T, 1),
        ("1", F, T, "0", T, 0),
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
        exit_code, fail_on_findings, baseline_set, baseline_exit, True, incomplete
    )
    assert code == want
    assert message


@pytest.mark.parametrize(("exit_code", "fail_on_findings", "baseline_set"),
                         [("0", T, F), ("1", F, F), ("0", F, T)])
def test_decide_exit_without_evidence_fails(exit_code, fail_on_findings, baseline_set):
    # Exit 0/1 with no readable results.json (e.g. `args` overrode --output) is no evidence.
    code, message = report.decide(exit_code, fail_on_findings, baseline_set, "0", False, False)
    assert code == 2
    assert "results.json" in message


def test_decide_reference_missing_does_not_gate():
    for lost in (False, True):
        code, message = report.decide("1", T, F, "", True, lost, reference_missing=True)
        assert code == 0
        assert "no reference" in message
    assert report.decide("2", T, F, "", True, False, reference_missing=True)[0] == 2
    assert report.decide("0", T, F, "", False, False, reference_missing=True)[0] == 2


def test_decide_tool_version_mismatch_does_not_gate():
    code, message = report.decide("1", T, T, "1", True, False, version_mismatch=True)
    assert code == 0
    assert "different pkcs11-check" in message
    assert report.decide("1", T, T, "0", True, True, version_mismatch=True)[0] == 0
    assert report.decide("1", T, T, "2", True, False, version_mismatch=True)[0] == 0


def _results(tmp_path, name, summary, units):
    path = tmp_path / name
    path.write_text(json.dumps({"summary": summary, "units": units}), encoding="utf-8")
    return path


def test_incomplete_markers_keys_targets_like_compare_results(tmp_path):
    path = _results(tmp_path, "r.json", {"timeout": 1, "incomplete": True}, [
        {"target": "/w/a/pkcs11_check/testcases/test_hang.py", "status": "timeout"},
        {"target": "/w/a/pkcs11_check/testcases/test_ok.py", "status": "passed"},
        {"target": "/w/a/pkcs11_check/testcases/sub/test_lost.py", "status": "failed",
         "completion_verified": False},
        {"target": "/w/a/pkcs11_check/testcases/test_cl.py", "status": "crash_limited"},
    ])
    assert report.incomplete_markers(path) == {
        "test_hang.py", "sub/test_lost.py", "test_cl.py", "<summary timeout>",
    }
    bare = _results(tmp_path, "s.json", {"incomplete": True}, [])
    assert report.incomplete_markers(bare) == {"<summary incomplete>"}
    assert report.incomplete_markers(tmp_path / "missing.json") == set()


def test_lost_evidence_against_baseline(tmp_path):
    hang = {"target": "/x/testcases/test_hang.py", "status": "timeout"}
    other = {"target": "/y/testcases/test_other.py", "status": "timeout"}
    summary = {"timeout": 1, "incomplete": True}
    base = _results(tmp_path, "base.json", summary, [hang])
    moved = dict(hang, target="/z/testcases/test_hang.py")
    same = _results(tmp_path, "same.json", summary, [moved])
    new = _results(tmp_path, "new.json", summary, [hang, other])
    clean = _results(tmp_path, "clean.json", {"incomplete": False}, [])
    assert report.lost_evidence(same, base) is False
    assert report.lost_evidence(new, base) is True
    assert report.lost_evidence(same, None) is True
    assert report.lost_evidence(clean, base) is False
    assert report.lost_evidence(clean, None) is False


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


def test_decide_unusable_found_reference_does_not_gate():
    # A reference the action found by itself (baseline: branch/release) that cannot be compared
    # (its run failed in doctor, or the tool changed format) must not fail the pull request.
    code, message = report.decide("1", T, T, "2", True, False, from_reference=True)
    assert code == 0
    assert "reference" in message and "not gating" in message
    # A path the user configured that cannot be compared is still a misconfiguration.
    assert report.decide("1", T, T, "2", True, False)[0] == 2


def test_decide_invalid_cross_version_comparison_does_not_gate():
    code, message = report.decide("1", T, T, "2", True, False, version_mismatch=True)
    assert code == 0
    assert "different pkcs11-check" in message


def test_auto_without_baseline_findings_pass():
    code, msg = report.decide("1", "auto", False, "", True, False)
    assert code == 0 and "not gating without a baseline" in msg


def test_auto_without_baseline_crash_or_timeout_fails():
    assert report.decide("1", "auto", False, "", True, False, crashed=True)[0] == 1


def test_auto_without_baseline_lost_evidence_fails():
    assert report.decide("1", "auto", False, "", True, True)[0] == 1


def test_auto_with_baseline_regressions_fail():
    assert report.decide("1", "auto", True, "1", True, False)[0] == 1


def test_auto_with_baseline_no_regressions_pass():
    assert report.decide("1", "auto", True, "0", True, False)[0] == 0


def test_auto_xpassed_only_passes():
    assert report.decide("0", "auto", False, "", True, False)[0] == 0


def test_bool_modes_still_accepted():
    assert report.decide("1", True, False, "", True, False)[0] == 1
    assert report.decide("1", False, False, "", True, False)[0] == 0


def test_reference_mismatch_detects_other_leg(tmp_path):
    current = tmp_path / "report"
    base = tmp_path / "base"
    current.mkdir()
    base.mkdir()
    (current / "identity.txt").write_text(
        "identity=my-check\nconfig=11111111\n", encoding="utf-8")
    (base / "identity.txt").write_text(
        "identity=my-check\nconfig=22222222\n", encoding="utf-8")
    reason = report.reference_mismatch(base, current)
    assert isinstance(reason, str)
    assert "different check" in reason
    (base / "identity.txt").write_text(
        "identity=my-check\nconfig=11111111\n", encoding="utf-8")
    assert report.reference_mismatch(base, current) is None


def test_reference_mismatch_old_reference_without_file(tmp_path):
    current = tmp_path / "report"
    base = tmp_path / "base"
    current.mkdir()
    base.mkdir()
    (current / "identity.txt").write_text(
        "identity=my-check\nconfig=11111111\n", encoding="utf-8")
    assert report.reference_mismatch(base, current) is None
    (current / "identity.txt").unlink()
    (base / "identity.txt").write_text(
        "identity=my-check\nconfig=22222222\n", encoding="utf-8")
    assert report.reference_mismatch(base, current) is None


def test_main_policy_mismatched_reference_not_gating(monkeypatch, tmp_path, capsys, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    (tmp_path / "identity.txt").write_text(
        "identity=my-check\nconfig=11111111\n", encoding="utf-8")
    base = tmp_path / "base"
    base.mkdir()
    (base / "results.json").write_text(
        (tmp_path / "results.json").read_text(encoding="utf-8"), encoding="utf-8")
    (base / "identity.txt").write_text(
        "identity=my-check\nconfig=22222222\n", encoding="utf-8")
    monkeypatch.setenv("P11CA_REPORT_DIR", str(tmp_path))
    monkeypatch.setenv("P11CA_EXIT_CODE", "1")
    monkeypatch.setenv("P11CA_FAIL_ON_FINDINGS", "true")
    monkeypatch.setenv("P11CA_BASELINE", str(base))
    monkeypatch.setenv("P11CA_BASELINE_EXIT", "1")
    monkeypatch.setenv("P11CA_BASELINE_SPEC", "branch")
    monkeypatch.setenv("P11CA_REFERENCE_NOTE", "main run #6")
    assert report.main(["policy"]) == 0
    assert "different check" in capsys.readouterr().out


def test_main_policy_auto_crash_in_results_fails(monkeypatch, tmp_path, write_run):
    write_run(
        tmp_path,
        summary={"failed": 1, "total": 1},
        units=[{"target": "testcases/test_x.py", "status": "crashed"}],
    )
    monkeypatch.setenv("P11CA_REPORT_DIR", str(tmp_path))
    monkeypatch.setenv("P11CA_EXIT_CODE", "1")
    monkeypatch.setenv("P11CA_FAIL_ON_FINDINGS", "auto")
    assert report.main(["policy"]) == 1


# A crash or hang that a test caught in its own child process: the unit stays "failed", and
# only these two counters say it.
_CAUGHT = [{"child_crash": 1, "child_timeout": 0}, {"child_crash": 0, "child_timeout": 2}]


@pytest.mark.parametrize("caught", _CAUGHT)
@pytest.mark.parametrize(("fail", "want"), [("auto", 1), ("true", 1), ("false", 0)])
def test_a_crash_in_a_child_process_is_a_crash(
    monkeypatch, tmp_path, write_run, caught, fail, want
):
    write_run(
        tmp_path,
        summary={"failed": 2, "passed": 3, "total": 5, **caught},
        units=[{"target": "testcases/test_x.py", "status": "failed"}],
    )
    monkeypatch.setenv("P11CA_REPORT_DIR", str(tmp_path))
    monkeypatch.setenv("P11CA_EXIT_CODE", "1")
    monkeypatch.setenv("P11CA_FAIL_ON_FINDINGS", fail)
    assert report.main(["policy"]) == want


@pytest.mark.parametrize("caught", _CAUGHT)
def test_a_child_crash_that_the_baseline_has_does_not_gate(
    monkeypatch, tmp_path, write_run, caught
):
    base = tmp_path / "base"
    base.mkdir()
    for path in (tmp_path, base):
        write_run(
            path,
            summary={"failed": 2, "passed": 3, "total": 5, **caught},
            units=[{"target": "testcases/test_x.py", "status": "failed"}],
        )
    monkeypatch.setenv("P11CA_REPORT_DIR", str(tmp_path))
    monkeypatch.setenv("P11CA_EXIT_CODE", "1")
    monkeypatch.setenv("P11CA_FAIL_ON_FINDINGS", "auto")
    monkeypatch.setenv("P11CA_BASELINE", str(base))
    monkeypatch.setenv("P11CA_BASELINE_EXIT", "0")
    assert report.main(["policy"]) == 0


@pytest.mark.parametrize(
    ("summary", "units"),
    [
        ({}, []),
        ({"passed": 5}, [{"target": "a.py", "status": "passed"}]),
        ({"total": 5, "failed": "1"}, [{"target": "a.py", "status": "failed"}]),
        ({"total": True}, [{"target": "a.py", "status": "passed"}]),
        ({"total": -1}, [{"target": "a.py", "status": "passed"}]),
        ({"total": 5, "passed": 5}, [{}]),
        ({"total": 5, "passed": 5}, ["a.py"]),
    ],
)
def test_a_damaged_result_is_no_pass(monkeypatch, tmp_path, write_run, summary, units):
    write_run(tmp_path, summary=summary, units=units)
    monkeypatch.setenv("P11CA_REPORT_DIR", str(tmp_path))
    monkeypatch.setenv("P11CA_EXIT_CODE", "0")
    monkeypatch.setenv("P11CA_FAIL_ON_FINDINGS", "auto")
    assert report.main(["policy"]) == 2


def test_a_run_with_only_skipped_tests_is_a_pass(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"total": 4, "skipped": 4},
              units=[{"target": "a.py", "status": "skipped"}])
    monkeypatch.setenv("P11CA_REPORT_DIR", str(tmp_path))
    monkeypatch.setenv("P11CA_EXIT_CODE", "0")
    monkeypatch.setenv("P11CA_FAIL_ON_FINDINGS", "auto")
    assert report.main(["policy"]) == 0


@pytest.mark.parametrize(("spec", "want"), [("", 2), ("branch", 0)])
def test_a_damaged_baseline_of_another_version_is_invalid(
    monkeypatch, tmp_path, write_run, spec, want
):
    """The version excuses a comparison, not a file that cannot be compared at all."""
    base = tmp_path / "base"
    base.mkdir()
    write_run(base, provenance={"framework": {"version": "0.4.0"}})
    write_run(tmp_path, summary={"total": 1, "passed": 1},
              units=[{"target": "a.py", "status": "passed"}],
              provenance={"framework": {"version": "0.5.0"}})
    monkeypatch.setenv("P11CA_REPORT_DIR", str(tmp_path))
    monkeypatch.setenv("P11CA_EXIT_CODE", "0")
    monkeypatch.setenv("P11CA_FAIL_ON_FINDINGS", "auto")
    monkeypatch.setenv("P11CA_BASELINE", str(base))
    monkeypatch.setenv("P11CA_BASELINE_EXIT", "2")
    monkeypatch.setenv("P11CA_BASELINE_SPEC", spec)
    assert report.main(["policy"]) == want


@pytest.mark.parametrize("version", ["0.5.0", "v0.5.0"])
def test_a_version_with_and_without_v_is_the_same(monkeypatch, tmp_path, write_run, version):
    base = tmp_path / "base"
    base.mkdir()
    for path, one in ((base, "0.5.0"), (tmp_path, version)):
        write_run(path, summary={"total": 1, "passed": 1},
                  units=[{"target": "a.py", "status": "passed"}],
                  provenance={"framework": {"version": one}})
    monkeypatch.setenv("P11CA_REPORT_DIR", str(tmp_path))
    monkeypatch.setenv("P11CA_EXIT_CODE", "0")
    monkeypatch.setenv("P11CA_FAIL_ON_FINDINGS", "auto")
    monkeypatch.setenv("P11CA_BASELINE", str(base))
    monkeypatch.setenv("P11CA_BASELINE_EXIT", "1")
    assert report.main(["policy"]) == 1


@pytest.mark.parametrize(("counts", "want"), [
    ({"skipped": 253, "total": 253}, "nothing was tested: all 253 tests were skipped"),
    ({"skipped": 252, "passed": 1, "total": 253}, "clean"),
    ({"skipped": 252, "xfailed": 1, "total": 253}, "clean"),
])
def test_a_run_with_only_skipped_tests_is_not_called_clean(tmp_path, write_run, counts, want):
    write_run(tmp_path, summary=counts, units=[{"target": "a.py", "status": "passed"}])
    env = {"P11CA_REPORT_DIR": str(tmp_path), "P11CA_EXIT_CODE": "0"}
    assert report._decide_from_env(env) == (0, want)


@pytest.mark.parametrize(("spec", "want"), [("", 2), ("branch", 0)])
def test_a_baseline_without_any_test_is_no_baseline(tmp_path, write_run, spec, want):
    base = tmp_path / "base"
    base.mkdir()
    write_run(base, summary={"total": 0}, units=[])
    write_run(tmp_path, summary={"total": 1, "failed": 1},
              units=[{"target": "a.py", "status": "failed"}])
    env = {"P11CA_REPORT_DIR": str(tmp_path), "P11CA_EXIT_CODE": "1", "P11CA_BASELINE": str(base),
           "P11CA_BASELINE_SPEC": spec, "P11CA_BASELINE_EXIT": "0"}
    code, message = report._decide_from_env(env)
    assert code == want
    assert "no regressions" not in message
