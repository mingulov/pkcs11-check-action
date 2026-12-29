"""The inputs known-failures and profile: the verdict, the job summary and the scripts."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from test_findings import classified
from test_report_summary import _env, _outputs
from test_shell import dry, prep, sh, tool_script

import report
from conftest import make_test_report

A, B, C = "a.py::t", "b.py::t", "c.py::t"

posix = pytest.mark.skipif(sys.platform == "win32", reason="bash helpers tested on POSIX")


def _review(path, *, failed: int, status: str = "reviewed", **cases: list[str]) -> None:
    """Add to results.json what `--expected-failures` writes."""
    results = path / "results.json"
    doc = json.loads(results.read_text(encoding="utf-8"))
    doc["expected_failures"] = {
        "status": status,
        "remaining": {"failed": failed, "xfailed": 0},
        "cases": [{"nodeid": f"testcases/{name}", "decision": decision}
                  for decision, names in cases.items() for name in names],
    }
    results.write_text(json.dumps(doc), encoding="utf-8")


def _changes(path, *, failing=(), crashing=(), lost=(), failed=None, crash=0, child_crash=0,
             **fields) -> None:
    """What `compare-results --output json` says about a comparison with regressions."""
    counts = {"failed": len(failing) if failed is None else failed, "crash": crash,
              "child_crash": child_crash}
    (path / "baseline-compare.json").write_text(json.dumps({
        "verdict": "regressions", "new_failing_tests": list(failing),
        "newly_crashing_tests": list(crashing), "no_longer_passing": list(lost),
        "unknown_statuses": [],
        "transitions": {"a.py": {"baseline": "passed", "current": "failed"}},
        "counts": {key: {"baseline": 0, "current": n, "delta": n} for key, n in counts.items()},
    } | fields), encoding="utf-8")


def _failed_run(path, write_run, *names: str) -> None:
    write_run(path, summary={"failed": len(names), "total": len(names)},
              records=[classified(name) for name in names])


def test_known_failures_pass(monkeypatch, tmp_path, write_run):
    _failed_run(tmp_path, write_run, A, B)
    _review(tmp_path, failed=0, expected=[A, B])
    out, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="auto")
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("### pkcs11-check PASS: m.so, only known failures\n")
    assert "Known failures: 2 tests failed as listed." in text
    assert "Not in the list" not in text
    assert _outputs(out)["unknown-failures"] == "0"
    assert not (tmp_path / "known-failures.toml").exists()


@pytest.mark.parametrize("mode", ["auto", "true"])
def test_a_failure_outside_of_the_list_fails(monkeypatch, tmp_path, write_run, mode):
    _failed_run(tmp_path, write_run, A, B)
    _review(tmp_path, failed=1, expected=[A], now_passing=[C])
    out, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS=mode)
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == 1
    text = summary.read_text(encoding="utf-8")
    new = text[text.index("#### Not in the list of known failures (1)"):text.index("<details>")]
    assert B in new and A not in new
    assert "#### Now passing, remove from the list (1)" in new and C in new
    assert _outputs(out)["unknown-failures"] == "1"
    # The starter file has only what the list lacks.
    starter = (tmp_path / "known-failures.toml").read_text(encoding="utf-8")
    assert B in starter and A not in starter


def test_fail_on_findings_false_never_fails(monkeypatch, tmp_path, write_run):
    _failed_run(tmp_path, write_run, A)
    _review(tmp_path, failed=1)
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="false")
    assert report.main(["policy"]) == 0


def test_a_list_that_could_not_be_checked_fails(monkeypatch, tmp_path, write_run):
    _failed_run(tmp_path, write_run, A)
    _review(tmp_path, failed=0, status="unverified", expected=[A])
    out, _ = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="auto")
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == 1
    assert _outputs(out)["unknown-failures"] == ""


def test_a_crash_is_never_a_known_failure(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"crashed": 1, "total": 1},
              units=[{"target": "a.py", "status": "crashed", "returncode": 11}])
    _review(tmp_path, failed=0)
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="auto")
    assert report.main(["policy"]) == 1


def test_an_error_is_never_a_known_failure(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"failed": 1, "error": 1, "total": 2}, records=[classified(A)])
    _review(tmp_path, failed=0, expected=[A])
    out, _ = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="auto")
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == 1
    assert _outputs(out)["unknown-failures"] == "1"


def test_findings_without_a_known_failure_fail(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    _review(tmp_path, failed=0)
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="auto")
    assert report.main(["policy"]) == 1


def _with_baseline(monkeypatch, tmp_path, write_run, baseline_exit: str):
    base = tmp_path / "base"
    base.mkdir()
    write_run(base, summary={"failed": 1, "total": 1})
    return _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="auto",
                P11CA_BASELINE=str(base / "results.json"), P11CA_BASELINE_EXIT=baseline_exit)


def test_a_failure_of_the_baseline_needs_no_entry(monkeypatch, tmp_path, write_run):
    _failed_run(tmp_path, write_run, A)
    _review(tmp_path, failed=1)
    _with_baseline(monkeypatch, tmp_path, write_run, "0")
    assert report.main(["policy"]) == 0


def test_a_change_can_list_its_new_failure(monkeypatch, tmp_path, write_run, capsys):
    _failed_run(tmp_path, write_run, A)
    _review(tmp_path, failed=0, expected=[A])
    _with_baseline(monkeypatch, tmp_path, write_run, "1")
    _changes(tmp_path, failing=[A])
    assert report.main(["policy"]) == 0
    assert "1 newly failing, all in the list of known failures" in capsys.readouterr().out


@pytest.mark.parametrize("worse", [
    {"failing": [A, B]},
    {"failing": [A], "crashing": [B]},
    {"failing": [A], "lost": [B]},
    {},
    # Each of these is a regression of its own, next to a failure that the list names.
    {"failing": [A], "transitions": {"b.py": {"baseline": "passed", "current": None}}},
    {"failing": [A], "transitions": {"b.py": {"baseline": None, "current": "crashed"}}},
    {"failing": [A], "transitions": {"b.py": {"baseline": "skipped", "current": "error"}}},
    {"failing": [A], "transitions": {"b.py": {"baseline": None, "current": "failed"}}},
    {"failing": [A], "transitions": {"b.py": {"baseline": "passed", "current": "failed"}}},
    {"failing": [A], "earlier_result_unknown": [{"target": B, "current": "failed"}]},
    {"failing": [A], "unknown_statuses": [{"target": "b.py", "status": "odd"}]},
    {"failing": [A], "failed": 2},
    {"failing": [A], "crash": 1},
    {"failing": [A], "child_crash": 1},
    {"failing": [A], "moved_files": [{"lost": [B], "cases": "same"}]},
    {"failing": [A], "moved_files": [{"lost": [], "cases": "unknown"}]},
    # Another shape explains nothing.
    {"failing": [A], "counts": {}},
    {"failing": [A], "transitions": None},
])
def test_other_regressions_still_fail(monkeypatch, tmp_path, write_run, worse):
    _failed_run(tmp_path, write_run, A)
    _review(tmp_path, failed=0, expected=[A])
    _with_baseline(monkeypatch, tmp_path, write_run, "1")
    _changes(tmp_path, **worse)
    assert report.main(["policy"]) == 1


def test_a_run_without_a_pin_is_not_compared_with_one_that_had_it(
    monkeypatch, tmp_path, write_run
):
    # A pull request from a fork gets no secrets: without a PIN most tests are skipped, and
    # each of them would be a regression.
    _failed_run(tmp_path, write_run, A)
    out, summary = _with_baseline(monkeypatch, tmp_path, write_run, "1")
    monkeypatch.setenv("P11CA_BASELINE_SPEC", "branch")
    _changes(tmp_path, lost=[B])
    for path, pin in ((tmp_path / "base", "yes"), (tmp_path, "no")):
        (path / "identity.txt").write_text(f"identity=x\nconfig=c\npin={pin}\n", encoding="utf-8")
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "the reference run had a PIN and this one has none" in text
    assert _outputs(out)["reference"] == "mismatch"


@posix
@pytest.mark.parametrize(("env", "want"), [
    ({}, "no"), ({"P11CA_PIN_SET": "true"}, "yes"), ({"P11TEST_PIN": "1"}, "yes"),
])
def test_prepare_says_whether_there_is_a_pin(tmp_path, env, want):
    proc, outputs = prep(tmp_path, **env)
    assert proc.returncode == 0, proc.stdout
    text = (Path(outputs["report-dir"]) / "identity.txt").read_text(encoding="utf-8")
    assert f"pin={want}\n" in text


@pytest.mark.parametrize(("in_baseline", "want"), [([B], 0), ([], 1)])
def test_an_unlisted_failure_must_be_in_the_baseline_by_name(
    monkeypatch, tmp_path, write_run, in_baseline, want
):
    _failed_run(tmp_path, write_run, A, B)
    _review(tmp_path, failed=1, expected=[A])
    _with_baseline(monkeypatch, tmp_path, write_run, "1")
    _failed_run(tmp_path / "base", write_run, *in_baseline)
    _changes(tmp_path, failing=[A])
    assert report.main(["policy"]) == want


def test_verdict_says_how_much_got_worse(monkeypatch, tmp_path, write_run):
    _failed_run(tmp_path, write_run, A, B)
    _, summary = _with_baseline(monkeypatch, tmp_path, write_run, "1")
    _changes(tmp_path, failing=[B], lost=[C],
             transitions={"gone.py": {"baseline": "passed", "current": None}})
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert text.splitlines()[0] == (
        "### pkcs11-check FAIL: m.so, regressions vs baseline: "
        "1 newly failing, 1 no longer passing, 1 test files not run"
    )
    assert "#### Test files that passed before and did not run now (1)\n\n- `gone.py`" in text
    new = text[text.index("#### Newly failing (1)"):text.index("<details>")]
    assert B in new and A not in new
    assert "PKCS\\#11 v3.2 section 5.1" in new


def test_an_end_from_outside_says_so():
    unit = {"returncode": -9, "executions": [{"termination": {"signal_name": "SIGKILL"}}]}
    assert "memory" in report._crash_signal(unit)


def test_summary_shows_the_profile(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    lead = "Pairs of a mechanism and an operation: 5 measured, 4 right by an independent check"
    (tmp_path / "profile.txt").write_text(
        f"{lead}\nWrong: CKM_AES_CBC wrap\n\nThe whole\n" + "row\n" * 400, encoding="utf-8")
    (tmp_path / "profile-differences.txt").write_text("CKM_AES_GCM is new\n", encoding="utf-8")
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "#### Behavior profile" in text
    assert "Wrong: CKM_AES_CBC wrap" in text
    assert "<summary>What changed since the baseline</summary>" in text
    assert "CKM_AES_GCM is new" in text
    assert "more lines, see the report" in text and text.count("\nrow") < 200


@posix
def test_prepare_known_failures(tmp_path):
    (tmp_path / "known.toml").write_text("version = 1\n", encoding="utf-8")
    proc, outputs = prep(
        tmp_path, P11CA_KNOWN_FAILURES="known.toml", GITHUB_WORKSPACE=str(tmp_path)
    )
    assert proc.returncode == 0, proc.stdout
    assert outputs["known-failures"] == f"{tmp_path}/known.toml"


@posix
@pytest.mark.parametrize(("env", "message"), [
    ({"P11CA_KNOWN_FAILURES": "none.toml"}, "no such file"),
    ({"P11CA_KNOWN_FAILURES": "k.toml", "P11CA_ARGS": "-x --expected-failures=o.toml"}, "only one"),
    ({"P11CA_PROFILE": "yes"}, "false, quick or full"),
])
def test_prepare_refuses(tmp_path, env, message):
    (tmp_path / "k.toml").write_text("version = 1\n", encoding="utf-8")
    proc, _ = prep(tmp_path, GITHUB_WORKSPACE=str(tmp_path), **env)
    assert proc.returncode != 0
    assert message in proc.stdout + proc.stderr


@posix
@pytest.mark.parametrize(("value", "want"), [("", ""), ("false", ""), ("quick", "quick"),
                                             ("full", "full")])
def test_prepare_profile(tmp_path, value, want):
    proc, outputs = prep(tmp_path, P11CA_PROFILE=value)
    assert proc.returncode == 0, proc.stdout
    assert outputs["profile"] == want


@posix
def test_run_sh_gives_the_list_to_the_tool(tmp_path):
    argv = dry("test", tmp_path, P11CA_KNOWN_FAILURES="/a b/k.toml")
    assert argv[argv.index("--expected-failures") + 1] == "/a b/k.toml"
    assert "--expected-failures" not in dry("test", tmp_path)


@posix
def test_run_sh_profile_argv(tmp_path):
    argv = dry("profile", tmp_path, P11CA_PROFILE="quick", P11CA_ARGS="--interface 3.0 --timeout 3")
    assert argv == [
        "/v/bin/pkcs11-check", "profile", "--module", "m.so", "--slot", "0", "--disposable",
        "--run-dir", f"{tmp_path}/profile", "--quick", "--interface", "3.0",
    ]
    assert "--quick" not in dry("profile", tmp_path, P11CA_PROFILE="full")


PROFILE_TOOL = """
case "$*" in
  *--differences*) echo "differences $*" ;;
  *--summary*) echo "summary of all" ;;
  *) mkdir -p "{rd}/profile"; echo x >"{rd}/profile/report.jsonl"
     printf 'progress\\nPairs of a mechanism and an operation: 2 measured\\nWrong: X\\n'
     echo 'Read all of it: pkcs11-check-report'; exit 1 ;;
esac
"""


@posix
def test_profile_never_fails_and_is_compared(tmp_path):
    rd, old = tmp_path / "rd", tmp_path / "old"
    rd.mkdir()
    (old / "profile").mkdir(parents=True)
    (old / "profile" / "report.jsonl").write_text("x\n", encoding="utf-8")
    tool = tool_script(tmp_path, PROFILE_TOOL.replace("{rd}", str(rd)))
    reporter = tmp_path / "pkcs11-check-report"
    reporter.write_bytes(open(tool, "rb").read())
    reporter.chmod(0o755)
    out = tmp_path / "out.txt"
    env = {
        "P11CA_BIN": tool, "P11CA_MODULE": "m.so", "P11CA_SLOT": "0", "P11CA_PROFILE": "full",
        "P11CA_REPORT_DIR": str(rd), "P11CA_LOG": str(tmp_path / "logs" / "profile.log"),
        "P11CA_BASELINE": str(old / "results.json"), "GITHUB_OUTPUT": str(out),
    }
    proc = sh("run.sh", "profile", env=env, cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "profile-exit-code=1" in out.read_text(encoding="utf-8")
    assert sh("profile.sh", env=env).returncode == 0
    text = (rd / "profile.txt").read_text(encoding="utf-8")
    assert text == (
        "Pairs of a mechanism and an operation: 2 measured\nWrong: X\n\nsummary of all\n"
    )
    differences = (rd / "profile-differences.txt").read_text(encoding="utf-8")
    assert f"before={old}/profile/report.jsonl" in differences


@posix
def test_profile_without_a_measurement_writes_nothing(tmp_path):
    env = {"P11CA_BIN": "/none", "P11CA_REPORT_DIR": str(tmp_path), "P11CA_LOG": "/none"}
    assert sh("profile.sh", env=env).returncode == 0
    assert not (tmp_path / "profile.txt").exists()


def test_unclassified_failure_is_not_listable(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1}, records=[make_test_report(A, "failed")])
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1")
    assert report.main(["summarize"]) == 0
    assert not (tmp_path / "known-failures.toml").exists()
    assert "1 test cannot be in such a file" in summary.read_text(encoding="utf-8")


def _lost_tests(path, write_run, *, version="0.5.0", base_version="0.5.0", before="passed"):
    """The tool finds no regression, but one test of the baseline has no result now."""
    base = path / "base"
    base.mkdir()
    for folder, tool in ((path, version), (base, base_version)):
        write_run(folder, summary={"passed": 3, "total": 3},
                  units=[{"target": "a.py", "status": "passed"}],
                  provenance={"framework": {"version": tool}})
    _changes(path, verdict="no-regressions", transitions={},
             tool_version={"baseline": base_version, "current": version},
             missing_tests=[{"target": A, "number": 1, "baseline": before},
                            {"target": B, "number": 1, "baseline": "skipped"}])
    return {"P11CA_EXIT_CODE": "0", "P11CA_FAIL_ON_FINDINGS": "auto",
            "P11CA_BASELINE": str(base), "P11CA_BASELINE_EXIT": "0"}


def test_a_passed_test_that_disappeared_is_a_regression(monkeypatch, tmp_path, write_run, capsys):
    """A module that no longer has a mechanism has no tests for it, so nothing fails."""
    out, summary = _env(monkeypatch, tmp_path, **_lost_tests(tmp_path, write_run))
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == 1
    text = summary.read_text(encoding="utf-8")
    assert "regressions vs baseline: 1 no longer passing" in text
    assert "**regressions found**" in text
    assert f"#### Passed before, not now (1)\n\n- `{A}`: not run\n" in text
    assert B not in text
    assert "regressions=true" in out.read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize("change", [{"base_version": "0.5.1"}, {"before": None}])
def test_a_lost_test_does_not_gate_if_it_means_nothing(monkeypatch, tmp_path, write_run, change):
    """Another version has other tests, and a test without a known result may have been skipped."""
    out, _ = _env(monkeypatch, tmp_path, **_lost_tests(tmp_path, write_run, **change))
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == 0
    assert "regressions=false" in out.read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize(("fail", "want"), [("true", 1), ("false", 0)])
def test_compare_reports_a_passed_test_that_disappeared(
    monkeypatch, tmp_path, write_run, fail, want
):
    values = _lost_tests(tmp_path, write_run)
    (tmp_path / "compare.txt").write_text("RESULT: 1 test(s) without a result\n", encoding="utf-8")
    (tmp_path / "baseline-compare.json").rename(tmp_path / "compare.json")
    out, summary = _env(
        monkeypatch, tmp_path, P11CA_COMPARE_EXIT="0", P11CA_BASELINE=values["P11CA_BASELINE"],
        P11CA_CURRENT=str(tmp_path), P11CA_COMPARE_FILE=str(tmp_path / "compare.txt"),
        P11CA_FAIL_ON_REGRESSIONS=fail,
    )
    assert report.main(["compare-summary"]) == want
    text = summary.read_text(encoding="utf-8")
    assert "regressions found" in text
    assert "1 test that passed in the baseline has no result" in text
    assert "regressions=true" in out.read_text(encoding="utf-8").splitlines()


def test_what_became_of_a_passed_test(monkeypatch, tmp_path, write_run):
    """The tool gives a number instead of names if a report.jsonl is missing."""
    _failed_run(tmp_path, write_run, A)
    out, summary = _with_baseline(monkeypatch, tmp_path, write_run, "1")
    _changes(tmp_path, lost=[
        {"target": B, "number": 1, "baseline": "passed", "current": "xfailed"},
        {"target": "c.py", "number": 4, "baseline": "passed", "current": "skipped"},
    ])
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "regressions vs baseline: 5 no longer passing" in text
    assert "#### Passed before, not now (5)" in text
    assert f"- `{B}`: xfailed" in text and "- `c.py`: skipped (×4)" in text


@pytest.mark.parametrize("decision", ["changed", "expected"])
def test_a_changed_failure_is_new_although_the_baseline_failed_too(
    monkeypatch, tmp_path, write_run, decision, capsys
):
    _failed_run(tmp_path, write_run, A)
    _review(tmp_path, failed=int(decision == "changed"), **{decision: [A]})
    _, summary = _with_baseline(monkeypatch, tmp_path, write_run, "0")
    _failed_run(tmp_path / "base", write_run, A)
    want = int(decision == "changed")
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == want
    text = summary.read_text(encoding="utf-8")
    assert ("#### Fails in another way than listed (1)" in text) is bool(want)
    assert ("1 listed failure is another one now" in capsys.readouterr().out) is bool(want)


@pytest.mark.parametrize(("args", "fail", "want"), [
    ("--fail-on-now-passing", "auto", 1),
    ("--timeout 9\n--fail-on-now-passing", "true", 1),
    ("--fail-on-now-passing", "false", 0),
    ("--timeout 9", "auto", 0),
])
def test_a_job_can_ask_to_fail_on_a_repaired_test(
    monkeypatch, tmp_path, write_run, args, fail, want
):
    _failed_run(tmp_path, write_run, A)
    _review(tmp_path, failed=0, expected=[A], now_passing=[B])
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS=fail, P11CA_ARGS=args)
    assert report.main(["policy"]) == want


def test_the_baseline_names_its_failures_without_a_report_jsonl(monkeypatch, tmp_path, write_run):
    """A committed baseline is often only a results.json."""
    _failed_run(tmp_path, write_run, A, B)
    _review(tmp_path, failed=1, expected=[A])
    _with_baseline(monkeypatch, tmp_path, write_run, "1")
    write_run(tmp_path / "base", summary={"failed": 1, "total": 1}, units=[
        {"target": "b.py", "status": "failed",
         "tests": [{"nodeid": f"x/testcases/{B}", "outcome": "failed"}]}])
    (tmp_path / "base" / "report.jsonl").unlink()
    _changes(tmp_path, failing=[A])
    assert report.main(["policy"]) == 0


def test_no_profile_changes_against_a_rejected_reference(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    _, summary = _with_baseline(monkeypatch, tmp_path, write_run, "0")
    monkeypatch.setenv("P11CA_BASELINE_SPEC", "branch")
    for path, config in ((tmp_path / "base", "1"), (tmp_path, "2")):
        (path / "identity.txt").write_text(f"identity=x\nconfig={config}\n", encoding="utf-8")
    (tmp_path / "profile.txt").write_text("Pairs: 2 measured\n\nall\n", encoding="utf-8")
    (tmp_path / "profile-differences.txt").write_text("CKM_X differs\n", encoding="utf-8")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "Pairs: 2 measured" in text and "CKM_X differs" not in text


@pytest.mark.parametrize(("code", "missing"), [("2", True), ("", False)])
def test_a_profile_that_was_not_measured_is_named(
    monkeypatch, tmp_path, write_run, capsys, code, missing
):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0", P11CA_PROFILE_EXIT=code)
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert ("The profile was not measured (exit 2)" in text) is missing
    assert ("::warning title=pkcs11-check profile::" in capsys.readouterr().out) is missing


@posix
def test_an_error_of_the_reporter_is_no_difference(tmp_path):
    new, old, log = tmp_path / "rd", tmp_path / "old", tmp_path / "profile.log"
    for folder in (new, old):
        (folder / "profile").mkdir(parents=True)
        (folder / "profile" / "report.jsonl").write_text("x\n", encoding="utf-8")
    log.write_text("Pairs of a mechanism and an operation: 2\nRead all of it: x\n", "utf-8")
    tool = tool_script(tmp_path, 'case "$*" in *--differences*) echo "Error: no"; exit 2 ;; esac')
    reporter = tmp_path / "pkcs11-check-report"
    reporter.write_bytes(Path(tool).read_bytes())
    reporter.chmod(0o755)
    env = {"P11CA_BIN": tool, "P11CA_REPORT_DIR": str(new), "P11CA_LOG": str(log),
           "P11CA_BASELINE": str(old)}
    proc = sh("profile.sh", env=env)
    assert proc.returncode == 0
    assert not (new / "profile-differences.txt").exists()
    assert "::warning" in proc.stdout and "Error: no" in proc.stdout


def test_a_missing_review_of_the_list_is_no_pass(monkeypatch, tmp_path, write_run):
    _failed_run(tmp_path, write_run, A)
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="auto",
                      P11CA_KNOWN_FAILURES="/x/known.toml")
    assert report.main(["summarize"]) == 0
    assert report.main(["policy"]) == 1
    assert "The list of known failures could not be checked" in summary.read_text(encoding="utf-8")


@pytest.mark.parametrize(("before", "now", "want"), [
    ({"unfinished_tests": [A]}, {"unfinished_tests": [A]}, 0),
    ({"unfinished_tests": [A]}, {"unfinished_tests": [A, B]}, 1),
    ({"unfinished_tests": [A]}, {"unfinished_tests": [B]}, 1),
    ({"unfinished_units": 2}, {"unfinished_units": 2}, 0),
    ({"unfinished_units": 2}, {"unfinished_units": 3}, 1),
])
def test_more_lost_tests_than_in_the_baseline_fail(
    monkeypatch, tmp_path, write_run, before, now, want
):
    base = tmp_path / "base"
    base.mkdir()
    for path, extra in ((base, before), (tmp_path, now)):
        write_run(path, summary={"passed": 1, "total": 1, "incomplete": True},
                  units=[{"target": "a.py", "status": "passed"}])
        file = path / "results.json"
        doc = json.loads(file.read_text(encoding="utf-8")) | extra
        file.write_text(json.dumps(doc), encoding="utf-8")
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0", P11CA_FAIL_ON_FINDINGS="auto",
         P11CA_BASELINE=str(base), P11CA_BASELINE_EXIT="0")
    assert report.main(["policy"]) == want


def test_a_group_says_when_its_failures_differ(monkeypatch, tmp_path, write_run):
    records = [classified(f"a.py::t[{n}]", summary="the same") for n in range(3)]
    other = json.loads(json.dumps(records).replace("a.py::t", "b.py::t"))
    for number, record in enumerate(other):
        for name, value in record["user_properties"]:
            if name == "pkcs11_classification":
                rows = value if isinstance(value, list) else [value]
                rows[0]["summary"] = f"outcome {number}"
    write_run(tmp_path, summary={"failed": 6, "total": 6}, records=records + other)
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "outcome 0 (and 2 more failures of this test)" in text
    assert "the same (×3)" in text


def test_a_cut_comparison_says_so(monkeypatch, tmp_path, write_run):
    _failed_run(tmp_path, write_run, A)
    _, summary = _with_baseline(monkeypatch, tmp_path, write_run, "0")
    (tmp_path / "baseline-compare.txt").write_text(
        "".join(f"line {n}\n" for n in range(75)) + "RESULT: NO REGRESSIONS\n", encoding="utf-8")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "line 59\n… 16 more lines, see `baseline-compare.txt` in the report" in text
