"""report.py job summary and CLI (summarize / policy / baseline-check)."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

import report
from conftest import SCRIPTS, make_test_report


def _ctx(**overrides) -> report.SummaryContext:
    base = dict(
        result="findings",
        exit_code="1",
        counts={key: 0 for key in report.COUNT_KEYS} | {"failed": 1, "total": 1},
        incomplete=False,
        module="/w/build/libfoo.so",
        slot="0",
        marker="smoke",
        tool_version="0.3.2",
        failing=[("t::a", 1, "failed")],
        skip_rows=[],
        doctor_failed=False,
        doctor_text="",
        baseline_path="",
        baseline_exit="",
        baseline_text="",
        baseline_version=None,
        vectors="none",
        missing_vectors=[],
    )
    base.update(overrides)
    return report.SummaryContext(**base)


def test_summary_header_and_counts():
    text = report.build_summary(_ctx())
    assert "`libfoo.so` · slot 0 · tests: `smoke`" in text
    assert "/w/build" not in text
    assert "| passed | failed | crashed | xfailed | skipped | total |" in text
    assert "| 0 | 1 | 0 | 0 | 0 | 1 |" in text
    assert "pkcs11-check 0.3.2" in text
    assert "`t::a`" in text


def test_summary_escapes_pipe_in_reason():
    text = report.build_summary(_ctx(skip_rows=[(3, "cat", "a|b")]))
    assert "a\\|b" in text


def test_summary_strips_backticks_from_nodeids():
    text = report.build_summary(_ctx(failing=[("t::x[`y`]", 2, "failed")]))
    assert "`t::x[y]` ×2 (failed)" in text


def test_summary_caps_failing_list():
    groups = [(f"t::f{i}", 1, "failed") for i in range(25)]
    text = report.build_summary(_ctx(failing=groups))
    assert "`t::f19` ×1 (failed)" in text
    assert "`t::f20`" not in text
    assert "… and 5 more functions" in text


@pytest.mark.parametrize("doctor_failed", [True, False])
def test_summary_doctor_details_with_non_doctor_failure(doctor_failed):
    # R1.2: the doctor tail renders "when doctor ran" — a failed phase other
    # than doctor shows the collapsed 40-line details block right after the
    # failed-phase block, whether or not the doctor step itself failed.
    text = report.build_summary(
        _ctx(
            failed_phase="test",
            failed_tail="tool exploded",
            doctor_failed=doctor_failed,
            doctor_text="module file: not found",
        )
    )
    assert "<details>" in text
    assert "module file: not found" in text
    assert text.index("**Failed in: test**") < text.index("Setup diagnosis (doctor)")
    assert text.index("</details>") < text.index("| passed | failed |")


def test_summary_doctor_failure_has_no_duplicate_details():
    # A doctor failure already leads with the 20-line failed block; the
    # 40-line details block must not repeat the same output.
    text = report.build_summary(
        _ctx(
            failed_phase="doctor",
            failed_tail="module file: not found",
            doctor_failed=True,
            doctor_text="module file: not found",
        )
    )
    assert "**Failed in: doctor**" in text
    assert "<details>" not in text


@pytest.mark.parametrize("doctor_failed", [True, False])
def test_summary_no_failed_phase_has_no_doctor_details(doctor_failed):
    # Findings runs show no failed-phase block and no doctor details.
    text = report.build_summary(
        _ctx(doctor_failed=doctor_failed, doctor_text="module file: not found")
    )
    assert "Failed in:" not in text
    assert "<details>" not in text


def test_summary_baseline_version_warning():
    text = report.build_summary(
        _ctx(baseline_path="b.json", baseline_exit="0", baseline_version="0.3.1")
    )
    assert any("0.3.1" in line and "0.3.2" in line for line in text.splitlines())


def test_summary_baseline_excerpt():
    text = report.build_summary(
        _ctx(baseline_path="b.json", baseline_exit="1", baseline_text="NEW FAILURE: t::z")
    )
    assert "NEW FAILURE: t::z" in text


def test_summary_incomplete_banner():
    text = report.build_summary(_ctx(incomplete=True))
    assert "incomplete" in "\n".join(text.splitlines()[:3]).lower()


def test_summary_missing_vectors_warning():
    text = report.build_summary(_ctx(vectors="restored", missing_vectors=["cctv"]))
    assert "cctv" in text


def _env(monkeypatch, tmp_path, **values):
    out, summary = tmp_path / "out.txt", tmp_path / "summary.md"
    out.touch()
    summary.touch()
    defaults = {
        "GITHUB_OUTPUT": str(out),
        "GITHUB_STEP_SUMMARY": str(summary),
        "P11CA_REPORT_DIR": str(tmp_path),
        "P11CA_EXIT_CODE": "",
        "P11CA_MODULE": "m.so",
        "P11CA_SLOT": "0",
        "P11CA_MARKER": "smoke",
        "P11CA_TOOL_VERSION": "0.3.2",
        "P11CA_FETCH_DATA": "",
        "P11CA_VECTORS": "",
        "P11CA_BASELINE": "",
        "P11CA_BASELINE_EXIT": "",
        "P11CA_DOCTOR_OUTCOME": "success",
        "P11CA_FAIL_ON_FINDINGS": "true",
        "P11CA_INCOMPLETE": "false",
        "P11CA_ARTIFACT_URL": "",
        "P11CA_BASELINE_SPEC": "",
        "P11CA_REFERENCE_NOTE": "",
        "P11CA_REFERENCE_DOWNLOAD": "",
    }
    defaults.update(values)
    for key, value in defaults.items():
        monkeypatch.setenv(key, value)
    return out, summary


def _outputs(path) -> dict[str, str]:
    pairs = (line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines())
    return {key: value for key, value in pairs}


def test_main_summarize_writes_outputs(monkeypatch, tmp_path, write_run):
    write_run(
        tmp_path,
        summary={"failed": 1, "total": 1, "incomplete": False},
        records=[make_test_report("a::x", "failed")],
    )
    out, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1")
    assert report.main(["summarize"]) == 0
    outputs = _outputs(out)
    assert outputs["result"] == "findings"
    assert outputs["failed"] == "1"
    assert outputs["incomplete"] == "false"
    assert outputs["regressions"] == ""
    assert outputs["vectors"] == "none"
    assert set(report.COUNT_KEYS) <= set(outputs)
    assert "a::x" in summary.read_text(encoding="utf-8")


@pytest.mark.parametrize(("baseline_exit", "want"), [("1", "true"), ("0", "false"), ("2", "")])
def test_main_summarize_regressions(monkeypatch, tmp_path, write_run, baseline_exit, want):
    write_run(tmp_path, summary={"total": 1})
    out, _ = _env(
        monkeypatch, tmp_path, P11CA_EXIT_CODE="1",
        P11CA_BASELINE="/b/results.json", P11CA_BASELINE_EXIT=baseline_exit,
    )
    report.main(["summarize"])
    assert _outputs(out)["regressions"] == want


def test_main_summarize_missing_results(monkeypatch, tmp_path):
    out, _ = _env(monkeypatch, tmp_path, P11CA_DOCTOR_OUTCOME="failure")
    (tmp_path / "doctor.txt").write_text("module file  not found: /x.so\n", encoding="utf-8")
    assert report.main(["summarize"]) == 0
    outputs = _outputs(out)
    assert outputs["result"] == "error"
    assert outputs["total"] == "0"


def test_main_summarize_non_ascii_cp1252(tmp_path, write_run):
    write_run(
        tmp_path,
        summary={"failed": 1, "total": 1},
        records=[make_test_report("t::x_π[1]", "failed")],
    )
    out, summary = tmp_path / "out.txt", tmp_path / "summary.md"
    env = dict(os.environ)
    env.update(
        PYTHONIOENCODING="cp1252",
        GITHUB_OUTPUT=str(out),
        GITHUB_STEP_SUMMARY=str(summary),
        P11CA_REPORT_DIR=str(tmp_path),
        P11CA_EXIT_CODE="1",
    )
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS / "report.py"), "summarize"],
        env=env, capture_output=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    assert "π" in summary.read_text(encoding="utf-8")


def test_main_policy_returns_decide_code(monkeypatch, tmp_path, capsys, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="true")
    assert report.main(["policy"]) == 1
    assert "::error::" in capsys.readouterr().out


def test_main_policy_passes_with_findings_not_gating(monkeypatch, tmp_path, capsys, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="false")
    assert report.main(["policy"]) == 0
    assert "::error::" not in capsys.readouterr().out


def test_main_policy_appends_artifact_link(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    _, summary = _env(
        monkeypatch, tmp_path, P11CA_EXIT_CODE="0", P11CA_ARTIFACT_URL="https://e.x/a/1"
    )
    assert report.main(["policy"]) == 0
    assert "https://e.x/a/1" in summary.read_text(encoding="utf-8")


def test_main_policy_exit0_unreadable_results_fails(monkeypatch, tmp_path, capsys):
    (tmp_path / "results.json").write_text('{"summary": {"pas', encoding="utf-8")
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0", P11CA_FAIL_ON_FINDINGS="false")
    assert report.main(["policy"]) == 2
    assert "::error::" in capsys.readouterr().out


def test_main_summarize_exit0_unreadable_results_is_error(monkeypatch, tmp_path):
    (tmp_path / "results.json").write_text('{"summary": {"pas', encoding="utf-8")
    out, _ = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0")
    assert report.main(["summarize"]) == 0
    assert _outputs(out)["result"] == "error"


def test_main_policy_incomplete_as_in_baseline_passes(monkeypatch, tmp_path, capsys, write_run):
    hang = {"target": "/a/testcases/test_hang.py", "status": "timeout"}
    write_run(tmp_path, summary={"timeout": 1, "total": 1, "incomplete": True}, units=[hang])
    base = tmp_path / "base.json"
    base.write_text((tmp_path / "results.json").read_text(encoding="utf-8"), encoding="utf-8")
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_BASELINE=str(base),
         P11CA_BASELINE_EXIT="0")
    assert report.main(["policy"]) == 0
    assert "as in the baseline" in capsys.readouterr().out
    base.write_text(json.dumps({"summary": {"total": 1}, "units": []}), encoding="utf-8")
    assert report.main(["policy"]) == 1


def test_main_baseline_check(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('{"x": 1}', encoding="utf-8")
    assert report.main(["baseline-check", str(bad)]) == 2
    assert "::error::" in capsys.readouterr().out
    good = tmp_path / "good"
    good.mkdir()
    (good / "results.json").write_text(json.dumps({"summary": {}, "units": []}),
                                       encoding="utf-8")
    assert report.main(["baseline-check", str(good)]) == 0


def test_main_summarize_without_report_dir_reads_nothing(monkeypatch, tmp_path, write_run):
    # prepare failed: no report dir. A stray results.json in the cwd must not be reported.
    write_run(tmp_path, summary={"passed": 5, "total": 5})
    monkeypatch.chdir(tmp_path)
    out, _ = _env(monkeypatch, tmp_path, P11CA_REPORT_DIR="", P11CA_EXIT_CODE="")
    assert report.main(["summarize"]) == 0
    outputs = _outputs(out)
    assert outputs["passed"] == "0"
    assert outputs["result"] == "error"


def _compare_env(monkeypatch, tmp_path, exit_code: str, fail: str, text: str = "RESULT: X\n"):
    compare_file = tmp_path / "compare.txt"
    compare_file.write_text(text, encoding="utf-8")
    out, summary = _env(monkeypatch, tmp_path)
    for key, value in {
        "P11CA_COMPARE_FILE": str(compare_file),
        "P11CA_COMPARE_EXIT": exit_code,
        "P11CA_FAIL_ON_REGRESSIONS": fail,
        "P11CA_BASELINE": "cpp",
        "P11CA_CURRENT": "rust",
    }.items():
        monkeypatch.setenv(key, value)
    return out, summary


def test_compare_summary_report_only(monkeypatch, tmp_path, capsys):
    out, summary = _compare_env(monkeypatch, tmp_path, "1", "false")
    assert report.main(["compare-summary"]) == 0
    outputs = _outputs(out)
    assert outputs["regressions"] == "true"
    assert outputs["exit-code"] == "1"
    assert "cpp" in summary.read_text(encoding="utf-8")
    assert "::warning" in capsys.readouterr().out


def test_compare_summary_no_regressions(monkeypatch, tmp_path, capsys):
    out, _ = _compare_env(monkeypatch, tmp_path, "0", "true")
    assert report.main(["compare-summary"]) == 0
    assert _outputs(out)["regressions"] == "false"
    assert "::notice" in capsys.readouterr().out


def test_compare_summary_gating(monkeypatch, tmp_path, capsys):
    _compare_env(monkeypatch, tmp_path, "1", "true")
    assert report.main(["compare-summary"]) == 1
    assert "::error" in capsys.readouterr().out


def test_compare_summary_invalid(monkeypatch, tmp_path):
    out, _ = _compare_env(monkeypatch, tmp_path, "2", "false")
    assert report.main(["compare-summary"]) == 1
    assert _outputs(out)["regressions"] == ""


def test_compare_summary_full_text_in_collapsed_details(monkeypatch, tmp_path):
    text = "".join(f"line {i}\n" for i in range(100)) + "RESULT: REGRESSIONS DETECTED\n"
    _, summary = _compare_env(monkeypatch, tmp_path, "1", "false", text)
    report.main(["compare-summary"])
    body = summary.read_text(encoding="utf-8")
    assert "line 99" in body
    assert "<details>" in body  # collapsed: no open attribute
    assert "<summary>" in body
    assert "</details>" in body


def test_compare_summary_result_line_visible_outside_details(monkeypatch, tmp_path):
    text = "some diff\nRESULT: NO REGRESSIONS\n"
    _, summary = _compare_env(monkeypatch, tmp_path, "0", "true", text)
    report.main(["compare-summary"])
    body = summary.read_text(encoding="utf-8")
    assert body.index("RESULT: NO REGRESSIONS") < body.index("<details>")
    assert body.index("<details>") < body.rindex("RESULT: NO REGRESSIONS")


def test_compare_summary_without_result_line_still_renders(monkeypatch, tmp_path):
    _, summary = _compare_env(monkeypatch, tmp_path, "2", "false", "traceback line\n")
    report.main(["compare-summary"])
    body = summary.read_text(encoding="utf-8")
    assert "traceback line" in body
    assert "<details>" in body


def test_compare_summary_truncates_oversized_details_block(monkeypatch, tmp_path):
    cap = 512 * 1024
    # One very long line: a line cap would not bound this, a byte cap must.
    text = "x" * (cap + 100_000) + "\nRESULT: REGRESSIONS DETECTED\n"
    _, summary = _compare_env(monkeypatch, tmp_path, "1", "false", text)
    report.main(["compare-summary"])
    body = summary.read_text(encoding="utf-8")
    assert "truncated" in body
    assert "Compare step log" in body
    assert len(body.encode("utf-8")) < cap + 8192
    # RESULT comes from the pre-truncation text, so it stays visible outside.
    assert body.index("RESULT: REGRESSIONS DETECTED") < body.index("<details>")


def test_failing_nodeids_survive_invalid_utf8(tmp_path, write_run):
    write_run(tmp_path, records=[make_test_report("t::ok", "failed")])
    with (tmp_path / "report.jsonl").open("ab") as fh:
        fh.write(b'{"nodeid": "t::\xff"}\n')
        fh.write((json.dumps(make_test_report("t::after", "failed")) + "\n").encode())
    got = report.failing_nodeids(tmp_path / "report.jsonl", tmp_path / "results.json")
    assert got == ["t::ok", "t::after"]


def test_summary_shows_every_integer_count(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"passed": 1, "total": 1, "crash_limited": 2,
                                 "child_crash": 1, "incomplete": True, "duration_s": 1.5})
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1")
    report.main(["summarize"])
    text = summary.read_text(encoding="utf-8")
    assert " crash_limited |" in text
    assert " child_crash |" in text
    assert "duration_s" not in text
    assert "| incomplete |" not in text


def test_summary_baseline_not_run():
    text = report.build_summary(_ctx(baseline_path="b.json", baseline_exit=""))
    assert "comparison not run" in text
    assert "comparison invalid" not in report.build_summary(
        _ctx(baseline_path="b.json", baseline_exit="")
    )
    assert "comparison invalid" in report.build_summary(
        _ctx(baseline_path="b.json", baseline_exit="2")
    )


def test_main_baseline_check_names_role_and_missing(tmp_path, capsys):
    assert report.main(["baseline-check", str(tmp_path / "nope.json"), "current"]) == 2
    out = capsys.readouterr().out
    assert "::error::current" in out and "not found" in out
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    assert report.main(["baseline-check", str(bad)]) == 2
    assert "::error::baseline" in capsys.readouterr().out


def test_failing_tests_shown_testcases_relative(monkeypatch, tmp_path, write_run, capsys):
    # Full-collection nodeids carry the venv path; the 160-char annotation cap then cut off
    # the test name (seen on the pqctoday full run).
    venv = "home/runner/work/_temp/pkcs11-check-action/1/venv/lib/python3.13/site-packages"
    nodeid = f"{venv}/pkcs11_check/testcases/acvp/test_acvp_eddsa.py::TestEdDsaKeyVer::test_keyver"
    write_run(tmp_path, summary={"failed": 1, "total": 1},
              records=[make_test_report(nodeid, "failed")],
              units=[{"target": f"/{venv}/pkcs11_check/testcases/test_hang.py",
                      "status": "timeout"}])
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1")
    report.main(["summarize"])
    text = summary.read_text(encoding="utf-8")
    out = capsys.readouterr().out
    assert "`acvp/test_acvp_eddsa.py::TestEdDsaKeyVer::test_keyver`" in text
    assert "`test_hang.py` (timeout)" in text
    assert "site-packages" not in text
    assert "acvp/test_acvp_eddsa.py::TestEdDsaKeyVer::test_keyver" in out


def test_summary_names_the_reference():
    text = report.build_summary(_ctx(
        baseline_path="/rt/pkcs11-check-action/1/reference", baseline_exit="0",
        baseline_spec="branch", reference_note="main run #6 (2026-12-01, push): https://x/6",
    ))
    assert "main run #6 (2026-12-01, push)" in text
    assert "no regressions" in text
    assert "/rt/pkcs11-check-action" not in text


def test_summary_reference_missing():
    text = report.build_summary(_ctx(
        baseline_spec="branch", reference_note="no reference (none in the last 3 trusted runs)",
    ))
    assert "Not compared with `branch`: no reference (none in the last 3 trusted runs)" in text


def test_summary_version_mismatch_says_not_gating():
    text = report.build_summary(
        _ctx(baseline_path="b.json", baseline_exit="1", baseline_version="0.3.1")
    )
    assert "do not gate" in text


def test_main_policy_reference_missing_passes(monkeypatch, tmp_path, capsys, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="true",
         P11CA_BASELINE="", P11CA_BASELINE_SPEC="branch",
         P11CA_REFERENCE_NOTE="no reference (none found)")
    assert report.main(["policy"]) == 0
    assert "no reference" in capsys.readouterr().out


def test_main_policy_reference_download_failed_passes(monkeypatch, tmp_path, capsys, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="true",
         P11CA_BASELINE="", P11CA_BASELINE_SPEC="branch",
         P11CA_REFERENCE_NOTE="main run #6", P11CA_REFERENCE_DOWNLOAD="failure")
    assert report.main(["policy"]) == 0
    assert "download failed" in capsys.readouterr().out


def test_main_summarize_reference_missing(monkeypatch, tmp_path, write_run, capsys):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    out, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_BASELINE="",
                        P11CA_BASELINE_SPEC="branch", P11CA_REFERENCE_NOTE="main run #6",
                        P11CA_REFERENCE_DOWNLOAD="failure")
    assert report.main(["summarize"]) == 0
    assert _outputs(out)["regressions"] == ""
    assert "reference download failed (main run #6)" in summary.read_text(encoding="utf-8")
    assert "reference download failed" in capsys.readouterr().out


@pytest.mark.parametrize(("base_version", "want"), [("0.3.2", 0), ("0.3.3", 1)])
def test_main_policy_version_mismatch(monkeypatch, tmp_path, capsys, write_run, base_version,
                                      want):
    framework = {"framework": {"version": "0.3.3"}}
    write_run(tmp_path, summary={"failed": 1, "total": 1}, provenance=framework)
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"summary": {"total": 1}, "units": [],
                                "provenance": {"framework": {"version": base_version}}}),
                    encoding="utf-8")
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="true",
         P11CA_BASELINE=str(base), P11CA_BASELINE_EXIT="1", P11CA_TOOL_VERSION="0.3.3")
    assert report.main(["policy"]) == want


def test_main_summarize_warns_when_found_reference_is_unusable(monkeypatch, tmp_path, write_run,
                                                              capsys):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_BASELINE=str(tmp_path / "ref"),
         P11CA_BASELINE_EXIT="2", P11CA_BASELINE_SPEC="branch",
         P11CA_REFERENCE_NOTE="main run #6")
    assert report.main(["summarize"]) == 0
    assert "reference report could not be compared" in capsys.readouterr().out


def test_main_summarize_mismatched_reference_not_compared(monkeypatch, tmp_path, capsys, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    (tmp_path / "identity.txt").write_text(
        "identity=my-check\nconfig=11111111\n", encoding="utf-8")
    base = tmp_path / "base"
    base.mkdir()
    (base / "identity.txt").write_text(
        "identity=my-check\nconfig=22222222\n", encoding="utf-8")
    out, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1",
                        P11CA_BASELINE=str(base), P11CA_BASELINE_EXIT="1",
                        P11CA_BASELINE_SPEC="branch", P11CA_REFERENCE_NOTE="main run #6")
    assert report.main(["summarize"]) == 0
    assert _outputs(out)["regressions"] == ""
    assert "different check" in summary.read_text(encoding="utf-8")
    stdout = capsys.readouterr().out
    assert "::warning" in stdout and "different check" in stdout


def test_main_policy_unusable_found_reference_passes(monkeypatch, tmp_path, capsys, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_BASELINE=str(tmp_path / "ref"),
         P11CA_BASELINE_EXIT="2", P11CA_BASELINE_SPEC="branch",
         P11CA_REFERENCE_NOTE="main run #6")
    assert report.main(["policy"]) == 0
    assert "not gating" in capsys.readouterr().out


def test_summary_first_line_is_verdict_pass(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0",
                      P11CA_FAIL_ON_FINDINGS="true")
    assert report.main(["summarize"]) == 0
    first = summary.read_text(encoding="utf-8").splitlines()[0]
    assert first == "### pkcs11-check PASS: m.so, clean"


def test_summary_first_line_is_verdict_fail_with_reason(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1},
              records=[make_test_report("a::x", "failed")])
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1",
                      P11CA_FAIL_ON_FINDINGS="true")
    assert report.main(["summarize"]) == 0
    first = summary.read_text(encoding="utf-8").splitlines()[0]
    assert "FAIL" in first
    assert "findings (fail-on-findings is true)" in first


@pytest.mark.parametrize(
    ("exit_code", "fail", "baseline_exit"),
    [
        ("0", "true", None),
        ("1", "true", None),
        ("1", "false", None),
        ("1", "auto", None),
        ("1", "true", "1"),
        ("1", "true", "0"),
    ],
)
def test_policy_and_summary_agree(monkeypatch, tmp_path, write_run, exit_code, fail,
                                  baseline_exit):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    extra: dict[str, str] = {"P11CA_EXIT_CODE": exit_code, "P11CA_FAIL_ON_FINDINGS": fail}
    if baseline_exit is not None:
        base = tmp_path / "base.json"
        base.write_text(json.dumps({"summary": {"total": 1}, "units": []}), encoding="utf-8")
        extra["P11CA_BASELINE"] = str(base)
        extra["P11CA_BASELINE_EXIT"] = baseline_exit
    _, summary = _env(monkeypatch, tmp_path, **extra)
    verdict_code, _ = report._decide_from_env(dict(os.environ))
    assert verdict_code == report.main(["policy"])
    assert report.main(["summarize"]) == 0
    first = summary.read_text(encoding="utf-8").splitlines()[0]
    if verdict_code == 0:
        assert "PASS" in first
    else:
        assert "FAIL" in first


# --- Task 2: the failed phase names itself (R1.2) ---


@pytest.mark.parametrize(
    ("outcomes", "want"),
    [
        ({"P11CA_OUTCOME_INSTALL": "failure"}, "install"),
        ({"P11CA_OUTCOME_VFETCH": "failure"}, "vectors"),
        ({"P11CA_OUTCOME_DOCTOR": "failure"}, "doctor"),
        ({"P11CA_OUTCOME_TEST": "failure"}, "test"),
        (
            {
                "P11CA_OUTCOME_INSTALL": "failure",
                "P11CA_OUTCOME_VFETCH": "failure",
                "P11CA_OUTCOME_DOCTOR": "failure",
                "P11CA_OUTCOME_TEST": "failure",
            },
            "install",
        ),
        (
            {"P11CA_OUTCOME_VFETCH": "failure", "P11CA_OUTCOME_TEST": "failure"},
            "vectors",
        ),
        (
            {"P11CA_OUTCOME_DOCTOR": "failure", "P11CA_OUTCOME_TEST": "failure"},
            "doctor",
        ),
        ({}, None),
        (
            {
                "P11CA_OUTCOME_INSTALL": "success",
                "P11CA_OUTCOME_VFETCH": "skipped",
                "P11CA_OUTCOME_DOCTOR": "success",
                "P11CA_OUTCOME_TEST": "success",
            },
            None,
        ),
    ],
)
def test_failed_phase_order(tmp_path, outcomes, want):
    env = {"P11CA_WORK_DIR": str(tmp_path), **outcomes}
    assert report.failed_phase(env) == want


def test_failed_phase_selection_zero_tests(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "test.log").write_text(
        "tool output\n0 tests selected: check marker and match\n", encoding="utf-8"
    )
    env = {"P11CA_WORK_DIR": str(tmp_path), "P11CA_OUTCOME_TEST": "success"}
    assert report.failed_phase(env) == "selection"
    # An earlier failed phase still wins over the marker.
    assert report.failed_phase(env | {"P11CA_OUTCOME_INSTALL": "failure"}) == "install"
    # Without the marker, a successful test step is no failed phase.
    (logs / "test.log").write_text("133 passed\n", encoding="utf-8")
    assert report.failed_phase(env) is None
    # The selection block points at marker and match.
    text = report.build_summary(_ctx(failed_phase="selection", failed_tail="0 tests"))
    assert "**Failed in: selection**" in text
    assert "0 tests selected: check `marker` and `match`" in text


@pytest.mark.parametrize(
    "content",
    [
        "120 tests collected\n",
        "10 tests passed\n",
        "Collected 40 tests\n",
        "0 tests were deselected\n",
    ],
)
def test_failed_phase_selection_ignores_partial_counts(tmp_path, content):
    # Only the exact run.sh marker line selects; larger counts or other
    # sentences containing "0 tests" must not report a selection failure.
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "test.log").write_text(content, encoding="utf-8")
    env = {"P11CA_WORK_DIR": str(tmp_path), "P11CA_OUTCOME_TEST": "success"}
    assert report.failed_phase(env) is None


@pytest.mark.parametrize("exit_code", ["2", "3", "42"])
def test_failed_phase_test_exit_beyond_findings(tmp_path, exit_code):
    # run.sh test mode records the tool code and exits 0, so a tool crash
    # (exit 2/3/...) arrives as outcome success + a non-0/1 exit code with
    # no marker — that run failed in test.
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "test.log").write_text("tool output, no marker here\n", encoding="utf-8")
    env = {
        "P11CA_WORK_DIR": str(tmp_path),
        "P11CA_OUTCOME_TEST": "success",
        "P11CA_EXIT_CODE": exit_code,
    }
    assert report.failed_phase(env) == "test"
    text = report.build_summary(_ctx(failed_phase="test", failed_tail="tool output"))
    assert "**Failed in: test**" in text
    assert "tool output" in text


@pytest.mark.parametrize("exit_code", ["", "0", "1", " 1 "])
def test_failed_phase_test_exit_zero_or_one_ok(tmp_path, exit_code):
    # Pass, findings, and missing exit codes are not phase failures. (Gap:
    # no existing test pins outcome success WITH an explicit 0/1 exit.)
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "test.log").write_text("tool output, no marker here\n", encoding="utf-8")
    env = {
        "P11CA_WORK_DIR": str(tmp_path),
        "P11CA_OUTCOME_TEST": "success",
        "P11CA_EXIT_CODE": exit_code,
    }
    assert report.failed_phase(env) is None


@pytest.mark.parametrize("outcome", ["skipped", "cancelled", ""])
def test_failed_phase_skipped_test_never_reports_test(tmp_path, outcome):
    # Only a step that RAN (outcome success) can fail in test; any other
    # outcome must not report test however the exit code reads.
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "test.log").write_text("tool output, no marker here\n", encoding="utf-8")
    env = {
        "P11CA_WORK_DIR": str(tmp_path),
        "P11CA_OUTCOME_TEST": outcome,
        "P11CA_EXIT_CODE": "2",
    }
    assert report.failed_phase(env) is None
    # A missing outcome is not a run either.
    assert (
        report.failed_phase({"P11CA_WORK_DIR": str(tmp_path), "P11CA_EXIT_CODE": "2"})
        is None
    )


def test_failed_phase_selection_wins_over_test_exit(tmp_path):
    # Order: the zero-selection marker still reports selection even when
    # the tool's exit code is also non-0/1.
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "test.log").write_text(
        "tool output\n0 tests selected: check marker and match\n", encoding="utf-8"
    )
    env = {
        "P11CA_WORK_DIR": str(tmp_path),
        "P11CA_OUTCOME_TEST": "success",
        "P11CA_EXIT_CODE": "2",
    }
    assert report.failed_phase(env) == "selection"


def test_summary_shows_install_tail(monkeypatch, tmp_path, capsys):
    work = tmp_path / "work"
    (work / "logs").mkdir(parents=True)
    (work / "logs" / "install.log").write_text(
        "\nERROR: No matching distribution found for pkcs11-check==9.9.9\n",
        encoding="utf-8",
    )
    _, summary = _env(
        monkeypatch, tmp_path, P11CA_EXIT_CODE="", P11CA_WORK_DIR=str(work),
        P11CA_OUTCOME_INSTALL="failure",
    )
    assert report.main(["summarize"]) == 0
    lines = summary.read_text(encoding="utf-8").splitlines()
    assert lines[0].startswith("### pkcs11-check FAIL: m.so, ")
    assert lines[2] == "**Failed in: install**"
    assert "ERROR: No matching distribution found for pkcs11-check==9.9.9" in lines
    assert "````text" in lines
    out = capsys.readouterr().out
    assert (
        "::error title=pkcs11-check install::"
        "ERROR: No matching distribution found for pkcs11-check==9.9.9" in out
    )


SELECTED_NONE = "0 tests selected: check marker and match"
NO_VECTORS = (
    "No vectors of wycheproof, acvp in /data: their tests are skipped. Run "
    "`pkcs11-check fetch-data all` to get them.\n"
)


@pytest.mark.parametrize(
    "phase, log, cause",
    [
        # The line about the vectors is no error, and it comes first.
        (
            "test",
            NO_VECTORS + "Error: --junit-file requires --output json\n",
            "Error: --junit-file requires --output json",
        ),
        # The tool wraps its messages at 80 columns.
        (
            "test",
            NO_VECTORS + "Error: --expected-failures requires --output json and no\n"
            "worker options\n\nUsage: pkcs11-check test\n",
            "Error: --expected-failures requires --output json and no worker options",
        ),
        ("selection", NO_VECTORS + SELECTED_NONE + "\n", SELECTED_NONE),
        (
            "doctor",
            "pkcs11-check doctor — /lib/x.so\n\n  ✓ module file  exists\n"
            "  ✗ PIN  incorrect for slot 0\n\nSome checks failed — fix the items above.\n",
            "PIN incorrect for slot 0",
        ),
        (
            "doctor",
            "pkcs11-check doctor — /lib/x.so\n\n  ✗ slot index  5 out of range\n"
            "  ✗ PIN  not checked\n",
            "slot index 5 out of range; PIN not checked",
        ),
        # A Windows console without this sign gets its number.
        (
            "doctor",
            "pkcs11-check doctor ? C:/x.dll\n\n  \\u2717 PIN  incorrect for slot 0\n",
            "PIN incorrect for slot 0",
        ),
        # With several tokens the test step checks the PINs itself.
        (
            "test",
            "Warning: test data differ\nWorkers: 2 (a, b)\n"
            "✗ PIN incorrect for slot 0 — run `pkcs11-check doctor`\n",
            "PIN incorrect for slot 0 — run `pkcs11-check doctor`",
        ),
        (
            "test",
            "Workers: 2 (a, b)\n✗ worker b:\n✗ PIN incorrect for slot 0\n",
            "worker b: PIN incorrect for slot 0",
        ),
        (
            "install",
            "Collecting pkcs11-check==99\nERROR: No matching distribution found\n",
            "ERROR: No matching distribution found",
        ),
        ("vectors", "::error::fetch-data failed for: acvp\n", "fetch-data failed for: acvp"),
        # Nothing looks like an error: the first line, as before.
        ("test", "\nsomething odd\nand more\n", "something odd"),
        ("test", "", "test did not run (no log captured)"),
    ],
)
def test_annotation_names_the_cause(phase, log, cause):
    assert report.failure_cause(phase, log) == cause


def test_annotation_of_a_run_without_vectors(monkeypatch, tmp_path, capsys):
    work = tmp_path / "work"
    (work / "logs").mkdir(parents=True)
    (work / "logs" / "test.log").write_text(
        NO_VECTORS + "Error: --junit-file requires --output json\n", encoding="utf-8"
    )
    _env(
        monkeypatch, tmp_path, P11CA_EXIT_CODE="2", P11CA_WORK_DIR=str(work),
        P11CA_OUTCOME_TEST="success",
    )
    assert report.main(["summarize"]) == 0
    out = capsys.readouterr().out
    assert "::error title=pkcs11-check test::Error: --junit-file requires" in out


def test_summary_tail_is_fenced_and_bounded(tmp_path):
    log = tmp_path / "big.log"
    log.write_text("".join(f"line {i}\n" for i in range(500)), encoding="utf-8")
    assert report.log_tail(log).splitlines() == [f"line {i}" for i in range(480, 500)]
    assert report.log_tail(tmp_path / "missing.log") == ""
    text = report.build_summary(_ctx(failed_phase="test", failed_tail="first\n```\nlast"))
    lines = text.splitlines()
    opener = lines.index("````text")
    closer = lines.index("````", opener + 1)
    assert "```" in lines[opener + 1 : closer]
    nastier = report.build_summary(_ctx(failed_phase="test", failed_tail="````evil"))
    assert "`````text" in nastier.splitlines()


# --- Task 3: failing tests grouped by function (R1.3) ---


def test_failing_groups_strip_parameters(tmp_path, write_run):
    write_run(
        tmp_path,
        summary={"failed": 4, "total": 4},
        records=[
            make_test_report("t.py::test_a[1]", "failed"),
            make_test_report("t.py::test_a[2]", "failed"),
            make_test_report("t.py::test_nested[x[0]]", "failed"),
            make_test_report("plain.py::test_plain", "failed"),
        ],
    )
    got = report.failing_groups(tmp_path / "report.jsonl", tmp_path / "results.json")
    assert ("t.py::test_a", 2, "failed") in got
    assert got == [
        ("t.py::test_a", 2, "failed"),
        ("plain.py::test_plain", 1, "failed"),
        ("t.py::test_nested", 1, "failed"),
    ]


def test_failing_groups_crashes_first(tmp_path, write_run):
    write_run(
        tmp_path,
        summary={"failed": 4, "total": 5},
        units=[
            {"target": "hang.py", "status": "crashed"},
            {"target": "t.py::test_b", "status": "timeout"},
        ],
        records=[
            make_test_report("t.py::test_a[1]", "failed"),
            make_test_report("t.py::test_a[2]", "failed"),
            make_test_report("t.py::test_a[3]", "failed"),
            make_test_report("t.py::test_b", "failed"),
        ],
    )
    got = report.failing_groups(tmp_path / "report.jsonl", tmp_path / "results.json")
    assert got == [
        ("hang.py", 1, "crashed"),
        ("t.py::test_b", 1, "timeout"),
        ("t.py::test_a", 3, "failed"),
    ]


def test_failing_groups_phases_of_one_test_count_once(tmp_path, write_run):
    # A test whose call fails and whose teardown also errors writes two failed
    # records; it is one failing test, not two.
    write_run(
        tmp_path,
        summary={"failed": 1, "total": 1},
        records=[
            make_test_report("t.py::test_flaky_close", "failed", when="call"),
            make_test_report("t.py::test_flaky_close", "failed", when="teardown"),
        ],
    )
    assert report.failing_groups(tmp_path / "report.jsonl", tmp_path / "results.json") == [
        ("t.py::test_flaky_close", 1, "failed")
    ]


def test_failing_groups_record_and_unit_same_test_counts_once(tmp_path, write_run):
    # A test present in both sources (failed record + timeout unit) counts once;
    # the unit status only raises the group's worst status.
    write_run(
        tmp_path,
        summary={"failed": 1, "timeout": 1, "total": 1},
        units=[{"target": "t.py::test_b", "status": "timeout"}],
        records=[make_test_report("t.py::test_b", "failed")],
    )
    assert report.failing_groups(tmp_path / "report.jsonl", tmp_path / "results.json") == [
        ("t.py::test_b", 1, "timeout")
    ]


def test_failing_groups_bounded(tmp_path, write_run):
    write_run(
        tmp_path,
        summary={"failed": 10000, "total": 10000},
        records=[
            make_test_report(f"t.py::test_f{i}[{j}]", "failed")
            for i in range(1000)
            for j in range(10)
        ],
    )
    got = report.failing_groups(tmp_path / "report.jsonl", tmp_path / "results.json")
    assert len(got) == 20
    assert all(count == 10 for _, count, _ in got)
    full = report.failing_groups(tmp_path / "report.jsonl", tmp_path / "results.json", limit=None)
    assert len(full) == 1000
    text = report.build_summary(_ctx(failing=full))
    group_lines = [line for line in text.splitlines() if line.startswith("- `t.py::")]
    assert len(group_lines) == 20
    assert "… and 980 more functions" in text
    # Review focus: 10,000 failures in one function stay one bounded group.
    write_run(
        tmp_path,
        summary={"failed": 10000, "total": 10000},
        records=[make_test_report(f"t.py::test_big[{j}]", "failed") for j in range(10000)],
    )
    assert report.failing_groups(tmp_path / "report.jsonl", tmp_path / "results.json") == [
        ("t.py::test_big", 10000, "failed")
    ]


@pytest.mark.parametrize("content", [None, ""])
def test_summary_missing_log_says_not_run(monkeypatch, tmp_path, capsys, content):
    work = tmp_path / "work"
    (work / "logs").mkdir(parents=True)
    if content is not None:
        (work / "logs" / "install.log").write_text(content, encoding="utf-8")
    _, summary = _env(
        monkeypatch, tmp_path, P11CA_EXIT_CODE="", P11CA_WORK_DIR=str(work),
        P11CA_OUTCOME_INSTALL="failure",
    )
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "**Failed in: install**" in text
    assert "did not run" in text
    assert "::error title=pkcs11-check install::" in capsys.readouterr().out


# --- reference output: why there is (or is not) a usable reference (R1.4, R1.5) --------


@pytest.mark.parametrize(
    ("spec", "lookup", "mismatch", "baseline", "exit_code", "download", "want"),
    [
        ("", "", "", "", "", "", ""),
        ("", "", "", "/b/results.json", "0", "", ""),
        ("branch", "none-first-run", "", "", "", "", "none-first-run"),
        ("branch", "none-identity-changed", "", "", "", "", "none-identity-changed"),
        ("branch", "none-no-permission", "", "", "", "", "none-no-permission"),
        ("branch", "none-rate-limited", "", "", "", "", "none-rate-limited"),
        ("branch", "none-error", "", "", "", "", "none-error"),
        ("branch", "", "different check", "/b", "1", "", "mismatch"),
        ("branch", "", "", "/b/results.json", "0", "", "compared"),
        ("branch", "", "", "/b/results.json", "1", "", "compared"),
        ("branch", "", "", "", "", "failure", "unusable"),
        ("branch", "", "", "/b/results.json", "2", "", "unusable"),
        ("branch", "", "", "", "", "", "none-error"),
    ],
)
def test_reference_status_table(spec, lookup, mismatch, baseline, exit_code, download, want):
    assert report.reference_status(
        spec=spec, lookup=lookup, mismatch=mismatch, baseline=baseline,
        baseline_exit=exit_code, download=download,
    ) == want


def test_report_reference_compared_and_unusable(monkeypatch, tmp_path, write_run):
    cases = [
        ("compared", {"P11CA_BASELINE_EXIT": "0"}, "compared"),
        ("unusable-download", {"P11CA_BASELINE": "", "P11CA_REFERENCE_DOWNLOAD": "failure"},
         "unusable"),
        ("unusable-invalid", {"P11CA_BASELINE_EXIT": "2"}, "unusable"),
    ]
    for name, extra, want in cases:
        case = tmp_path / name
        case.mkdir()
        write_run(case, summary={"failed": 1, "total": 1})
        env = {
            "P11CA_EXIT_CODE": "1", "P11CA_BASELINE": str(case / "ref"),
            "P11CA_BASELINE_EXIT": "0", "P11CA_BASELINE_SPEC": "branch",
            "P11CA_REFERENCE_NOTE": "main run #6", "P11CA_REFERENCE_STATUS": "",
        } | extra
        out, _ = _env(monkeypatch, case, **env)
        assert report.main(["summarize"]) == 0
        assert _outputs(out)["reference"] == want, name


def test_report_reference_passes_lookup_status_through(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    out, _ = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_BASELINE="",
                  P11CA_BASELINE_SPEC="branch",
                  P11CA_REFERENCE_NOTE="no reference (none found)",
                  P11CA_REFERENCE_STATUS="none-first-run")
    assert report.main(["summarize"]) == 0
    assert _outputs(out)["reference"] == "none-first-run"


def test_report_reference_mismatch(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    (tmp_path / "identity.txt").write_text(
        "identity=my-check\nconfig=11111111\n", encoding="utf-8")
    base = tmp_path / "base"
    base.mkdir()
    (base / "identity.txt").write_text(
        "identity=my-check\nconfig=22222222\n", encoding="utf-8")
    out, _ = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1",
                  P11CA_BASELINE=str(base), P11CA_BASELINE_EXIT="1",
                  P11CA_BASELINE_SPEC="branch", P11CA_REFERENCE_NOTE="main run #6",
                  P11CA_REFERENCE_STATUS="")
    assert report.main(["summarize"]) == 0
    assert _outputs(out)["reference"] == "mismatch"


def test_report_reference_empty_without_keyword_baseline(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    out, _ = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1",
                  P11CA_BASELINE=str(tmp_path / "base.json"), P11CA_BASELINE_EXIT="0",
                  P11CA_BASELINE_SPEC="")
    assert report.main(["summarize"]) == 0
    assert _outputs(out)["reference"] == ""


def test_missing_actions_read_is_error_annotation_but_exit_0(
    monkeypatch, tmp_path, write_run, capsys
):
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    out, _ = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_BASELINE="",
                  P11CA_BASELINE_SPEC="branch",
                  P11CA_REFERENCE_NOTE="no reference (token lacks actions: read (HTTP 403))",
                  P11CA_REFERENCE_STATUS="none-no-permission")
    assert report.main(["summarize"]) == 0
    assert _outputs(out)["reference"] == "none-no-permission"
    err = capsys.readouterr().out
    assert "::error title=pkcs11-check reference::" in err
    assert "actions: read" in err


# --- Task 5: per-call headers and a PIN-less notice (R1.6, R1.7) ---


@pytest.mark.parametrize(
    ("call", "artifact", "module", "want"),
    [
        ("1", "provider-new", "/w/build/libfoo.so",
         "### pkcs11-check PASS: provider-new, clean"),
        ("2", "", "/w/build/libfoo.so", "### pkcs11-check PASS: libfoo.so (call 2), clean"),
    ],
)
def test_header_has_call_number_and_name(monkeypatch, tmp_path, write_run, call, artifact,
                                         module, want):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0", P11CA_PIN_SET="true",
                      P11CA_CALL=call, P11CA_ARTIFACT_NAME=artifact, P11CA_MODULE=module)
    assert report.main(["summarize"]) == 0
    headers = [line for line in summary.read_text(encoding="utf-8").splitlines()
               if line.startswith("#")]
    assert headers == [want]


def test_two_calls_same_module_distinct_headers():
    first = report.build_summary(_ctx(call_number="1", module="/w/libfoo.so"))
    second = report.build_summary(_ctx(call_number="2", module="/w/libfoo.so"))
    assert [text.splitlines()[0] for text in (first, second)] == [
        "### pkcs11-check PASS: libfoo.so",
        "### pkcs11-check PASS: libfoo.so (call 2)",
    ]


NOTICE = (
    "> **PIN-less run:** empty `pin` input and no job `P11TEST_PIN`; "
    "login-dependent tests skip."
)


@pytest.mark.parametrize(("pin_set", "job_pin_set"), [("false", "false"), ("", "")])
def test_pinless_notice(monkeypatch, tmp_path, write_run, pin_set, job_pin_set):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0",
                      P11CA_PIN_SET=pin_set, P11CA_JOB_PIN_SET=job_pin_set)
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert NOTICE in text
    assert len([line for line in text.splitlines() if "PIN-less run" in line]) == 1


@pytest.mark.parametrize(
    ("pin_set", "job_pin_set"),
    [("false", "true"), ("", "true"), ("true", "false"), ("true", ""), ("true", "true")],
)
def test_no_pinless_notice_when_job_pin_set(monkeypatch, tmp_path, write_run, pin_set,
                                            job_pin_set):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0",
                      P11CA_PIN_SET=pin_set, P11CA_JOB_PIN_SET=job_pin_set)
    assert report.main(["summarize"]) == 0
    assert "PIN-less run" not in summary.read_text(encoding="utf-8")


def test_verdict_json_written(monkeypatch, tmp_path, write_run):
    # R3.7: summarize leaves verdict.json (code, message, reference status)
    # in the report dir for the rollup to read.
    write_run(tmp_path, summary={"failed": 1, "total": 1})
    _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="true")
    assert report.main(["summarize"]) == 0
    assert json.loads((tmp_path / "verdict.json").read_text(encoding="utf-8")) == {
        "code": 1,
        "message": "findings (fail-on-findings is true)",
        "reference": "",
    }
    # The reference status rides along when a keyword baseline was used.
    _env(
        monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="true",
        P11CA_BASELINE_SPEC="branch:main", P11CA_REFERENCE_STATUS="none-first-run",
        P11CA_REFERENCE_NOTE="no reference (none in the last 3 trusted runs)",
    )
    assert report.main(["summarize"]) == 0
    doc = json.loads((tmp_path / "verdict.json").read_text(encoding="utf-8"))
    assert doc["reference"] == "none-first-run"
    assert doc["code"] == 0


# --- v1.1.0 Task 1: loud crash signals when crashes don't gate ---


def test_non_gating_crashes_warn_when_fail_on_findings_false(
    monkeypatch, tmp_path, write_run, capsys
):
    write_run(
        tmp_path,
        summary={"crashed": 3, "timeout": 1, "total": 5},
        units=[
            {"target": "/w/pkcs11_check/testcases/test_segv.py", "status": "crashed",
             "returncode": 11},
            {"target": "/w/pkcs11_check/testcases/test_abrt.py", "status": "crashed",
             "returncode": 6},
            {"target": "/w/pkcs11_check/testcases/test_rc.py", "status": "crashed",
             "returncode": 3},
            {"target": "/w/pkcs11_check/testcases/test_hang.py", "status": "timeout"},
            {"target": "/w/pkcs11_check/testcases/test_cl.py", "status": "crash_limited",
             "returncode": 0},
        ],
    )
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1",
                      P11CA_FAIL_ON_FINDINGS="false")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    banner = ("⚠ 5 crashed/timed-out units — not gating because "
              "fail-on-findings is false")
    assert banner in text
    assert text.index("crashed/timed-out units") < text.index("| passed | failed |")
    out = capsys.readouterr().out
    # GitHub shows at most 10 warnings of a step, so all of them share one.
    assert out.count("::warning title=pkcs11-check crashed units::") == 1
    assert "test_segv.py (SIGSEGV)" in out
    assert "test_abrt.py (SIGABRT)" in out
    assert "test_rc.py (rc=3)" in out
    assert "test_hang.py (timeout)" in out
    assert "test_cl.py (crash_limited)" in out
    # No exit-code changes: findings still pass the policy.
    assert report.main(["policy"]) == 0


def test_non_gating_crashes_warn_when_no_baseline_reference(
    monkeypatch, tmp_path, write_run, capsys
):
    write_run(
        tmp_path,
        summary={"crashed": 1, "total": 1},
        units=[{"target": "/w/pkcs11_check/testcases/test_segv.py", "status": "crashed",
                "returncode": 11}],
    )
    _, summary = _env(
        monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="true",
        P11CA_BASELINE="", P11CA_BASELINE_SPEC="branch",
        P11CA_REFERENCE_NOTE="no reference (none found)",
    )
    assert report.main(["summarize"]) == 0
    assert ("⚠ 1 crashed/timed-out units — not gating because "
            "no baseline reference was found") in summary.read_text(encoding="utf-8")
    assert ("::warning title=pkcs11-check crashed units::"
            "test_segv.py (SIGSEGV)") in capsys.readouterr().out
    assert report.main(["policy"]) == 0


@pytest.mark.parametrize("fail", ["auto", "true"])
def test_crashes_silent_when_gating_normally(monkeypatch, tmp_path, write_run, capsys,
                                             fail):
    write_run(
        tmp_path,
        summary={"crashed": 1, "total": 1},
        units=[{"target": "testcases/test_x.py", "status": "crashed", "returncode": 11}],
    )
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1",
                      P11CA_FAIL_ON_FINDINGS=fail)
    assert report.main(["summarize"]) == 0
    assert "not gating because" not in summary.read_text(encoding="utf-8")
    assert "pkcs11-check crashed units" not in capsys.readouterr().out


def test_no_crash_signals_without_bad_units(monkeypatch, tmp_path, write_run, capsys):
    write_run(tmp_path, summary={"failed": 1, "total": 1},
              records=[make_test_report("a::x", "failed")])
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1",
                      P11CA_FAIL_ON_FINDINGS="false")
    assert report.main(["summarize"]) == 0
    assert "not gating because" not in summary.read_text(encoding="utf-8")
    assert "pkcs11-check crashed units" not in capsys.readouterr().out


def test_crashed_unit_details_signals_and_shape_tolerance(write_run, tmp_path):
    write_run(tmp_path, units=[
        {"target": "a.py", "status": "crashed", "returncode": 11},
        {"target": "b.py", "status": "crashed", "returncode": 6},
        {"target": "c.py", "status": "crashed", "returncode": 139},
        {"target": "d.py", "status": "timeout", "returncode": 11},
        {"target": "e.py", "status": "crashed"},
        {"target": "f.py", "status": "crashed", "returncode": True},
        {"target": "h.py", "status": "crash_limited", "returncode": 0},
        {"target": "i.py", "status": "crash_limited", "returncode": 11},
        {"target": "j.py", "status": "crashed", "returncode": 0},
        {"target": "g.py", "status": "passed", "returncode": 11},
        {"status": "crashed", "returncode": 11},
        "not-a-dict",
    ])
    assert report.crashed_unit_details(tmp_path / "results.json") == [
        ("a.py", "SIGSEGV"),
        ("b.py", "SIGABRT"),
        ("c.py", "rc=139"),
        ("d.py", "timeout"),
        ("e.py", "crashed"),
        ("f.py", "crashed"),
        ("h.py", "crash_limited"),
        ("i.py", "crash_limited"),
        ("j.py", "crashed"),
    ]
    assert report.crashed_unit_details(tmp_path / "missing.json") == []


@pytest.mark.parametrize(
    ("mode", "ref_missing", "want"),
    [
        ("false", False, "fail-on-findings is false"),
        (False, False, "fail-on-findings is false"),
        ("true", True, "no baseline reference was found"),
        ("false", True, "no baseline reference was found"),
        ("true", False, None),
        ("auto", False, None),
        (True, False, None),
    ],
)
def test_non_gating_crash_reason(mode, ref_missing, want):
    assert report.non_gating_crash_reason(mode, ref_missing) == want


# --- v1.1.0 Task 2: structured crash details in the summary ---


def test_strip_ansi_removes_escape_sequences():
    assert report.strip_ansi("\x1b[31mred\x1b[0m plain") == "red plain"
    assert report.strip_ansi("\x1b[1;32mok\x1b[0m") == "ok"
    assert report.strip_ansi("no escapes") == "no escapes"


def test_strip_ansi_removes_full_escape_set():
    # tput/ncurses sgr0 shape: charset select + bare SGR reset.
    assert report.strip_ansi("\x1b(B\x1b[mplain") == "plain"
    # OSC 8 hyperlink (BEL-terminated), open + close.
    assert (
        report.strip_ansi("\x1b]8;;https://example.com\x07link\x1b]8;;\x07")
        == "link"
    )
    # Bare ESC + Fp byte (save cursor).
    assert report.strip_ansi("\x1b7saved") == "saved"
    # Leftover carriage return stripped, newline kept.
    assert report.strip_ansi("line1\r\nline2") == "line1\nline2"


def test_crash_detail_rows_tests_and_stderr(write_run, tmp_path):
    write_run(tmp_path, units=[
        {"target": "a.py", "status": "crashed", "returncode": 11,
         "tests": [
             {"nodeid": "a.py::t1", "outcome": "crashed"},
             {"nodeid": "a.py::t2", "outcome": "timeout"},
             {"nodeid": "a.py::t3", "outcome": "crash_limited"},
             {"nodeid": "a.py::ok", "outcome": "passed"},
             {"nodeid": "a.py::f", "outcome": "failed"},
             {"nodeid": 123, "outcome": "crashed"},
             {"outcome": "crashed"},
             "not-a-dict",
         ],
         "stderr": "boom\ntraceback line\n"},
        {"target": "b.py", "status": "passed"},
        {"status": "crashed", "returncode": 11},
        "not-a-dict",
    ])
    assert report.crash_detail_rows(tmp_path / "results.json") == [
        ("a.py", "SIGSEGV", ["a.py::t1", "a.py::t2", "a.py::t3"],
         ["boom", "traceback line"]),
    ]
    assert report.crash_detail_rows(tmp_path / "missing.json") == []


def test_crash_details_block_lists_units_with_tests_and_stderr(
    monkeypatch, tmp_path, write_run
):
    write_run(
        tmp_path,
        summary={"crashed": 1, "timeout": 1, "total": 2},
        units=[
            {"target": "/w/pkcs11_check/testcases/test_segv.py", "status": "crashed",
             "returncode": 11,
             "tests": [{"nodeid": "test_segv.py::test_x", "outcome": "crashed"}],
             "stderr": "\x1b[31mFatal Python error\x1b[0m\nSegmentation fault\n"},
            {"target": "/w/pkcs11_check/testcases/test_hang.py", "status": "timeout",
             "tests": [{"nodeid": "test_hang.py::test_y", "outcome": "timeout"}]},
        ],
    )
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1",
                      P11CA_FAIL_ON_FINDINGS="true")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "#### Crashed or timed out (2)" in text
    assert "`test_segv.py` (SIGSEGV)" in text
    assert "`test_hang.py` (timeout)" in text
    assert "`test_segv.py::test_x`" in text
    assert "`test_hang.py::test_y`" in text
    assert "Fatal Python error" in text
    assert "\x1b" not in text
    # A crash is worse than a failed test, so it comes first.
    assert text.index("Crashed or timed out (2)") < text.index("#### Failed tests")
    # No exit-code changes: findings still gate the policy.
    assert report.main(["policy"]) == 1


def test_crash_details_block_absent_without_bad_units(monkeypatch, tmp_path, write_run):
    write_run(tmp_path, summary={"failed": 1, "total": 1},
              records=[make_test_report("a::x", "failed")])
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1")
    assert report.main(["summarize"]) == 0
    assert "Crashed or timed out" not in summary.read_text(encoding="utf-8")
    assert "Crashed or timed out" not in report.build_summary(_ctx())


def test_crash_details_missing_stderr_skipped_silently(monkeypatch, tmp_path, write_run):
    write_run(
        tmp_path,
        summary={"crashed": 3, "total": 3},
        units=[
            {"target": "a.py", "status": "crashed", "returncode": 11},
            {"target": "b.py", "status": "crashed", "returncode": 6, "stderr": ""},
            {"target": "c.py", "status": "crashed", "returncode": 6, "stderr": ["x"]},
        ],
    )
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "#### Crashed or timed out (3)" in text
    assert "`a.py` (SIGSEGV)" in text
    # No other section in this minimal run emits a fence; absent stderr adds none.
    assert "````" not in text


def test_crash_details_caps_ids_and_stderr(write_run, tmp_path):
    ids = [{"nodeid": f"a.py::t{i}", "outcome": "crash_limited"} for i in range(25)]
    write_run(tmp_path, units=[
        {"target": "a.py", "status": "crash_limited", "returncode": 0,
         "tests": ids, "stderr": "\n".join(f"line {i}" for i in range(15)) + "\n"},
    ])
    (target, signal, tests, stderr) = report.crash_detail_rows(
        tmp_path / "results.json")[0]
    assert (target, signal) == ("a.py", "crash_limited")
    text = report.build_summary(_ctx(crash_details=[(target, signal, tests, stderr)]))
    assert "`a.py::t19`" in text
    assert "`a.py::t20`" not in text
    assert "… and 5 more tests" in text
    assert "line 5" in text
    assert "line 4" not in text


def test_crash_details_includes_crash_limited(monkeypatch, tmp_path, write_run):
    write_run(
        tmp_path,
        summary={"total": 1},
        units=[{"target": "a.py", "status": "crash_limited", "returncode": 0}],
    )
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "#### Crashed or timed out (1)" in text
    assert "`a.py` (crash_limited)" in text


def test_a_caught_crash_that_does_not_gate_is_loud(monkeypatch, tmp_path, write_run, capsys):
    write_run(tmp_path, summary={"failed": 3, "total": 9, "child_crash": 2, "child_timeout": 1},
              units=[{"target": "testcases/test_x.py", "status": "failed"}])
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="false")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "⚠ 3 crashes or timeouts" in text and "fail-on-findings is false" in text
    assert "2 failed tests with a crash" in text and "1 failed test that hung" in text
    assert "::warning title=pkcs11-check crashed units::" in capsys.readouterr().out


def test_a_noisy_crash_run_keeps_its_page(monkeypatch, tmp_path, write_run, capsys):
    """GitHub drops the whole summary of a step that is larger than 1 MiB."""
    units = [
        {"target": f"/w/pkcs11_check/testcases/test_{n}.py", "status": "crashed",
         "returncode": 11, "stderr": "\n".join("é" * 9000 for _ in range(12)),
         "tests": [{"nodeid": f"test_{n}.py::test_{m}[{'x' * 900}]", "outcome": "crashed"}
                   for m in range(40)]}
        for n in range(130)
    ]
    write_run(tmp_path, summary={"crashed": 130, "passed": 7, "total": 137}, units=units)
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="1", P11CA_FAIL_ON_FINDINGS="false")
    assert report.main(["summarize"]) == 0
    text = summary.read_text(encoding="utf-8")
    assert len(text.encode("utf-8")) < 1024 * 1024
    assert text.startswith("### pkcs11-check PASS: m.so")
    assert "| 7 | 0 | 130 |" in text
    assert "#### Crashed or timed out (130)" in text
    assert "more, see `results.json` in the report" in text
    assert text.count("<details>") == text.count("</details>")
    assert sum(line.strip().startswith("````") for line in text.splitlines()) % 2 == 0
    warnings = [line for line in capsys.readouterr().out.splitlines() if "::warning" in line]
    assert len(warnings) <= 10


def test_a_summary_that_is_too_long_is_cut_and_stays_valid_markdown():
    text = "### head\n\n<details><summary>x</summary>\n\n````text\n" + "ä" * 50 + "\n" * 3
    text += "line\n" * 5000 + "````\n\n</details>\n"
    cut = report.fit_summary(text, 2000)
    assert len(cut.encode("utf-8")) <= 2000
    assert cut.startswith("### head")
    assert cut.count("````") == 2 and cut.count("<details>") == cut.count("</details>") == 1
    assert "too long" in cut.splitlines()[-1]
    assert report.fit_summary("short\n", 2000) == "short\n"


@pytest.mark.parametrize(
    ("marker", "match", "want"),
    [
        ("", "test_rsa or test_ec", "tests: `test_rsa or test_ec`"),
        ("not slow", "test_rsa", "tests: `not slow`, `test_rsa`"),
        ("smoke", "", "tests: `smoke`"),
        ("", "", "tests: all"),
    ],
)
def test_the_summary_names_the_whole_selection(
    monkeypatch, tmp_path, write_run, marker, match, want
):
    write_run(tmp_path, summary={"passed": 1, "total": 1})
    _, summary = _env(monkeypatch, tmp_path, P11CA_EXIT_CODE="0", P11CA_MARKER=marker,
                      P11CA_MATCH=match)
    assert report.main(["summarize"]) == 0
    assert f"{want} ·" in summary.read_text(encoding="utf-8")
