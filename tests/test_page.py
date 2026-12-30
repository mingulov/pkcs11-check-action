"""The page that pkcs11-check makes, and the short frame around it in the job summary."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

import page
import pytest

import report
from conftest import _write_run, make_test_report


@pytest.fixture
def tool(tmp_path):
    """A pkcs11-check whose report command does what the test says, and notes its arguments."""

    def make(body: str) -> str:
        folder = tmp_path / "bin"
        folder.mkdir(exist_ok=True)
        script = folder / "pkcs11-check-report"
        script.write_text(
            f"#!{sys.executable}\nimport json, sys\nfrom pathlib import Path\n"
            f"Path({str(tmp_path / 'argv.json')!r}).write_text(json.dumps(sys.argv[1:]))\n"
            f"out = Path(sys.argv[sys.argv.index('--output') + 1])\n{body}\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return str(folder / "pkcs11-check")

    return make


def _run_folder(path: Path, **more: object) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return _write_run(path, summary={"passed": 1, "total": 1}, **more)


def _make(tmp_path: Path, binary: str, **more: str) -> list[str]:
    env = {"P11CA_BIN": binary, "P11CA_REPORT_DIR": str(tmp_path / "report")}
    page.make(env | more)
    return json.loads((tmp_path / "argv.json").read_text(encoding="utf-8"))


pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the fake tool is a script")


def test_the_page_is_the_one_of_the_tool(tmp_path, tool, capsys):
    folder = _run_folder(tmp_path / "report")
    argv = _make(tmp_path, tool("out.write_text('## m.so\\n')"), P11CA_NAME="-my module")
    assert argv == ["page", str(folder), "--output", str(folder / "page.md"), "--name=-my module"]
    assert (folder / "page.md").read_text(encoding="utf-8") == "## m.so\n"
    assert capsys.readouterr().out == ""


def test_a_page_that_fails_is_a_warning_and_leaves_nothing(tmp_path, tool, capsys):
    folder = _run_folder(tmp_path / "report")
    _make(tmp_path, tool("out.write_text('## half')\nraise SystemExit('no more disk')"))
    assert not (folder / "page.md").exists()
    said = capsys.readouterr().out
    assert said.startswith("::warning title=pkcs11-check page::") and "no more disk" in said


def test_a_missing_tool_is_a_warning(tmp_path, capsys):
    _run_folder(tmp_path / "report")
    env = {"P11CA_BIN": str(tmp_path / "no"), "P11CA_REPORT_DIR": str(tmp_path / "report")}
    assert page.make(env) is False
    assert "::warning" in capsys.readouterr().out


def test_a_page_that_takes_too_long_is_ended(tmp_path, tool, monkeypatch, capsys):
    folder = _run_folder(tmp_path / "report")
    monkeypatch.setattr(page, "_SECONDS", 0.5)
    _make(tmp_path, tool("import time; time.sleep(60)"))
    assert not (folder / "page.md").exists()
    assert "timed out" in capsys.readouterr().out


def test_without_results_the_tool_is_not_asked(tmp_path, tool):
    (tmp_path / "report").mkdir()
    env = {"P11CA_BIN": tool(""), "P11CA_REPORT_DIR": str(tmp_path / "report")}
    assert page.make(env) is False
    assert not (tmp_path / "argv.json").exists()


@pytest.mark.parametrize("given", ["before", "before/results.json"])
def test_the_earlier_report_is_a_folder_or_its_results(tmp_path, tool, given):
    _run_folder(tmp_path / "report")
    before = _run_folder(tmp_path / "before")
    argv = _make(
        tmp_path, tool(""), P11CA_BEFORE=str(tmp_path / given), P11CA_BEFORE_NAME="v1.2.0"
    )
    assert argv[-3:] == ["--before", str(before), "--before-name=v1.2.0"]


def test_a_report_of_another_check_or_without_results_is_not_compared(tmp_path, tool):
    folder = _run_folder(tmp_path / "report")
    before = _run_folder(tmp_path / "before")
    (folder / "identity.txt").write_text("identity=a\nconfig=1\npin=yes\n", encoding="utf-8")
    (before / "identity.txt").write_text("identity=a\nconfig=2\npin=yes\n", encoding="utf-8")
    given = {"P11CA_BEFORE": str(before)}
    assert "--before" not in _make(tmp_path, tool(""), **given, P11CA_BEFORE_SPEC="release")
    assert "--before" in _make(tmp_path, tool(""), **given)  # a path is what the user wants
    assert "--before" not in _make(tmp_path, tool(""), P11CA_BEFORE=str(tmp_path / "none"))


# --- the job summary around the page ---

PAGE = "## m.so\n\n5 passed · 1 failed\n\n### Problems: 1 cause for 1 test\n\n- **high** · bad\n"


def _summary(monkeypatch, tmp_path: Path, **values: str) -> str:
    folder = _run_folder(
        tmp_path / "report", records=[make_test_report("t.py::test_x", "failed")]
    )
    (folder / "page.md").write_text(PAGE, encoding="utf-8")
    out = tmp_path / "summary.md"
    env = {
        "P11CA_REPORT_DIR": str(folder), "GITHUB_STEP_SUMMARY": str(out), "P11CA_EXIT_CODE": "1",
        "P11CA_MODULE": "/x/m.so", "P11CA_SLOT": "0", "P11CA_FAIL_ON_FINDINGS": "auto",
    }
    for key, value in (env | values).items():
        monkeypatch.setenv(key, value)
    assert report.main(["summarize"]) == 0
    return out.read_text(encoding="utf-8")


@pytest.mark.parametrize(("exit_code", "is_named"), [("1", True), ("0", False)])
def test_a_regression_that_the_page_does_not_show_is_named(
    monkeypatch, tmp_path, exit_code, is_named
):
    """The gate counts a passed test that is skipped now. For the page it is only not run."""
    before = _run_folder(tmp_path / "before")
    lost = [{"target": "t.py::test_y", "number": 1, "baseline": "passed", "current": "skipped"}]
    doc = {"verdict": "regressions" if is_named else "no-regressions",
           "no_longer_passing": lost if is_named else []}
    _run_folder(tmp_path / "report")
    (tmp_path / "report" / "baseline-compare.json").write_text(json.dumps(doc), encoding="utf-8")
    text = _summary(
        monkeypatch, tmp_path, P11CA_BASELINE=str(before), P11CA_BASELINE_EXIT=exit_code
    )
    assert ("`t.py::test_y`: skipped" in text) is is_named


def test_the_summary_is_the_verdict_and_then_the_page(monkeypatch, tmp_path):
    text = _summary(monkeypatch, tmp_path, P11CA_SUMMARY="full")
    assert text.startswith("## pkcs11-check PASS: m.so")
    assert text.endswith(PAGE.partition("\n\n")[2])
    assert text.count("m.so") == 2  # the title, and the line with the settings
    # What the page has already is not here a second time.
    assert "| passed |" not in text and "Failed tests" not in text and "test_x" not in text


def test_changes_since_the_baseline_are_shown_only_beside_another_comparison(
    monkeypatch, tmp_path
):
    base = _run_folder(tmp_path / "base")
    monkeypatch.setattr(
        report, "read_changes", lambda _path: report.Changes(failing=["t.py::test_x"])
    )
    given = {"P11CA_BASELINE": str(base), "P11CA_BASELINE_EXIT": "1"}
    text = _summary(monkeypatch, tmp_path, **given)
    assert "Compared with" in text and "Newly failing" not in text
    text = _summary(monkeypatch, tmp_path, **given, P11CA_SINCE="release")
    assert "The changed tests since the baseline" in text and "Newly failing (1)" in text


def test_the_summary_says_when_there_is_nothing_to_show_the_changes_since(monkeypatch, tmp_path):
    text = _summary(
        monkeypatch, tmp_path, P11CA_SINCE="release", P11CA_SINCE_NOTE="no reference (none)"
    )
    assert "No changes since `release` to show: no reference (none)" in text


def test_the_known_failures_stay_with_the_action(monkeypatch, tmp_path):
    known = report.Known(reviewed=True, unlisted=1)
    monkeypatch.setattr(report, "read_known", lambda *_: known)
    assert "Not in the list of known failures (1)" in _summary(monkeypatch, tmp_path)
