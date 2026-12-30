"""Tool venv cache key, reuse gate, and plan/check CLI (scripts/toolcache.py)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import toolcache
from conftest import needs_pip

KEY_RE = re.compile(
    r"^p11ca-tool-[a-z0-9-]+-[a-z0-9-]+-py\d+\.\d+-[0-9a-f]{16}-[0-9a-f]{8}$")


def key(**overrides) -> str:
    args = {
        "os": "Linux", "arch": "X64", "py_version": "3.13",
        "tool_spec": "pkcs11-check", "resolved_hash": "abc123",
        "runner_temp": "/tmp/runner-temp", "base_prefix": "",
    } | overrides
    return toolcache.cache_key(
        args["os"], args["arch"], args["py_version"], args["tool_spec"],
        args["resolved_hash"], args["runner_temp"], args["base_prefix"],
    )


def test_key_has_no_path(tmp_path):
    got = key()
    assert "/" not in got and "\\" not in got
    assert str(tmp_path) not in got
    assert KEY_RE.fullmatch(got), got


def test_key_changes_with_tool_version():
    assert key(tool_spec="pkcs11-check==0.3.2") != key(tool_spec="pkcs11-check==0.3.3")
    assert key(tool_spec="pkcs11-check") != key(tool_spec="pkcs11-check==0.3.2")


def test_key_changes_with_python_minor():
    assert key(py_version="3.12") != key(py_version="3.13")
    # Patch sensitivity lives in the digest (test_key_changes_with_python_patch);
    # the visible element stays major.minor.
    assert "-py3.13-" in key(py_version="3.13.1")


def test_key_changes_with_python_patch():
    assert key(py_version="3.13.1") != key(py_version="3.13.2")


def test_key_changes_with_base_prefix():
    assert key(base_prefix="/opt/python/3.13.1") != key(
        base_prefix="/opt/python/3.13.2")


def test_key_changes_with_os_arch_and_resolved_hash():
    assert key(os="Linux") != key(os="macOS")
    assert key(arch="X64") != key(arch="ARM64")
    assert key(resolved_hash="aaa") != key(resolved_hash="bbb")


def test_key_formula_is_pinned():
    prefix = "/opt/hostedtoolcache/Python/3.13.2/x64"
    digest = hashlib.sha256(
        b"pkcs11-check==0.3.2deadbeef3.13.1" + prefix.encode()
    ).hexdigest()[:16]
    temp = hashlib.sha256(b"/home/runner/work/_temp").hexdigest()[:8]
    assert key(
        os="Linux", arch="X64", py_version="3.13.1",
        tool_spec="pkcs11-check==0.3.2", resolved_hash="deadbeef",
        runner_temp="/home/runner/work/_temp", base_prefix=prefix,
    ) == f"p11ca-tool-linux-x64-py3.13-{digest}-{temp}"


def test_key_changes_with_runner_temp():
    assert key(runner_temp="/a/_temp") != key(runner_temp="/b/_temp")
    assert key(runner_temp="/a/_temp") == key(runner_temp="/a/_temp")


def test_tool_spec_forms():
    assert toolcache.tool_spec("") == "pkcs11-check>=0.5.0,<1.0"
    assert toolcache.tool_spec("latest") == "pkcs11-check>=0.5.0,<1.0"
    assert toolcache.tool_spec("0.5.0") == "pkcs11-check==0.5.0"


def test_tool_spec_latest_matches_install_bounds():
    """The plan's dry-run spec for `latest` is the same range install.sh
    installs: the bounds are owned by install.sh, this mirror must not drift."""
    text = (Path(toolcache.__file__).parent / "install.sh").read_text(encoding="utf-8")
    floor = re.search(r"^MIN_TOOL_VERSION=(\S+)", text, re.MULTILINE).group(1)
    cap = re.search(r"^MAX_TOOL_VERSION_EXCL=(\S+)", text, re.MULTILINE).group(1)
    assert toolcache.tool_spec("latest") == f"pkcs11-check>={floor},<{cap}"
    assert toolcache.tool_spec("") == f"pkcs11-check>={floor},<{cap}"


def test_tool_spec_rejects_shell_metachars():
    for bad in ("0.3.2; rm -rf /", "a b", "x|y", "$(id)", "a'b"):
        with pytest.raises(ValueError, match="must be 'latest'"):
            toolcache.tool_spec(bad)


def test_py_minor_forms():
    assert toolcache.py_minor("3.13") == "3.13"
    assert toolcache.py_minor("3.13.1") == "3.13"
    assert toolcache.py_minor("Python 3.12.0") == "3.12"
    for bad in ("", "3", "abc", "Python"):
        with pytest.raises(ValueError):
            toolcache.py_minor(bad)


def test_venv_python_windows_layout(tmp_path, monkeypatch):
    monkeypatch.setenv("RUNNER_OS", "Windows")
    assert toolcache.venv_python(tmp_path) == tmp_path / "Scripts" / "python.exe"
    monkeypatch.setenv("RUNNER_OS", "Linux")
    assert toolcache.venv_python(tmp_path) == tmp_path / "bin" / "python"


def write_venv_python(venv: Path, version: str) -> Path:
    interp = venv / "bin" / "python"
    interp.parent.mkdir(parents=True, exist_ok=True)
    interp.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "-V" ]; then echo "Python 3.13.1"; exit 0; fi\n'
        f'if [ "$1" = "-c" ]; then echo "{version}"; exit 0; fi\n'
        "exit 9\n",
        encoding="utf-8",
    )
    interp.chmod(interp.stat().st_mode | stat.S_IEXEC)
    return interp


def test_venv_ok_false_when_interpreter_missing(tmp_path):
    assert toolcache.venv_ok(tmp_path / "no-such-venv", "0.3.2") is False
    empty = tmp_path / "empty"
    empty.mkdir()
    assert toolcache.venv_ok(empty, "0.3.2") is False


def test_venv_ok_true_for_live_venv(tmp_path):
    venv = tmp_path / "venv"
    write_venv_python(venv, "0.3.2")
    assert toolcache.venv_ok(venv, "0.3.2") is True


def test_venv_ok_false_when_not_executable(tmp_path):
    venv = tmp_path / "venv"
    interp = write_venv_python(venv, "0.3.2")
    interp.chmod(0o644)
    assert toolcache.venv_ok(venv, "0.3.2") is False


def test_venv_ok_false_on_version_mismatch(tmp_path):
    venv = tmp_path / "venv"
    write_venv_python(venv, "0.3.3")
    assert toolcache.venv_ok(venv, "0.3.2") is False


def test_venv_ok_without_expected_accepts_any_installed(tmp_path):
    venv = tmp_path / "venv"
    write_venv_python(venv, "0.9.9")
    assert toolcache.venv_ok(venv) is True


@pytest.mark.parametrize(("installed", "floor", "want"), [
    ("0.3.2", "0.3.2", True),   # equal to the floor reuses
    ("0.9.9", "0.3.2", True),
    ("0.3.3+main.abc1234", "0.3.2", True),  # local suffix compares by release
    ("0.3.5rc1", "0.3.5", True),  # pre-release of the floor compares equal
    ("0.10.0", "0.3.2", True),  # numeric, not lexical
    ("1.0", "0.3.2", True),
    ("0.3.1", "0.3.2", False),
    ("0.1.0", "0.3.2", False),
])
def test_venv_ok_empty_expected_applies_floor(tmp_path, installed, floor, want):
    """Latest-under-fallback (empty expected) reuses iff installed >= floor."""
    venv = tmp_path / "venv"
    write_venv_python(venv, installed)
    assert toolcache.venv_ok(venv, "", floor) is want


def test_venv_ok_exact_match_above_floor(tmp_path):
    """A resolved expectation still needs an exact match, even above the floor."""
    venv = tmp_path / "venv"
    write_venv_python(venv, "0.9.9")
    assert toolcache.venv_ok(venv, "0.3.2", "0.3.2") is False
    assert toolcache.venv_ok(venv, "0.9.9", "0.3.2") is True


def test_venv_ok_exact_match_below_floor_is_rejected(tmp_path):
    """Exact match does not bypass the floor (a below-floor pin cached earlier)."""
    venv = tmp_path / "venv"
    write_venv_python(venv, "0.3.4")
    assert toolcache.venv_ok(venv, "0.3.4", "0.3.5") is False


REPORT = {"version": "1", "install": [
    {"metadata": {"name": "pkcs11-check", "version": "0.3.4"}},
    {"metadata": {"name": "other-dep", "version": "1.0"}},
]}


def dry_run_ok(argv, **kwargs):
    """Emulate `pip install --dry-run --report FILE spec`: write the report."""
    args = list(argv)
    path = args[args.index("--report") + 1]
    Path(path).write_text(json.dumps(REPORT), encoding="utf-8")
    return subprocess.CompletedProcess(argv, 0)


def test_resolved_hash_from_dry_run_report():
    digest, version = toolcache.resolved_hash("py", "pkcs11-check", run=dry_run_ok)
    assert digest == hashlib.sha256(json.dumps(REPORT).encode()).hexdigest()
    assert version == "0.3.4"


def test_resolved_hash_pinned_keeps_expected_without_report():
    digest, version = toolcache.resolved_hash(
        "py", "pkcs11-check==0.3.2",
        run=lambda *a, **k: subprocess.CompletedProcess(a, 2), today="2026-12-04",
    )
    assert digest == "pkcs11-check==0.3.2-2026-12-04"
    assert version == "0.3.2"


def test_resolved_hash_dry_run_ignores_installed_packages():
    """The dry-run passes --ignore-installed/--break-system-packages so the
    report lists every package even when the base interpreter already has
    them (or is externally managed); the full report still resolves latest."""
    seen: list[str] = []

    def pip_with_installed(argv, **kwargs):
        seen.extend(str(a) for a in argv)
        path = list(argv)[list(argv).index("--report") + 1]
        Path(path).write_text(json.dumps(REPORT), encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0)

    digest, version = toolcache.resolved_hash(
        "py", "pkcs11-check", run=pip_with_installed)
    assert "--ignore-installed" in seen
    assert "--break-system-packages" in seen
    assert digest == hashlib.sha256(json.dumps(REPORT).encode()).hexdigest()
    assert version == "0.3.4"


def test_resolved_hash_old_pip_flag_error_falls_back():
    """Old pip rejects the new flags; that error lands in the fallback
    (spec+date), not a crash — for latest and for pinned (pin kept)."""
    def old_pip(argv, **kwargs):
        assert "--ignore-installed" in list(argv)
        assert "--break-system-packages" in list(argv)
        return subprocess.CompletedProcess(
            argv, 2, stderr="no such option: --ignore-installed")

    digest, version = toolcache.resolved_hash(
        "py", "pkcs11-check", run=old_pip, today="2026-12-04")
    assert digest == "pkcs11-check-2026-12-04"
    assert version == ""
    digest, version = toolcache.resolved_hash(
        "py", "pkcs11-check==0.3.2", run=old_pip, today="2026-12-04")
    assert digest == "pkcs11-check==0.3.2-2026-12-04"
    assert version == "0.3.2"


def test_resolved_hash_fallback_is_spec_plus_date():
    def old_pip(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 2, stderr="no such option: --report")

    digest, version = toolcache.resolved_hash(
        "py", "pkcs11-check", run=old_pip, today="2026-12-04")
    assert digest == "pkcs11-check-2026-12-04"
    assert version == ""

    def exploding(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 1)

    digest, version = toolcache.resolved_hash(
        "py", "pkcs11-check", run=exploding, today="2026-12-04")
    assert digest == "pkcs11-check-2026-12-04"
    assert version == ""


def test_python_version_from_interpreter():
    assert toolcache.python_version(sys.executable) == sys.version
    with pytest.raises(RuntimeError):
        toolcache.python_version(
            "py", run=lambda *a, **k: subprocess.CompletedProcess(a, 1))
    with pytest.raises(RuntimeError, match="cannot read"):
        toolcache.python_version(
            "py",
            run=lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout="garbage\n"))


def test_check_cli(tmp_path, capsys):
    venv = tmp_path / "venv"
    write_venv_python(venv, "0.3.2")
    assert toolcache.main(["check", str(venv), "0.3.2"]) == 0
    assert toolcache.main(["check", str(venv), "0.3.3"]) == 1
    err = capsys.readouterr().err
    assert "0.3.2" in err and "0.3.3" in err
    assert toolcache.main(["check", str(tmp_path / "missing"), "0.3.2"]) == 1
    assert toolcache.main(["check"]) == 2


def test_check_cli_floor_when_expected_empty(tmp_path):
    new = tmp_path / "new"
    write_venv_python(new, "0.9.9")
    assert toolcache.main(["check", str(new), "", "0.3.2"]) == 0
    old = tmp_path / "old"
    write_venv_python(old, "0.1.0")
    assert toolcache.main(["check", str(old), "", "0.3.2"]) == 1
    assert toolcache.main(["check", str(new), "0.3.2", "0.3.2"]) == 1


FAKE_PLAN_PY = """#!/bin/sh
if [ "$1" = "-c" ]; then echo "3.13.1 (fake)"; exit 0; fi
if [ "$OLD_PIP" = 1 ]; then echo "no such option: --report" >&2; exit 2; fi
prev=""
for arg in "$@"; do
  if [ "$prev" = "--report" ]; then printf '%s' "$REPORT_JSON" > "$arg"; exit 0; fi
  prev="$arg"
done
exit 9
"""


def test_plan_cli_end_to_end(tmp_path, monkeypatch):
    fake = tmp_path / "fakepy"
    fake.write_text(FAKE_PLAN_PY, encoding="utf-8")
    fake.chmod(0o755)
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    monkeypatch.setenv("P11CA_PY", str(fake))
    monkeypatch.setenv("P11CA_VERSION", "latest")
    monkeypatch.setenv("RUNNER_OS", "Linux")
    monkeypatch.setenv("RUNNER_ARCH", "X64")
    monkeypatch.setenv("RUNNER_TEMP", "/home/runner/work/_temp")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("REPORT_JSON", json.dumps(REPORT))
    monkeypatch.delenv("OLD_PIP", raising=False)
    assert toolcache.main(["plan"]) == 0
    outputs = dict(
        line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines())
    digest = hashlib.sha256(json.dumps(REPORT).encode()).hexdigest()
    temp = hashlib.sha256(b"/home/runner/work/_temp").hexdigest()[:8]
    # plan runs in-process, so the key's base prefix is this interpreter's.
    # The dry-run spec for `latest` is the capped range, not the bare name.
    sha16 = hashlib.sha256(
        ("pkcs11-check>=0.5.0,<1.0" + digest + "3.13.1 (fake)"
         + os.path.realpath(sys.base_prefix)).encode()
    ).hexdigest()[:16]
    want_key = f"p11ca-tool-linux-x64-py3.13-{sha16}-{temp}"
    assert outputs == {
        "cache-key": want_key, "expected-version": "0.3.4",
        "venv-root": "/home/runner/work/_temp"}


def plan_env(monkeypatch, tmp_path, runner_temp):
    """Env for a plan run with the fake interpreter; returns the output file."""
    fake = tmp_path / "fakepy"
    fake.write_text(FAKE_PLAN_PY, encoding="utf-8")
    fake.chmod(0o755)
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    monkeypatch.setenv("P11CA_PY", str(fake))
    monkeypatch.setenv("P11CA_VERSION", "latest")
    monkeypatch.setenv("RUNNER_OS", "Linux")
    monkeypatch.setenv("RUNNER_ARCH", "X64")
    monkeypatch.setenv("RUNNER_TEMP", runner_temp)
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("REPORT_JSON", json.dumps(REPORT))
    monkeypatch.delenv("OLD_PIP", raising=False)
    return out


def read_outputs(out: Path) -> dict:
    return dict(
        line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines())


def test_install_plan_outputs_venv_root(tmp_path, monkeypatch):
    out = plan_env(monkeypatch, tmp_path, "/home/runner/work/_temp")
    assert toolcache.main(["plan"]) == 0
    assert read_outputs(out)["venv-root"] == "/home/runner/work/_temp"


def test_install_plan_venv_root_requires_runner_temp(tmp_path, monkeypatch, capsys):
    out = plan_env(monkeypatch, tmp_path, "/home/runner/work/_temp")
    monkeypatch.delenv("RUNNER_TEMP")
    assert toolcache.main(["plan"]) == 2
    assert "::error::" in capsys.readouterr().out
    monkeypatch.setenv("RUNNER_TEMP", "")
    assert toolcache.main(["plan"]) == 2
    assert "::error::" in capsys.readouterr().out
    assert "venv-root" not in read_outputs(out)


@pytest.mark.parametrize("temp", ["D:\\a\\_temp", "/home/runner/work/_temp"])
def test_install_plan_venv_root_is_runner_temp_verbatim(
    tmp_path, monkeypatch, temp
):
    """Non-container behavior is byte-identical: the native RUNNER_TEMP
    spelling (Windows `D:\\...` included) passes through untranslated."""
    out = plan_env(monkeypatch, tmp_path, temp)
    assert toolcache.main(["plan"]) == 0
    assert read_outputs(out)["venv-root"] == temp


def test_plan_cli_rejects_bad_version(tmp_path, monkeypatch, capsys):
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    monkeypatch.setenv("P11CA_PY", sys.executable)
    monkeypatch.setenv("P11CA_VERSION", "0.3.2; evil")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    assert toolcache.main(["plan"]) == 2
    assert "::error::" in capsys.readouterr().out


def test_plan_cli_needs_python_and_output(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("P11CA_PY", raising=False)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    assert toolcache.main(["plan"]) == 2
    assert "P11CA_PY" in capsys.readouterr().out


def _pip_config(text: str):
    return lambda argv, **_kwargs: subprocess.CompletedProcess(argv, 0, stdout=text)


@pytest.mark.parametrize(
    ("env", "config", "names"),
    [
        ({}, "", []),
        ({"PIP_NO_INPUT": "1", "PIPX_HOME": "/x"}, "global.break-system-packages='true'\n", []),
        ({"PIP_INDEX_URL": "https://mirror"}, "", ["index-url"]),
        ({"PIP_FIND_LINKS": ""}, "", []),
        ({}, "global.index-url='https://mirror'\nglobal.timeout='60'\n", ["index-url"]),
        ({}, "install.no-binary=':all:'\n:env:.cert='/ca.pem'\n", ["cert", "no-binary"]),
    ],
)
def test_settings_of_pip_that_uv_does_not_know(env, config, names):
    assert toolcache.pip_settings(env, run=_pip_config(config)) == names


def test_unreadable_settings_leave_it_to_pip():
    def slow(argv, **_kwargs):
        raise subprocess.TimeoutExpired(argv, 60)

    def broken(argv, **_kwargs):
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="No module named pip")

    for run in (slow, broken):
        assert toolcache.pip_settings({}, run=run) == ["they cannot be read"]


@needs_pip
def test_pip_loads_no_module_of_the_checkout(tmp_path, monkeypatch):
    (tmp_path / "pip.py").write_text("raise SystemExit('from the checkout')", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert "they cannot be read" not in toolcache.pip_settings({})
