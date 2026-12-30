"""Shell helpers: run.sh (doctor/test argv + env scoping), prepare.sh, pristine.sh."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

import vectors
from conftest import FIXTURES, SCRIPTS, needs_pip, shell_under_test

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="bash helpers tested on POSIX")

BASE_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/")}


def sh(script: str, *args: str, env: dict[str, str] | None = None, cwd: Path | None = None):
    return subprocess.run(
        [shell_under_test(), str(SCRIPTS / script), *args],
        env=BASE_ENV | (env or {}),
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def dry(mode: str, tmp_path: Path, **env: str) -> list[str]:
    values = {
        "P11CA_DRY_RUN": "1",
        "P11CA_BIN": "/v/bin/pkcs11-check",
        "P11CA_MODULE": "m.so",
        "P11CA_SLOT": "0",
        "P11CA_REPORT_DIR": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "out.txt"),
    } | env
    proc = sh("run.sh", mode, env=values, cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.splitlines()


def test_run_sh_module_with_space(tmp_path):
    argv = dry("test", tmp_path, P11CA_MODULE="/tmp/a b/m.so")
    index = argv.index("--module")
    assert argv[index + 1] == "/tmp/a b/m.so"


def test_run_sh_test_argv(tmp_path):
    argv = dry(
        "test", tmp_path, P11CA_MARKER="not (slow or fuzz)", P11CA_MATCH="test_a or test_b",
        P11CA_ARGS="--timeout 300 --skip-slow",
    )
    assert argv == [
        "/v/bin/pkcs11-check", "test", "--module", "m.so", "--slot", "0",
        "--output", "json", "--output-file", f"{tmp_path}/results.json",
        "--state-file", f"{tmp_path}/.pkcs11-check-isolation-state.json",
        "--policy-file", f"{tmp_path}/.pkcs11-check-isolation-policy.json",
        "--junit-file", f"{tmp_path}/junit.xml",
        "--marker", "not (slow or fuzz)", "--match", "test_a or test_b",
        "--timeout", "300", "--skip-slow",
    ]


def test_run_sh_args_no_glob(tmp_path):
    (tmp_path / "a.txt").write_text("x", encoding="utf-8")
    argv = dry("test", tmp_path, P11CA_ARGS="--match *")
    assert argv[-2:] == ["--match", "*"]


def test_run_sh_args_multiline(tmp_path):
    argv = dry("test", tmp_path, P11CA_ARGS="--timeout 300\n--skip-slow")
    assert argv[-3:] == ["--timeout", "300", "--skip-slow"]


@pytest.mark.parametrize("args", ["--timeout 300 -i 2.40", "--interface 2.40", "--interface=2.40"])
def test_run_sh_interface_forwarded(tmp_path, args):
    argv = dry("doctor", tmp_path, P11CA_ARGS=args)
    assert argv[-2:] == ["--interface", "2.40"]


def test_run_sh_doctor_argv(tmp_path):
    argv = dry("doctor", tmp_path, P11CA_ARGS="--timeout 300")
    assert argv == ["/v/bin/pkcs11-check", "doctor", "--module", "m.so", "--slot", "0"]


def test_run_sh_pin_not_exported_when_empty(tmp_path):
    lines = dry("test", tmp_path, P11CA_DRY_RUN_ENV="1", P11CA_PIN="", P11TEST_PIN="amb")
    assert "P11TEST_PIN=amb" in lines
    assert "P11TEST_SO_PIN=<unset>" in lines
    assert "PKCS11_CHECK_DATA_DIR=<unset>" in lines


def test_run_sh_pin_exported_literally(tmp_path):
    lines = dry(
        "doctor", tmp_path, P11CA_DRY_RUN_ENV="1", P11CA_PIN="p$$a\"b'c`d e",
        P11CA_DATA_DIR="/data dir",
    )
    assert "P11TEST_PIN=p$$a\"b'c`d e" in lines
    assert "PKCS11_CHECK_DATA_DIR=/data dir" in lines


def fake_tool(tmp_path: Path, code: int, text: str = "") -> str:
    path = tmp_path / "fake-tool"
    path.write_text(f"#!/usr/bin/env bash\necho {text!r}\nexit {code}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def test_run_sh_test_records_exit_code(tmp_path):
    out = tmp_path / "out.txt"
    env = {
        "P11CA_BIN": fake_tool(tmp_path, 1), "P11CA_MODULE": "m.so", "P11CA_SLOT": "0",
        "P11CA_REPORT_DIR": str(tmp_path), "GITHUB_OUTPUT": str(out),
    }
    proc = sh("run.sh", "test", env=env)
    assert proc.returncode == 0
    assert out.read_text(encoding="utf-8") == "exit-code=1\njunit-file=\n"


def test_run_sh_doctor_preserves_exit_and_tees(tmp_path):
    env = {
        "P11CA_BIN": fake_tool(tmp_path, 3, "module file  not found"), "P11CA_MODULE": "m.so",
        "P11CA_SLOT": "0", "P11CA_REPORT_DIR": str(tmp_path),
    }
    proc = sh("run.sh", "doctor", env=env)
    assert proc.returncode == 3
    assert "module file  not found" in proc.stdout
    assert "module file  not found" in (tmp_path / "doctor.txt").read_text(encoding="utf-8")


def prep(tmp_path: Path, **env: str):
    out = tmp_path / "out.txt"
    out.touch()
    values = {
        "RUNNER_TEMP": str(tmp_path / "rt"), "GITHUB_OUTPUT": str(out),
        "GITHUB_WORKSPACE": str(tmp_path / "ws"), "GITHUB_JOB": "Build",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
        "P11CA_FAIL_ON_FINDINGS": "true", "P11CA_UPLOAD": "true",
        "P11CA_CACHE": "true",
        "P11CA_BASELINE": "", "P11CA_ARTIFACT_NAME": "", "P11CA_UNIQUE": "123",
    } | env
    proc = sh("prepare.sh", env=values)
    outputs = dict(
        line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines() if line
    )
    out.write_text("", encoding="utf-8")
    return proc, outputs


def test_prepare_bool_validation(tmp_path):
    proc, _ = prep(tmp_path, P11CA_FAIL_ON_FINDINGS="yes")
    assert proc.returncode == 2
    assert "::error::fail-on-findings must be true, false or auto, got 'yes'" in proc.stdout
    proc, _ = prep(tmp_path, P11CA_UPLOAD="yes")
    assert proc.returncode == 2
    assert "::error::upload-artifacts must be true or false, got 'yes'" in proc.stdout
    # The == 'true' gates are case-insensitive, so any case passes validation.
    proc, _ = prep(tmp_path, P11CA_UPLOAD="True")
    assert proc.returncode == 0, proc.stdout


def test_cache_rejects_non_boolean(tmp_path):
    for value in ("yes", "1", ""):
        proc, _ = prep(tmp_path, P11CA_CACHE=value)
        assert proc.returncode == 2, value
        assert f"::error::cache must be true or false, got '{value}'" in proc.stdout
    # GitHub == 'true' gates are case-insensitive, so any case keeps working.
    for value in ("true", "True", "TRUE", "false", "False", "FALSE"):
        proc, _ = prep(tmp_path, P11CA_CACHE=value)
        assert proc.returncode == 0, (value, proc.stdout)


def test_prepare_accepts_fail_on_findings_auto(tmp_path):
    proc, _ = prep(tmp_path, P11CA_FAIL_ON_FINDINGS="auto")
    assert proc.returncode == 0, proc.stdout


def test_prepare_rejects_fail_on_findings_maybe(tmp_path):
    proc, _ = prep(tmp_path, P11CA_FAIL_ON_FINDINGS="maybe")
    assert proc.returncode == 2
    assert "true, false or auto" in proc.stdout


def test_prepare_invocations_distinct(tmp_path):
    first_proc, first = prep(tmp_path)
    second_proc, second = prep(tmp_path)
    assert first_proc.returncode == 0 and second_proc.returncode == 0
    assert first["report-dir"].endswith("/1/report")
    assert second["report-dir"].endswith("/2/report")
    assert Path(first["report-dir"]).is_dir()
    assert first["identity"] != second["identity"]
    assert first["artifact-name"] == f"pkcs11-check-{first['identity']}--123"
    assert second["artifact-name"] == f"pkcs11-check-{second['identity']}--123"


def test_prepare_identity_stable_across_runs(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    _, one = prep(tmp_path / "a", P11CA_UNIQUE="111", P11CA_MODULE="/m.so")
    _, two = prep(tmp_path / "b", P11CA_UNIQUE="222", P11CA_MODULE="/m.so")
    assert one["identity"] == two["identity"]
    assert one["artifact-name"] != two["artifact-name"]
    assert one["artifact-name"].startswith(f"pkcs11-check-{one['identity']}--")


@pytest.mark.parametrize("change", [
    {"P11CA_LEG": '{"engine": "rust"}'}, {"P11CA_MODULE": "/other.so"},
    {"P11CA_MARKER": "full"}, {"P11CA_SLOT": "1"}, {"P11CA_MATCH": "rsa"},
    {"P11CA_ARGS": "--p11-ignore-mechanisms x"}, {"P11CA_FETCH_DATA": "cctv"},
    {"P11CA_SO_PIN_SET": "true"},
])
def test_prepare_identity_differs_by_leg_and_config(tmp_path, change):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    base = {"P11CA_LEG": '{"engine": "c"}', "P11CA_MODULE": "/m.so"}
    _, one = prep(tmp_path / "a", **base)
    _, two = prep(tmp_path / "b", **(base | change))
    assert one["identity"] != two["identity"]


def test_prepare_identity_differs_by_call_number(tmp_path):
    _, first = prep(tmp_path)
    _, second = prep(tmp_path)
    assert first["identity"] != second["identity"]


def test_prepare_identity_shape(tmp_path):
    _, outputs = prep(tmp_path)
    assert re.fullmatch(r"build-linux-x64-[0-9a-f]{8}", outputs["identity"])


def test_prepare_explicit_name_is_identity(tmp_path):
    _, outputs = prep(tmp_path, P11CA_ARTIFACT_NAME="My-Results")
    assert outputs["identity"] == "My-Results"
    assert outputs["artifact-name"] == "My-Results"


def test_prepare_auto_name_without_unique_is_stable_hash(tmp_path):
    dirs = [tmp_path / name for name in ("a", "again", "b")]
    for path in dirs:
        path.mkdir()
    _, a = prep(dirs[0], P11CA_UNIQUE="", RUNNER_NAME="r1")
    _, again = prep(dirs[1], P11CA_UNIQUE="", RUNNER_NAME="r1")
    _, b = prep(dirs[2], P11CA_UNIQUE="", RUNNER_NAME="r2")
    assert a["artifact-name"].startswith("pkcs11-check-build-linux-x64-")
    assert a["artifact-name"] == again["artifact-name"]
    assert a["artifact-name"] != b["artifact-name"]


def test_prepare_explicit_artifact_name_kept(tmp_path):
    prep(tmp_path)
    _, second = prep(tmp_path, P11CA_ARTIFACT_NAME="My-Results")
    assert second["artifact-name"] == "My-Results"


def test_identity_same_for_workspace_relative_and_absolute_module(tmp_path):
    for name in ("one", "two", "other"):
        (tmp_path / name).mkdir()
    ws = tmp_path / "ws"
    _, absolute = prep(tmp_path / "one", GITHUB_WORKSPACE=str(ws),
                       P11CA_MODULE=f"{ws}/lib/x.so")
    _, relative = prep(tmp_path / "two", GITHUB_WORKSPACE=str(ws), P11CA_MODULE="lib/x.so")
    assert absolute["identity"] == relative["identity"]
    _, elsewhere = prep(tmp_path / "other", P11CA_MODULE="lib/x.so")
    assert relative["identity"] == elsewhere["identity"]


def test_identity_windows_workspace_paths(tmp_path):
    # Backslash and slash spellings of the same checkout match each other and the
    # relative module path.
    ws = "D:\\a\\r\\r"
    for index in range(3):
        (tmp_path / f"leg{index}").mkdir()
    got = []
    for index, module in enumerate(
        ["D:/a/r/r/lib/x.dll", "D:\\a\\r\\r\\lib\\x.dll", "lib/x.dll"]
    ):
        _, outputs = prep(tmp_path / f"leg{index}", GITHUB_WORKSPACE=ws, P11CA_MODULE=module)
        got.append(outputs["identity"])
    assert got[0] == got[1] == got[2]


def test_identity_runner_temp_module(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    _, one = prep(tmp_path / "a", P11CA_MODULE=f"{tmp_path}/a/rt/sh/libsofthsm2.so")
    _, two = prep(tmp_path / "b", P11CA_MODULE=f"{tmp_path}/b/rt/sh/libsofthsm2.so")
    assert one["identity"] == two["identity"]


def test_identity_system_path_kept(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    _, one = prep(tmp_path / "a", P11CA_MODULE="/usr/lib/softhsm/libsofthsm2.so")
    _, two = prep(tmp_path / "b", P11CA_MODULE="/usr/lib/other.so")
    assert one["identity"] != two["identity"]


def test_identity_golden(tmp_path):
    # Changing this literal is a breaking change: it is the frozen report identity.
    _, outputs = prep(
        tmp_path, GITHUB_JOB="build", RUNNER_OS="Linux", RUNNER_ARCH="X64",
        P11CA_MODULE="/usr/lib/softhsm/libsofthsm2.so", P11CA_SLOT="0",
        P11CA_MARKER="smoke", P11CA_UNIQUE="",
    )
    assert outputs["identity"] == "build-linux-x64-623e87fd"


def test_explicit_artifact_name_rejects_space(tmp_path):
    proc, _ = prep(tmp_path, P11CA_ARTIFACT_NAME="my check")
    assert proc.returncode == 2
    assert "::error::artifact-name may only contain letters, digits, '.', '_' and '-'" \
        in proc.stdout


def test_explicit_artifact_name_accepts_dots_dashes(tmp_path):
    proc, outputs = prep(tmp_path, P11CA_ARTIFACT_NAME="check.v1-2_x")
    assert proc.returncode == 0, proc.stdout
    assert outputs["identity"] == "check.v1-2_x"
    assert outputs["artifact-name"] == "check.v1-2_x"


def test_prepare_writes_identity_txt(tmp_path):
    _, outputs = prep(tmp_path)
    lines = (Path(outputs["report-dir"]) / "identity.txt").read_text(encoding="utf-8").splitlines()
    assert lines[0] == f"identity={outputs['identity']}"
    assert re.fullmatch(r"config=[0-9a-f]{8}", lines[1])
    assert lines[2:] == ["pin=no"]
    proc, named = prep(tmp_path, P11CA_ARTIFACT_NAME="My-Results")
    assert proc.returncode == 0, proc.stdout
    named_lines = (Path(named["report-dir"]) / "identity.txt").read_text(
        encoding="utf-8").splitlines()
    assert named_lines[0] == "identity=My-Results"
    assert re.fullmatch(r"config=[0-9a-f]{8}", named_lines[1])


def test_prepare_baseline_relative(tmp_path):
    (tmp_path / "ws" / "b").mkdir(parents=True)
    (tmp_path / "ws" / "b" / "r.json").write_text("{}", encoding="utf-8")
    proc, outputs = prep(tmp_path, P11CA_BASELINE="b/r.json")
    assert proc.returncode == 0, proc.stdout
    assert outputs["baseline"] == f"{tmp_path}/ws/b/r.json"


@pytest.mark.parametrize("value", ["branch", "branch:release/2.x", "release", "release:v2.*"])
def test_prepare_baseline_keyword(tmp_path, value):
    proc, outputs = prep(tmp_path, P11CA_BASELINE=value)
    assert proc.returncode == 0, proc.stdout
    assert outputs["baseline-spec"] == value
    assert outputs["baseline"] == ""


@pytest.mark.parametrize(
    ("baseline", "since", "path", "spec"),
    [
        ("branch", "release", "", "release"),
        ("", "release:lib-*", "", "release:lib-*"),
        ("release", "release", "", ""),  # one lookup is enough
        ("branch", "b/r.json", "/ws/b/r.json", ""),
        ("branch", "", "", ""),
    ],
)
def test_prepare_since(tmp_path, baseline, since, path, spec):
    (tmp_path / "ws" / "b").mkdir(parents=True)
    (tmp_path / "ws" / "b" / "r.json").write_text("{}", encoding="utf-8")
    proc, outputs = prep(tmp_path, P11CA_BASELINE=baseline, P11CA_SINCE=since)
    assert proc.returncode == 0, proc.stdout
    assert outputs["since"] == (f"{tmp_path}{path}" if path else "")
    assert (outputs["since-spec"], outputs["baseline-spec"]) == (spec, baseline)


def test_prepare_since_missing(tmp_path):
    proc, _ = prep(tmp_path, P11CA_SINCE="nope.json")
    assert proc.returncode == 2
    assert "::error::since not found:" in proc.stdout


def test_prepare_baseline_path_has_no_spec(tmp_path):
    (tmp_path / "ws").mkdir()
    (tmp_path / "ws" / "branchy.json").write_text("{}", encoding="utf-8")
    proc, outputs = prep(tmp_path, P11CA_BASELINE="branchy.json")
    assert proc.returncode == 0
    assert outputs["baseline-spec"] == ""
    assert outputs["baseline"].endswith("/ws/branchy.json")


def test_prepare_baseline_missing(tmp_path):
    proc, _ = prep(tmp_path, P11CA_BASELINE="nope.json")
    assert proc.returncode == 2
    assert "::error::baseline not found:" in proc.stdout


def test_prepare_baseline_dir_without_results(tmp_path):
    (tmp_path / "ws" / "artifact").mkdir(parents=True)
    proc, _ = prep(tmp_path, P11CA_BASELINE="artifact")
    assert proc.returncode == 2
    assert "results.json" in proc.stdout


def test_install_empty_version_means_latest(tmp_path):
    fake = tmp_path / "fakepy"
    fake.write_text('#!/usr/bin/env bash\necho "py $*" >> "$LOG"; exit 1\n', encoding="utf-8")
    fake.chmod(0o755)
    proc = sh("install.sh", str(fake), "", env={
        "LOG": str(tmp_path / "log"), "RUNNER_TEMP": str(tmp_path / "rt"),
        "P11CA_CACHE_KEY": "testkey123",
    })
    assert "usage" not in proc.stderr
    assert "-m venv" in (tmp_path / "log").read_text(encoding="utf-8")


FAKE_PY = r"""#!/usr/bin/env bash
# Impersonates python for install.sh: venv creation, pip, the version query, the tool itself.
echo "argv: $*" >> "$LOG"
# toolcache.py needs a real interpreter: run it instead of impersonating it, so the
# install tests exercise the real reuse gate through the fake venv interpreter.
case "${1-} ${2-}" in
  *toolcache.py\ check) exec python3 "$@" ;;
esac
if [ "$1 ${2-} ${3-}" = "-I -m venv" ]; then
  shift
  mkdir -p "$3/bin"; cp "$0" "$3/bin/python"; cp "$0" "$3/bin/pkcs11-check"; exit 0
fi
if [ "${1-} ${2-} ${3-}" = "-P -m pip" ]; then
  echo "pip-env: PIP_FIND_LINKS=${PIP_FIND_LINKS-} PIP_INDEX_URL=${PIP_INDEX_URL-}" >> "$LOG"
  exit 0
fi
if [ "${1-}" = -c ]; then printf '%s\n' "$FAKE_VERSION"; exit 0; fi
if [ "${FAKE_TOOL_FAIL-}" = 1 ] && [ "${1-}" = version ]; then
  echo "tool is broken"; exit 5
fi
echo "pkcs11-check $FAKE_VERSION"
"""


def fake_install(tmp_path: Path, version: str, spec: str = "latest",
                 key: str = "testkey123", **env: str):
    """Run install.sh under a fake interpreter; the venv lands in RUNNER_TEMP.

    `version` is what the fake tool reports as installed; `spec` is the
    pkcs11-check-version argument (a pin doubles as the reuse expectation).
    """
    fake = tmp_path / "fakepy"
    if not fake.exists():
        fake.write_text(FAKE_PY, encoding="utf-8")
        fake.chmod(0o755)
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    values = {
        "LOG": str(tmp_path / "log"), "FAKE_VERSION": version, "GITHUB_OUTPUT": str(out),
        "RUNNER_TEMP": str(tmp_path / "rt"), "P11CA_CACHE_KEY": key,
    }
    proc = sh("install.sh", str(fake), spec, env=values | env)
    log = (tmp_path / "log").read_text(encoding="utf-8") if (tmp_path / "log").exists() else ""
    return proc, out.read_text(encoding="utf-8"), log


def test_install_rejects_tool_below_minimum(tmp_path):
    proc, _, _ = fake_install(tmp_path, "0.3.1")
    assert proc.returncode == 2
    assert "older than the minimum supported 0.5.1" in proc.stdout


# "0.5.1rc1": a pre-release of the floor compares equal under version_lt
# (leading numeric fields only) and is accepted by design.
@pytest.mark.parametrize(
    "version", ["0.5.1", "0.5.1rc1", "0.5.1+main.abc1234", "0.10.0", "1.0"]
)
def test_install_accepts_minimum_and_local_versions(tmp_path, version):
    proc, outputs, _ = fake_install(tmp_path, version)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"tool-version={version}" in outputs


def test_install_passes_pip_env_through(tmp_path):
    _, _, log = fake_install(tmp_path, "0.5.1", PIP_FIND_LINKS="/w/dist",
                             PIP_INDEX_URL="https://mirror/simple")
    assert "pip-env: PIP_FIND_LINKS=/w/dist PIP_INDEX_URL=https://mirror/simple" in log


FAKE_UV_INSTALLER = """#!/bin/sh
# uv as install.sh calls it: `venv --quiet --python PY DIR`, `pip install --python PY SPEC`.
echo "uv: $* // CACHE=$UV_CACHE_DIR CONFIG=$UV_NO_CONFIG" >> "$LOG"
if [ "$1" = venv ]; then
  mkdir -p "$5/bin"; cp "$4" "$5/bin/python"; cp "$4" "$5/bin/pkcs11-check"; exit 0
fi
exit "${FAKE_UV_EXIT-0}"
"""


def fake_uv(tmp_path: Path) -> str:
    path = tmp_path / "uv"
    path.write_text(FAKE_UV_INSTALLER, encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def test_uv_installs_without_pip(tmp_path):
    proc, outputs, log = fake_install(
        tmp_path, "0.5.1", spec="0.5.1", P11CA_UV=fake_uv(tmp_path))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    venv = tmp_path / "rt" / "p11ca-venv" / "testkey123"
    made, installed = [line for line in log.splitlines() if line.startswith("uv: ")]
    assert made.startswith(f"uv: venv --quiet --python {tmp_path / 'fakepy'} {venv} ")
    assert f"pip install --python {venv}/bin/python pkcs11-check==0.5.1 " in installed
    assert f"CACHE={tmp_path / 'rt'}/p11ca-uv/cache CONFIG=1" in installed
    assert "pip-env:" not in log and "-m venv" not in log
    assert "reused=false" in outputs
    proc, outputs, _ = fake_install(
        tmp_path, "0.5.1", spec="0.5.1", P11CA_UV=fake_uv(tmp_path))
    assert "reused=true" in outputs


def test_pip_installs_when_uv_cannot(tmp_path):
    proc, outputs, log = fake_install(
        tmp_path, "0.5.1", spec="0.5.1", P11CA_UV=fake_uv(tmp_path), FAKE_UV_EXIT="1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "uv could not install it, so pip tries" in proc.stdout
    assert log.count("pip-env:") == 1
    assert "tool-version=0.5.1" in outputs


def plan(tmp_path: Path, **env: str):
    """plan.sh with a uv archive on disk, and a pip without settings of its own."""
    out = tmp_path / "plan-out.txt"
    out.write_text("", encoding="utf-8")
    bindir = tmp_path / "uvsrc"
    bindir.mkdir(exist_ok=True)
    digest = fake_uv_tarball(tmp_path / "uv.tar.gz", bindir)
    values = {
        "GITHUB_OUTPUT": str(out), "RUNNER_TEMP": str(tmp_path / "rt"),
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "P11CA_PY": sys.executable,
        "P11CA_VERSION": "0.5.1", "P11CA_UV_URL": f"file://{tmp_path / 'uv.tar.gz'}",
        "P11CA_UV_SHA": digest, "P11CA_MUSL_GLOB": str(tmp_path / "no-loader-*"),
        "PIP_CONFIG_FILE": os.devnull,
    }
    proc = sh("plan.sh", env=values | env)
    lines = out.read_text(encoding="utf-8").splitlines()
    return proc, dict(line.split("=", 1) for line in lines)


@needs_pip
def test_the_plan_with_uv_asks_pip_nothing(tmp_path):
    proc, outputs = plan(tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert outputs["uv"] == f"{tmp_path}/rt/p11ca-uv/fake-uv-dist/uv"
    assert outputs["expected-version"] == "0.5.1"
    assert outputs["cache-key"].startswith("p11ca-tool-linux-x64-py3.")
    # A second call in the job takes the same uv, without its archive.
    (tmp_path / "rt" / "p11ca-uv" / "uv-x86_64-unknown-linux-gnu.tar.gz").unlink()
    again, second = plan(tmp_path, P11CA_UV_URL="file:///none")
    assert again.returncode == 0 and second == outputs


@needs_pip
@pytest.mark.parametrize(
    ("env", "why"),
    [
        ({"PIP_FIND_LINKS": "/wheels"}, "settings for pip: find-links"),
        ({"P11CA_UV_URL": "file:///none"}, "cannot download uv"),
        ({"P11CA_UV_SHA": "0" * 64}, "SHA-256 mismatch"),
        ({"RUNNER_ARCH": "RISCV64"}, "unsupported runner"),
    ],
)
def test_the_plan_without_uv_leaves_it_to_pip(tmp_path, env, why):
    # The version is one that pip cannot find, so its dry run ends at once.
    given = {"P11CA_VERSION": "0.5.1.dev0", "PIP_RETRIES": "0"}
    proc, outputs = plan(tmp_path, **given | env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert why in proc.stdout
    assert outputs["uv"] == "" and outputs["cache-key"]


def test_install_reuses_valid_venv(tmp_path):
    proc, _, _ = fake_install(tmp_path, "0.5.1", spec="0.5.1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "install: installed 0.5.1" in proc.stdout.splitlines()
    proc, outputs, log = fake_install(tmp_path, "0.5.1", spec="0.5.1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "install: reused 0.5.1" in proc.stdout.splitlines()
    # The fake pip ran once (first call); the second call reused without it.
    assert log.count("pip-env:") == 1
    assert log.count("argv: -I -m venv ") == 1
    venv = tmp_path / "rt" / "p11ca-venv" / "testkey123"
    assert (venv / "bin" / "python").exists()
    assert f"venv={venv}" in outputs
    assert "cache-key=testkey123" in outputs
    assert "reused=true" in outputs
    assert "tool-version=0.5.1" in outputs


@pytest.mark.parametrize("breakage", ["missing", "not-executable", "version-mismatch"])
def test_install_rebuilds_broken_venv(tmp_path, breakage):
    proc, _, _ = fake_install(tmp_path, "0.5.1", spec="0.5.1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    venv = tmp_path / "rt" / "p11ca-venv" / "testkey123"
    interp = venv / "bin" / "python"
    installed = "0.5.1"
    if breakage == "missing":
        interp.unlink()
    elif breakage == "not-executable":
        interp.chmod(0o644)
    else:
        installed = "0.5.2"  # the venv now reports a version the pin did not ask for
    proc, outputs, log = fake_install(tmp_path, installed, spec="0.5.1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"install: installed {installed}" in proc.stdout.splitlines()
    assert "reused=false" in outputs
    assert f"tool-version={installed}" in outputs
    assert log.count("pip-env:") == 2


@pytest.mark.parametrize("breakage", ["bad-shebang", "tool-exits-nonzero"])
def test_install_rebuilds_relocated_venv(tmp_path, breakage):
    """A venv whose interpreter is fine but whose entry point is broken (a
    cache restored where RUNNER_TEMP differs: absolute shebang points at a
    dead prefix) must rebuild, not reuse."""
    proc, _, _ = fake_install(tmp_path, "0.5.1", spec="0.5.1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    tool = tmp_path / "rt" / "p11ca-venv" / "testkey123" / "bin" / "pkcs11-check"
    if breakage == "bad-shebang":
        tool.write_text(
            "#!/nonexistent-relocated-prefix-xyz/bin/python\nprint('never')\n",
            encoding="utf-8")
    else:
        tool.write_text("#!/bin/sh\necho 'tool is broken' >&2\nexit 3\n",
                        encoding="utf-8")
    tool.chmod(0o755)
    proc, outputs, log = fake_install(tmp_path, "0.5.1", spec="0.5.1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "install: installed 0.5.1" in proc.stdout.splitlines()
    assert "reused=false" in outputs
    assert "tool-version=0.5.1" in outputs
    assert log.count("pip-env:") == 2


def test_install_reuses_latest_fallback_above_min(tmp_path):
    """Latest-under-fallback (empty expectation): a restored venv at or above
    the floor reuses instead of throwing the daily cache away."""
    proc, _, _ = fake_install(
        tmp_path, "0.5.1", spec="latest", P11CA_EXPECTED_VERSION="")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "install: installed 0.5.1" in proc.stdout.splitlines()
    proc, outputs, log = fake_install(
        tmp_path, "0.5.1", spec="latest", P11CA_EXPECTED_VERSION="")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "install: reused 0.5.1" in proc.stdout.splitlines()
    assert "reused=true" in outputs
    assert log.count("pip-env:") == 1


def test_install_rebuilds_latest_fallback_below_min(tmp_path):
    """Latest-under-fallback (empty expectation): a restored venv below the
    floor rebuilds; the fresh install then reports its own version."""
    proc, _, _ = fake_install(
        tmp_path, "0.5.1", spec="latest", P11CA_EXPECTED_VERSION="")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    interp = tmp_path / "rt" / "p11ca-venv" / "testkey123" / "bin" / "python"
    interp.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "-V" ]; then echo "Python 3.13.1"; exit 0; fi\n'
        'if [ "$1" = "-c" ]; then echo "0.1.0"; exit 0; fi\n'
        "exit 9\n",
        encoding="utf-8",
    )
    interp.chmod(0o755)
    proc, outputs, log = fake_install(
        tmp_path, "0.5.1", spec="latest", P11CA_EXPECTED_VERSION="")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "install: installed 0.5.1" in proc.stdout.splitlines()
    assert "reused=false" in outputs
    assert "tool-version=0.5.1" in outputs
    assert log.count("pip-env:") == 2


@pytest.mark.parametrize("spec", ["latest", ""])
def test_install_latest_spec_is_capped(tmp_path, spec):
    """`latest` installs the newest release from the floor below the next
    major — never 1.0, which users opt into with an explicit pin."""
    proc, _, log = fake_install(tmp_path, "0.5.1", spec=spec)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    (pip_line,) = [line for line in log.splitlines() if " -m pip install " in line]
    assert pip_line.endswith("pkcs11-check>=0.5.1,<1.0")


@pytest.mark.parametrize("spec", ["0.3.5", "latest"])
def test_install_rejects_0_3_5_and_says_what_to_do(tmp_path, spec):
    proc, _, _ = fake_install(tmp_path, "0.3.5", spec=spec)
    assert proc.returncode == 2
    (error,) = [line for line in proc.stdout.splitlines() if line.startswith("::error::")]
    assert "0.3.5 is older than the minimum supported 0.5.1" in error
    assert "pkcs11-check-version" in error and "mingulov/pkcs11-check-action@v1.1.0" in error


def test_install_rejects_below_floor_pin_twice_without_reuse(tmp_path):
    proc, _, _ = fake_install(tmp_path, "0.4.1", spec="0.4.1")
    assert proc.returncode == 2
    assert "older than the minimum supported 0.5.1" in proc.stdout
    proc, _, _ = fake_install(tmp_path, "0.4.1", spec="0.4.1")
    assert proc.returncode == 2
    assert "older than the minimum supported 0.5.1" in proc.stdout
    assert "install: reused" not in proc.stdout


def test_install_rejects_below_floor_pin_without_pip(tmp_path):
    proc, _, log = fake_install(tmp_path, "0.4.1", spec="0.4.1")
    assert proc.returncode == 2
    assert "older than the minimum supported 0.5.1" in proc.stdout
    assert "pip-env:" not in log


def test_install_rejects_below_floor_pin_with_live_venv(tmp_path):
    """Cross-run cache case: a live below-floor venv already sits under the
    key (seeded here by a latest install that lands 0.4.1 and is rejected
    after building it). The pin must still fail before reuse and pip."""
    proc, _, log = fake_install(tmp_path, "0.4.1", spec="latest")
    assert proc.returncode == 2
    pip_calls = log.count("pip-env:")
    assert pip_calls == 1
    proc, _, log = fake_install(tmp_path, "0.4.1", spec="0.4.1")
    assert proc.returncode == 2
    assert "older than the minimum supported 0.5.1" in proc.stdout
    assert "install: reused" not in proc.stdout
    assert log.count("pip-env:") == pip_calls


def test_install_accepts_prerelease_of_floor_pin(tmp_path):
    proc, outputs, _ = fake_install(tmp_path, "0.5.1rc1", spec="0.5.1rc1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "tool-version=0.5.1rc1" in outputs


def test_install_explicit_version_above_cap_allowed(tmp_path):
    """An explicit pin above the cap is the opt-in to the next major."""
    proc, outputs, _ = fake_install(tmp_path, "1.0.0", spec="1.0.0")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "tool-version=1.0.0" in outputs


def test_prepare_rejects_newline_values(tmp_path):
    proc, _ = prep(tmp_path, P11CA_ARTIFACT_NAME="a\nresult=pass")
    assert proc.returncode == 2


def test_pristine_unsets_exactly_the_python_list():
    env = {name: "x" for name in vectors.PRISTINE_DROP} | {"HTTPS_PROXY": "p"}
    proc = sh("pristine.sh", "env", env=env)
    names = {line.split("=", 1)[0] for line in proc.stdout.splitlines()}
    assert not names & set(vectors.PRISTINE_DROP)
    assert "HTTPS_PROXY" in names


def tool_script(tmp_path: Path, body: str) -> str:
    path = tmp_path / "fake-compare"
    path.write_text("#!/usr/bin/env bash\n" + body + "\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def baseline_run(tmp_path: Path, baseline: str, tool: str):
    report = tmp_path / "report"
    report.mkdir(exist_ok=True)
    (report / "results.json").write_text('{"summary": {}, "units": []}', encoding="utf-8")
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    env = {
        "P11CA_PY": sys.executable, "P11CA_BIN": tool, "P11CA_BASELINE": baseline,
        "P11CA_REPORT_DIR": str(report), "GITHUB_OUTPUT": str(out),
    }
    proc = sh("baseline.sh", env=env)
    compare_txt = report / "baseline-compare.txt"
    text = compare_txt.read_text(encoding="utf-8") if compare_txt.exists() else ""
    return proc, out.read_text(encoding="utf-8"), text


GOOD = '{"summary": {}, "units": []}'


def test_baseline_sh_directory_form_and_regression(tmp_path):
    base = tmp_path / "base"
    base.mkdir()
    (base / "results.json").write_text(GOOD, encoding="utf-8")
    tool = tool_script(tmp_path, 'echo "args: $*"; echo "RESULT: REGRESSIONS DETECTED"; exit 1')
    proc, outputs, text = baseline_run(tmp_path, str(base), tool)
    assert proc.returncode == 0, proc.stderr
    assert outputs.splitlines() == ["exit-code=1", f"baseline={base}"]
    assert f"args: compare-results {base}/results.json {tmp_path}/report/results.json" in text
    assert "REGRESSIONS DETECTED" in proc.stdout


def test_baseline_sh_no_regression(tmp_path):
    (tmp_path / "b.json").write_text(GOOD, encoding="utf-8")
    tool = tool_script(tmp_path, 'echo "RESULT: NO REGRESSIONS"; exit 0')
    _, outputs, _ = baseline_run(tmp_path, str(tmp_path / "b.json"), tool)
    assert outputs.splitlines()[0] == "exit-code=0"


def test_baseline_sh_wrong_shape_skips_compare(tmp_path):
    (tmp_path / "b.json").write_text('{"x": 1}', encoding="utf-8")
    tool = tool_script(tmp_path, f'touch {tmp_path}/compare-was-called; exit 1')
    proc, outputs, text = baseline_run(tmp_path, str(tmp_path / "b.json"), tool)
    assert outputs.splitlines()[0] == "exit-code=2"
    assert not (tmp_path / "compare-was-called").exists()
    assert "::error::" in proc.stdout
    assert "not a pkcs11-check results.json" in text


def test_baseline_sh_exit1_without_verdict_is_invalid(tmp_path):
    # An uncaught exception also exits 1 (typer prints a rich-boxed traceback); only a run
    # that prints the regression verdict counts as "regressions".
    (tmp_path / "b.json").write_text(GOOD, encoding="utf-8")
    tool = tool_script(
        tmp_path,
        'echo "╭──── Traceback (most recent call last) ────╮"; echo "KeyError: x"; exit 1',
    )
    _, outputs, _ = baseline_run(tmp_path, str(tmp_path / "b.json"), tool)
    assert outputs.splitlines()[0] == "exit-code=2"


def test_baseline_sh_unexpected_code_is_invalid(tmp_path):
    (tmp_path / "b.json").write_text(GOOD, encoding="utf-8")
    tool = tool_script(tmp_path, "exit 7")
    _, outputs, _ = baseline_run(tmp_path, str(tmp_path / "b.json"), tool)
    assert outputs.splitlines()[0] == "exit-code=2"


REAL_TOOL = shutil.which("pkcs11-check", path=str(Path(sys.executable).parent))


@pytest.mark.skipif(REAL_TOOL is None, reason="pkcs11-check not installed next to python")
def test_baseline_sh_real_compare_results(tmp_path):
    fixture = FIXTURES / "apt-smoke" / "results.json"
    doc = json.loads(fixture.read_text(encoding="utf-8"))
    prefix = doc["units"][0]["target"].rsplit("/testcases/", 1)[0]
    doc["units"].append(
        {"target": prefix + "/testcases/test_zz_fake.py", "status": "passed", "returncode": 0}
    )
    (tmp_path / "extra.json").write_text(json.dumps(doc), encoding="utf-8")
    (tmp_path / "report").mkdir()
    shutil.copy(fixture, tmp_path / "same.json")

    def run(baseline: str) -> str:
        shutil.copy(fixture, tmp_path / "report" / "results.json")
        out = tmp_path / "out.txt"
        out.write_text("", encoding="utf-8")
        env = {
            "P11CA_PY": sys.executable, "P11CA_BIN": REAL_TOOL, "P11CA_BASELINE": baseline,
            "P11CA_REPORT_DIR": str(tmp_path / "report"), "GITHUB_OUTPUT": str(out),
        }
        assert sh("baseline.sh", env=env).returncode == 0
        return out.read_text(encoding="utf-8")

    assert run(str(tmp_path / "same.json")).splitlines()[0] == "exit-code=0"
    assert run(str(tmp_path / "extra.json")).splitlines()[0] == "exit-code=1"
    # Passes the shape guard, then crashes compare-results (int(None)) with exit 1.
    (tmp_path / "nulls.json").write_text('{"summary": {"passed": null}, "units": []}',
                                         encoding="utf-8")
    assert run(str(tmp_path / "nulls.json")).splitlines()[0] == "exit-code=2"


def test_baseline_sh_explicit_current_dir_and_out(tmp_path):
    (tmp_path / "b.json").write_text(GOOD, encoding="utf-8")
    current = tmp_path / "rust"
    current.mkdir()
    (current / "results.json").write_text(GOOD, encoding="utf-8")
    out_file = tmp_path / "work" / "compare.txt"
    out_file.parent.mkdir()
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    tool = tool_script(tmp_path, 'echo "args: $*"; exit 0')
    env = {
        "P11CA_PY": sys.executable, "P11CA_BIN": tool, "P11CA_BASELINE": str(tmp_path / "b.json"),
        "P11CA_CURRENT": str(current), "P11CA_OUT": str(out_file), "GITHUB_OUTPUT": str(out),
    }
    proc = sh("baseline.sh", env=env)
    assert proc.returncode == 0, proc.stderr
    assert out.read_text(encoding="utf-8").splitlines()[0] == "exit-code=0"
    want = f"args: compare-results {tmp_path}/b.json {current}/results.json"
    assert want in out_file.read_text(encoding="utf-8")


def test_baseline_sh_current_wrong_shape(tmp_path):
    (tmp_path / "b.json").write_text(GOOD, encoding="utf-8")
    (tmp_path / "c.json").write_text("[]", encoding="utf-8")
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    env = {
        "P11CA_PY": sys.executable, "P11CA_BIN": tool_script(tmp_path, "exit 0"),
        "P11CA_BASELINE": str(tmp_path / "b.json"), "P11CA_CURRENT": str(tmp_path / "c.json"),
        "P11CA_OUT": str(tmp_path / "cmp.txt"), "GITHUB_OUTPUT": str(out),
    }
    sh("baseline.sh", env=env)
    assert out.read_text(encoding="utf-8").splitlines()[0] == "exit-code=2"


def test_run_sh_tees_and_keeps_exit_code(tmp_path):
    out = tmp_path / "out.txt"
    log = tmp_path / "logs" / "test.log"
    tool = tmp_path / "fake-tool"
    tool.write_text(
        "#!/usr/bin/env bash\necho 'tool stdout'\necho 'tool stderr' >&2\nexit 3\n",
        encoding="utf-8",
    )
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    env = {
        "P11CA_BIN": str(tool), "P11CA_MODULE": "m.so", "P11CA_SLOT": "0",
        "P11CA_REPORT_DIR": str(tmp_path), "GITHUB_OUTPUT": str(out),
        "P11CA_LOG": str(log),
    }
    proc = sh("run.sh", "test", env=env)
    assert proc.returncode == 0
    assert out.read_text(encoding="utf-8") == "exit-code=3\njunit-file=\n"
    assert "tool stdout" in proc.stdout and "tool stderr" in proc.stdout
    logged = log.read_text(encoding="utf-8")
    assert "tool stdout" in logged and "tool stderr" in logged
    assert "0 tests" not in logged  # no results.json: nothing was selected-or-not
    doctor_log = tmp_path / "logs" / "doctor.log"
    proc = sh("run.sh", "doctor", env=env | {"P11CA_LOG": str(doctor_log)})
    assert proc.returncode == 3
    assert "tool stdout" in (tmp_path / "doctor.txt").read_text(encoding="utf-8")
    assert "tool stdout" in doctor_log.read_text(encoding="utf-8")


def _selecting_tool(path: Path, report_dir: Path, total: int) -> str:
    """A fake tool that records TOTAL tests in results.json and exits 1."""
    path.write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s' '{{\"summary\":{{\"total\":{total}}},\"units\":[]}}'"
        f" >\"{report_dir}/results.json\"\n"
        "echo tool ran\n"
        "exit 1\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


MARKER = "0 tests selected: check marker and match"


def test_run_sh_writes_zero_tests_marker(tmp_path):
    out = tmp_path / "out.txt"
    report_dir = tmp_path / "report"
    report_dir.mkdir()
    log = tmp_path / "logs" / "test.log"
    base = {
        "P11CA_MODULE": "m.so", "P11CA_SLOT": "0",
        "P11CA_REPORT_DIR": str(report_dir), "GITHUB_OUTPUT": str(out),
        "P11CA_LOG": str(log),
    }
    proc = sh("run.sh", "test",
              env=base | {"P11CA_BIN": _selecting_tool(tmp_path / "t0", report_dir, 0)})
    assert proc.returncode == 0
    assert "exit-code=1" in out.read_text(encoding="utf-8")
    # Exact whole-line match: report.py matches this exact line, so a run.sh
    # rewording must fail loudly here instead of silently desyncing.
    assert MARKER in proc.stdout.splitlines()
    assert MARKER in log.read_text(encoding="utf-8").splitlines()

    out.write_text("", encoding="utf-8")
    log.unlink()
    proc = sh("run.sh", "test",
              env=base | {"P11CA_BIN": _selecting_tool(tmp_path / "t2", report_dir, 2)})
    assert proc.returncode == 0
    assert MARKER not in proc.stdout.splitlines()
    assert MARKER not in log.read_text(encoding="utf-8").splitlines()


def _empty_selection_tool(path: Path, message: str, code: int = 2) -> str:
    """Mimic the REAL tool on empty selection: exit 2, signal on stdout, no results.json."""
    path.write_text(
        "#!/usr/bin/env bash\n"
        f"echo {message!r}\n"
        f"exit {code}\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def test_run_sh_marks_empty_selection_without_results(tmp_path):
    # The real tool fails fast (exit 2) before writing results.json; run.sh
    # must still append the exact marker when the log carries (nothing to run).
    out = tmp_path / "out.txt"
    report_dir = tmp_path / "report"
    report_dir.mkdir()
    log = tmp_path / "logs" / "test.log"
    tool = _empty_selection_tool(
        tmp_path / "empty-tool", "No tests matched the filter (nothing to run)")
    env = {
        "P11CA_BIN": tool, "P11CA_MODULE": "m.so", "P11CA_SLOT": "0",
        "P11CA_REPORT_DIR": str(report_dir), "GITHUB_OUTPUT": str(out),
        "P11CA_LOG": str(log),
    }
    proc = sh("run.sh", "test", env=env)
    assert proc.returncode == 0
    assert out.read_text(encoding="utf-8") == "exit-code=2\njunit-file=\n"
    assert not (report_dir / "results.json").exists()
    assert MARKER in proc.stdout.splitlines()
    assert MARKER in log.read_text(encoding="utf-8").splitlines()


def test_run_sh_no_marker_without_empty_signal(tmp_path):
    # Exit 2 covers all usage errors (bad module path, ...); without the
    # (nothing to run) signal there must be no selection marker.
    out = tmp_path / "out.txt"
    report_dir = tmp_path / "report"
    report_dir.mkdir()
    log = tmp_path / "logs" / "test.log"
    tool = _empty_selection_tool(
        tmp_path / "usage-tool", "Error: module file not found")
    env = {
        "P11CA_BIN": tool, "P11CA_MODULE": "m.so", "P11CA_SLOT": "0",
        "P11CA_REPORT_DIR": str(report_dir), "GITHUB_OUTPUT": str(out),
        "P11CA_LOG": str(log),
    }
    proc = sh("run.sh", "test", env=env)
    assert proc.returncode == 0
    assert out.read_text(encoding="utf-8") == "exit-code=2\njunit-file=\n"
    assert MARKER not in proc.stdout.splitlines()
    assert MARKER not in log.read_text(encoding="utf-8").splitlines()


def test_run_sh_empty_signal_without_log_is_silent(tmp_path):
    # Direct run.sh use without P11CA_LOG: no log to grep, so the log-signal
    # branch is skipped gracefully — no crash, no marker, exit code kept.
    out = tmp_path / "out.txt"
    report_dir = tmp_path / "report"
    report_dir.mkdir()
    tool = _empty_selection_tool(
        tmp_path / "empty-tool", "No tests matched the filter (nothing to run)")
    env = {
        "P11CA_BIN": tool, "P11CA_MODULE": "m.so", "P11CA_SLOT": "0",
        "P11CA_REPORT_DIR": str(report_dir), "GITHUB_OUTPUT": str(out),
    }
    proc = sh("run.sh", "test", env=env)
    assert proc.returncode == 0
    assert out.read_text(encoding="utf-8") == "exit-code=2\njunit-file=\n"
    assert MARKER not in proc.stdout.splitlines()


def test_install_sh_tees_and_keeps_exit_code(tmp_path):
    log = tmp_path / "logs" / "install.log"
    proc, _, _ = fake_install(tmp_path, "0.5.1", P11CA_LOG=str(log))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "pkcs11-check 0.5.1" in log.read_text(encoding="utf-8")

    bad = tmp_path / "bad"
    bad.mkdir()
    bad_log = bad / "install.log"
    proc, _, _ = fake_install(bad, "0.3.1", P11CA_LOG=str(bad_log))
    assert proc.returncode == 2
    assert "older than the minimum supported" in bad_log.read_text(encoding="utf-8")

    # A late failure keeps its exact code through the tee (no cascading to 0 or 2).
    broken = tmp_path / "broken"
    broken.mkdir()
    broken_log = broken / "install.log"
    proc, _, _ = fake_install(broken, "0.5.1", P11CA_LOG=str(broken_log),
                              FAKE_TOOL_FAIL="1")
    assert proc.returncode == 5
    assert "tool is broken" in broken_log.read_text(encoding="utf-8")


def test_prepare_reports_job_pin_presence(tmp_path):
    proc, outputs = prep(tmp_path)
    assert proc.returncode == 0, proc.stdout
    assert outputs["job-pin-set"] == "false"
    proc, outputs = prep(tmp_path, P11TEST_PIN="s3cret-canary-value")
    assert proc.returncode == 0, proc.stdout
    assert outputs["job-pin-set"] == "true"
    # Presence only: the value itself never reaches outputs or logs.
    assert "s3cret-canary-value" not in proc.stdout
    assert "s3cret-canary-value" not in proc.stderr
    assert all("s3cret-canary-value" not in value for value in outputs.values())
    # A secret that a fork does not get is empty, and the tool takes it as no PIN.
    _, outputs = prep(tmp_path, P11TEST_PIN="")
    assert outputs["job-pin-set"] == "false"
    identity = (Path(outputs["report-dir"]) / "identity.txt").read_text(encoding="utf-8")
    assert "pin=no" in identity.splitlines()


def test_shell_tests_honor_test_bash(tmp_path, monkeypatch):
    # Allow local checks with a specific Bash version, including macOS /bin/bash 3.2.
    log = tmp_path / "bash-args.log"
    fake = tmp_path / "fake-bash"
    fake.write_text(
        '#!/bin/sh\necho "$@" >> "$P11CA_FAKE_BASH_LOG"\nexec bash "$@"\n',
        encoding="utf-8",
    )
    fake.chmod(0o755)
    monkeypatch.setenv("P11CA_TEST_BASH", str(fake))
    proc = sh("pristine.sh", "true", env={"P11CA_FAKE_BASH_LOG": str(log)})
    assert proc.returncode == 0, proc.stderr
    assert log.exists(), "scripts were not run through P11CA_TEST_BASH"
    assert log.read_text(encoding="utf-8").splitlines() == [f"{SCRIPTS}/pristine.sh true"]


# --- run.sh: automatic JUnit XML ---

def junit_fake_tool(path: Path, log: Path, *, write_junit: bool = True) -> str:
    """A fake pkcs11-check: it records its arguments and writes the reports it is asked for."""
    body = (
        "#!/usr/bin/env bash\n"
        f'echo "argv: $*" >>"{log}"\n'
        'out=""; junit=""; prev=""\n'
        'for word in "$@"; do\n'
        '  if [ "$prev" = --output-file ]; then out=$word; fi\n'
        '  if [ "$prev" = --junit-file ]; then junit=$word; fi\n'
        '  prev=$word\n'
        "done\n"
        "printf '%s' '{\"summary\":{\"total\":2},\"units\":[]}' >\"$out\"\n"
    )
    if write_junit:
        body += "printf '%s\\n' '<testsuite name=\"smoke\" tests=\"2\"/>' >\"$junit\"\n"
    path.write_text(body + "exit 1\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def junit_run(tmp_path: Path, tool: str, report_dir: Path,
              out_name: str = "out.txt", **env: str):
    out = tmp_path / out_name
    values = {
        "P11CA_BIN": tool, "P11CA_MODULE": "m.so", "P11CA_SLOT": "0",
        "P11CA_REPORT_DIR": str(report_dir), "GITHUB_OUTPUT": str(out),
    } | env
    proc = sh("run.sh", "test", env=values)
    return proc, out.read_text(encoding="utf-8") if out.exists() else ""


def test_run_sh_asks_for_junit_with_one_call_of_the_tool(tmp_path):
    report_dir = tmp_path / "report"
    report_dir.mkdir()
    log = tmp_path / "argv.log"
    proc, outputs = junit_run(tmp_path, junit_fake_tool(tmp_path / "tool", log), report_dir)
    assert proc.returncode == 0, proc.stderr
    (call,) = log.read_text(encoding="utf-8").splitlines()
    assert f"--junit-file {report_dir}/junit.xml" in call
    assert outputs.splitlines() == ["exit-code=1", f"junit-file={report_dir}/junit.xml"]


def test_run_sh_junit_file_empty_when_tool_writes_nothing(tmp_path):
    report_dir = tmp_path / "report"
    report_dir.mkdir()
    tool = junit_fake_tool(tmp_path / "tool", tmp_path / "argv.log", write_junit=False)
    proc, outputs = junit_run(tmp_path, tool, report_dir)
    assert proc.returncode == 0, proc.stderr
    assert "junit-file=" in outputs.splitlines()


# --- python.sh: interpreter selection ---

def fake_interpreter(path: Path, version: str) -> str:
    """An executable that reports `Python <version>` for --version."""
    path.write_text(f'#!/bin/sh\necho "Python {version}"\n', encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def pick(tmp_path: Path, **env: str):
    out = tmp_path / "pick-out.txt"
    out.write_text("", encoding="utf-8")
    values = {
        "GITHUB_OUTPUT": str(out),
        "RUNNER_TEMP": str(tmp_path / "rt"),
        "RUNNER_OS": "Linux",
        "RUNNER_ARCH": "X64",
    } | env
    proc = sh("python.sh", env=values)
    outputs = dict(
        line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines() if line
    )
    return proc, outputs


def clean_host(tmp_path: Path) -> dict[str, str]:
    """Container probes pointed at known-absent paths (hermetic off-container)."""
    return {
        "P11CA_DOCKERENV": str(tmp_path / "no-dockerenv"),
        "P11CA_CGROUP": str(tmp_path / "no-cgroup"),
    }


def old_system_bin(tmp_path: Path) -> Path:
    """A bin dir whose python3 and python are both too old (3.9)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    fake_interpreter(bindir / "python3", "3.9.18")
    fake_interpreter(bindir / "python", "3.9.18")
    return bindir


FAKE_UV = """#!/bin/sh
# A stand-in for the uv binary: installs nothing, finds a canned interpreter.
[ -n "${FAKE_UV_MARKER-}" ] && touch "$FAKE_UV_MARKER"
if [ -n "${FAKE_UV_LOG-}" ]; then
  printf 'argv: %s // INSTALL_DIR=%s CACHE_DIR=%s MANAGED=%s\\n' "$*" \\
    "${UV_PYTHON_INSTALL_DIR-}" "${UV_CACHE_DIR-}" "${UV_MANAGED_PYTHON-}" >> "$FAKE_UV_LOG"
fi
if [ "$1 $2" = "python install" ]; then echo "installed $3"; exit 0; fi
if [ "$1 $2" = "python find" ]; then echo "$FAKE_UV_PYTHON"; exit 0; fi
echo "unexpected uv argv: $*"; exit 9
"""


def fake_uv_tarball(path: Path, bindir: Path) -> str:
    """A .tar.gz mirroring the real layout (one top-level dir holding uv)."""
    uv = bindir / "uv"
    uv.write_text(FAKE_UV, encoding="utf-8")
    uv.chmod(0o755)
    with tarfile.open(path, "w:gz") as tar:
        tar.add(uv, arcname="fake-uv-dist/uv")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_python_input_wins(tmp_path):
    # The explicit input beats even a hosted runner that could use setup-python.
    explicit = fake_interpreter(tmp_path / "mypy", "3.13.5")
    proc, outputs = pick(
        tmp_path, P11CA_PYTHON=explicit, RUNNER_ENVIRONMENT="github-hosted",
        **clean_host(tmp_path),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert outputs == {"python": explicit, "source": "input"}


def test_python_input_too_old_exits_2(tmp_path):
    old = fake_interpreter(tmp_path / "oldpy", "3.9.18")
    proc, _ = pick(tmp_path, P11CA_PYTHON=old, RUNNER_ENVIRONMENT="self-hosted")
    assert proc.returncode == 2
    assert "::error::" in proc.stdout
    assert old in proc.stdout  # names the offending path
    missing = tmp_path / "no-such-python"
    proc, _ = pick(tmp_path, P11CA_PYTHON=str(missing), RUNNER_ENVIRONMENT="self-hosted")
    assert proc.returncode == 2
    assert "::error::" in proc.stdout


def test_hosted_uses_setup_python(tmp_path):
    proc, outputs = pick(
        tmp_path, RUNNER_ENVIRONMENT="github-hosted", **clean_host(tmp_path))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert outputs["source"] == "setup-python"
    # Empty on purpose: the install step's `outputs.python || steps.py...`
    # falls through to setup-python's own path.
    assert outputs["python"] == ""


@pytest.mark.parametrize("signal", ["dockerenv", "cgroup"])
def test_container_uses_system_python_312(tmp_path, signal):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    system = fake_interpreter(bindir / "python3", "3.12.0")
    env = {"RUNNER_ENVIRONMENT": "github-hosted",
           "PATH": f"{bindir}:{os.environ['PATH']}"}
    if signal == "dockerenv":
        marker = tmp_path / "dockerenv"
        marker.write_text("", encoding="utf-8")
        env["P11CA_DOCKERENV"] = str(marker)
        env["P11CA_CGROUP"] = str(tmp_path / "no-cgroup")
    else:
        cgroup = tmp_path / "cgroup"
        cgroup.write_text("12:memory:/docker/abc123\n", encoding="utf-8")
        env["P11CA_DOCKERENV"] = str(tmp_path / "no-dockerenv")
        env["P11CA_CGROUP"] = str(cgroup)
    proc, outputs = pick(tmp_path, **env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert outputs == {"python": system, "source": "system"}


NO_VENV = """#!/bin/sh
# Debian without python3-venv: a good version that cannot make an environment.
if [ "$1" = --version ]; then echo "Python 3.13.5"; exit 0; fi
case "$*" in *ensurepip*) exit 1 ;; esac
exit 0
"""


def test_a_python_input_without_venv_says_what_to_install(tmp_path):
    python = tmp_path / "mypy"
    python.write_text(NO_VENV, encoding="utf-8")
    python.chmod(0o755)
    proc, _ = pick(tmp_path, P11CA_PYTHON=str(python), RUNNER_ENVIRONMENT="self-hosted")
    assert proc.returncode == 2
    assert "::error::" in proc.stdout and "python3-venv" in proc.stdout


@pytest.mark.parametrize("kind", ["too old", "no venv"])
def test_an_unusable_system_python_falls_to_uv(tmp_path, kind):
    bindir = old_system_bin(tmp_path)
    if kind == "no venv":
        (bindir / "python3").write_text(NO_VENV, encoding="utf-8")
    managed = fake_interpreter(tmp_path / "uv-python", "3.13.1")
    digest = fake_uv_tarball(tmp_path / "uv.tar.gz", bindir)
    marker = tmp_path / "uv-ran"
    proc, outputs = pick(
        tmp_path, RUNNER_ENVIRONMENT="self-hosted",
        PATH=f"{bindir}:{os.environ['PATH']}",
        P11CA_UV_URL=f"file://{tmp_path / 'uv.tar.gz'}",
        P11CA_UV_SHA=digest,
        FAKE_UV_PYTHON=managed,
        FAKE_UV_MARKER=str(marker),
        P11CA_MUSL_GLOB=str(tmp_path / "no-loader-*"),
        **clean_host(tmp_path),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert outputs == {"python": managed, "source": "uv"}
    assert (tmp_path / "rt" / "p11ca-uv").is_dir()
    assert marker.exists(), "the downloaded uv was never executed"


def test_uv_python_contained_under_runner_temp(tmp_path):
    # uv's defaults (~/.local/share/uv, ~/.cache/uv, a linked bin python)
    # persist on self-hosted runners: the fallback must pin the install dir,
    # the cache, and managed-only resolution under RUNNER_TEMP. Asserted from
    # the fake uv's own observation of its argv and environment.
    bindir = old_system_bin(tmp_path)
    managed = fake_interpreter(tmp_path / "uv-python", "3.13.1")
    digest = fake_uv_tarball(tmp_path / "uv.tar.gz", bindir)
    uvlog = tmp_path / "uv-argv.log"
    proc, outputs = pick(
        tmp_path, RUNNER_ENVIRONMENT="self-hosted",
        PATH=f"{bindir}:{os.environ['PATH']}",
        P11CA_UV_URL=f"file://{tmp_path / 'uv.tar.gz'}",
        P11CA_UV_SHA=digest,
        FAKE_UV_PYTHON=managed,
        FAKE_UV_LOG=str(uvlog),
        P11CA_MUSL_GLOB=str(tmp_path / "no-loader-*"),
        **clean_host(tmp_path),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert outputs == {"python": managed, "source": "uv"}
    uvdir = tmp_path / "rt" / "p11ca-uv"
    lines = uvlog.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2, lines
    install, find = lines
    for line in lines:
        assert f"INSTALL_DIR={uvdir}/python" in line, line
        assert f"CACHE_DIR={uvdir}/cache" in line, line
        assert "MANAGED=1" in line, line
        assert "--managed-python" in line, line
    assert "python install" in install and "--no-bin" in install, install
    assert "3.13" in install, install
    assert "python find" in find and "--no-bin" not in find, find
    assert "3.13" in find, find


def test_uv_sha_mismatch_exits_2(tmp_path):
    bindir = old_system_bin(tmp_path)
    digest = fake_uv_tarball(tmp_path / "uv.tar.gz", bindir)
    assert digest != "0" * 64
    marker = tmp_path / "uv-ran"
    proc, _ = pick(
        tmp_path, RUNNER_ENVIRONMENT="self-hosted",
        PATH=f"{bindir}:{os.environ['PATH']}",
        P11CA_UV_URL=f"file://{tmp_path / 'uv.tar.gz'}",
        P11CA_UV_SHA="0" * 64,
        FAKE_UV_PYTHON="/nonexistent",
        FAKE_UV_MARKER=str(marker),
        P11CA_MUSL_GLOB=str(tmp_path / "no-loader-*"),
        **clean_host(tmp_path),
    )
    assert proc.returncode == 2
    assert "::error::" in proc.stdout
    assert "SHA-256" in proc.stdout
    # Verified before anything runs: the archive is dropped, nothing extracted.
    assert not marker.exists(), "uv ran despite the SHA mismatch"
    uvdir = tmp_path / "rt" / "p11ca-uv"
    assert [p.name for p in uvdir.iterdir()] == []


def test_no_ldd_means_not_musl(tmp_path):
    # Minimal images and macOS have no ldd: that reads as "not musl" and the
    # uv fallback proceeds, instead of crashing the probe.
    bindir = old_system_bin(tmp_path)
    for tool in ("bash", "curl", "sha256sum", "cut", "tar", "gzip", "mkdir", "rm",
                 "chmod", "touch"):
        src = shutil.which(tool)
        assert src, f"{tool} missing on the test host"
        (bindir / tool).symlink_to(src)
    assert shutil.which("ldd", path=str(bindir)) is None
    managed = fake_interpreter(tmp_path / "uv-python", "3.13.1")
    digest = fake_uv_tarball(tmp_path / "uv.tar.gz", bindir)
    proc, outputs = pick(
        tmp_path, RUNNER_ENVIRONMENT="self-hosted",
        PATH=str(bindir),
        P11CA_UV_URL=f"file://{tmp_path / 'uv.tar.gz'}",
        P11CA_UV_SHA=digest,
        FAKE_UV_PYTHON=managed,
        P11CA_MUSL_GLOB=str(tmp_path / "no-loader-*"),
        **clean_host(tmp_path),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert outputs == {"python": managed, "source": "uv"}


@needs_pip
def test_glibc_with_the_musl_package_is_not_musl(tmp_path):
    (tmp_path / "ld-musl-x86_64.so.1").touch()
    ldd = tmp_path / "bin" / "ldd"
    ldd.parent.mkdir()
    ldd.write_text('#!/bin/sh\necho "ldd (Ubuntu GLIBC 2.42) 2.42"\n', encoding="utf-8")
    ldd.chmod(0o755)
    proc, outputs = plan(
        tmp_path, PATH=f"{ldd.parent}:{os.environ['PATH']}",
        P11CA_MUSL_GLOB=str(tmp_path / "ld-musl-*.so.1"),
    )
    assert proc.returncode == 0 and outputs["uv"], proc.stdout


def test_musl_unsupported(tmp_path):
    bindir = old_system_bin(tmp_path)
    ldd = bindir / "ldd"
    # Like the real musl ldd: banner on stderr, nonzero exit. Under
    # `set -o pipefail` that exit status must not mask the match.
    ldd.write_text('#!/bin/sh\necho "musl libc (x86_64)" >&2\nexit 1\n', encoding="utf-8")
    ldd.chmod(0o755)
    proc, _ = pick(
        tmp_path, RUNNER_ENVIRONMENT="self-hosted",
        PATH=f"{bindir}:{os.environ['PATH']}",
        **clean_host(tmp_path),
    )
    assert proc.returncode == 2
    assert "::error::Alpine needs its own Python 3.12+: run apk add python3 first" in proc.stdout
    # The musl refusal fires before any uv download is attempted.
    assert not (tmp_path / "rt" / "p11ca-uv").exists()


def test_musl_loader_glob_without_ldd(tmp_path):
    # ldd-less minimal images still ship /lib/ld-musl-*.so.1: the loader glob
    # is the fallback probe. P11CA_MUSL_GLOB stands in for /lib (untouchable
    # in a test), and PATH has no ldd.
    bindir = old_system_bin(tmp_path)
    (bindir / "bash").symlink_to(shutil.which("bash"))
    (tmp_path / "ld-musl-x86_64.so.1").write_text("", encoding="utf-8")
    proc, _ = pick(
        tmp_path, RUNNER_ENVIRONMENT="self-hosted",
        PATH=str(bindir),
        P11CA_MUSL_GLOB=str(tmp_path / "ld-musl-*.so.1"),
        **clean_host(tmp_path),
    )
    assert proc.returncode == 2
    assert "::error::Alpine needs its own Python 3.12+: run apk add python3 first" in proc.stdout
    assert not (tmp_path / "rt" / "p11ca-uv").exists()


def test_unsupported_runner_reports_error_text(tmp_path):
    # uv_asset fails on exotic RUNNER_OS/RUNNER_ARCH. It runs inside $(...),
    # so the ::error:: text must still reach output — not die captured with
    # an empty log (rc 2, silent).
    bindir = old_system_bin(tmp_path)
    proc, _ = pick(
        tmp_path, RUNNER_ENVIRONMENT="self-hosted",
        RUNNER_OS="BogusOS", RUNNER_ARCH="BogusArch",
        PATH=f"{bindir}:{os.environ['PATH']}",
        P11CA_MUSL_GLOB=str(tmp_path / "no-loader-*"),
        **clean_host(tmp_path),
    )
    assert proc.returncode == 2
    combined = proc.stdout + proc.stderr
    assert "::error::" in combined, f"empty failure log: rc={proc.returncode}"
    assert "unsupported runner for the uv fallback" in combined
    assert "BogusOS/BogusArch" in combined


def test_missing_sha_tools_reports_error_text(tmp_path):
    # sha256_file fails inside $(...) when neither sha256sum nor shasum
    # exists: the message must still reach output.
    bindir = old_system_bin(tmp_path)
    for tool in ("bash", "curl", "mkdir"):
        src = shutil.which(tool)
        assert src, f"{tool} missing on the test host"
        (bindir / tool).symlink_to(src)
    assert shutil.which("sha256sum", path=str(bindir)) is None
    assert shutil.which("shasum", path=str(bindir)) is None
    digest = fake_uv_tarball(tmp_path / "uv.tar.gz", bindir)
    proc, _ = pick(
        tmp_path, RUNNER_ENVIRONMENT="self-hosted",
        PATH=str(bindir),
        P11CA_UV_URL=f"file://{tmp_path / 'uv.tar.gz'}",
        P11CA_UV_SHA=digest,
        P11CA_MUSL_GLOB=str(tmp_path / "no-loader-*"),
        **clean_host(tmp_path),
    )
    assert proc.returncode == 2
    combined = proc.stdout + proc.stderr
    assert "::error::" in combined, f"empty failure log: rc={proc.returncode}"
    assert "need sha256sum or shasum" in combined


SHARD = {
    "P11CA_SHARD_PLAN": "plan bundle", "P11CA_SHARD_INDEX": "0",
    "P11CA_SHARD_RESOURCE_ID": "runner-a", "P11CA_SHARD_ATTEMPT_ID": "attempt-a",
    "P11CA_RUNTIME_EQUIVALENCE_SHA256": "b" * 64,
}
WORKERS = {"P11CA_WORKER_CONFIG": "worker list.toml", "P11CA_WORKERS": "2"}


@pytest.mark.parametrize("workers", [{}, WORKERS])
def test_planned_shard(tmp_path, workers):
    env = SHARD | workers
    proc, outputs = prep(tmp_path, **env)
    assert proc.returncode == 0
    assert not list(Path(outputs["report-dir"]).iterdir())
    assert (Path(outputs["work-dir"]) / "identity.txt").is_file()
    argv = dry("test", tmp_path, **env)
    assert argv[argv.index("--isolation") + 1] == "file"
    override = dry("test", tmp_path, **env, P11CA_ARGS="--isolation=auto")
    assert "--isolation" not in override and "--isolation=auto" in override
    for key, value in env.items():
        flag = "--" + key.removeprefix("P11CA_").lower().replace("_", "-")
        assert argv[argv.index(flag) + 1] == value
    assert ("--slot" in argv) == (not workers)
    assert "--state-file" not in argv and "--policy-file" not in argv
    assert "--output-file" in argv
    tool = tmp_path / "tool"
    tool.write_text('#!/bin/bash\necho "$@" >> argv\n')
    tool.chmod(0o755)
    proc = sh("run.sh", "test", cwd=tmp_path, env=env | {
        "P11CA_BIN": str(tool), "P11CA_MODULE": "m.so",
        "P11CA_REPORT_DIR": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "out"),
    })
    assert proc.returncode == 0
    assert (tmp_path / "argv").read_text().splitlines() == [" ".join(argv[1:])]


def test_worker_defaults_and_identity(tmp_path):
    argv = dry("test", tmp_path, P11CA_WORKER_CONFIG="w.toml")
    assert "--slot" not in argv and "--state-file" in argv
    assert argv[argv.index("--workers") + 1] == "1"
    identities = [
        prep(tmp_path, RUNNER_TEMP=str(tmp_path / str(i)),
             **env)[1]["identity"]
        for i, env in enumerate([{}, WORKERS, SHARD, SHARD | WORKERS])
    ]
    assert len(set(identities)) == 4


def test_the_profile_uses_the_first_worker(tmp_path):
    assert prep(tmp_path, **WORKERS, P11CA_PROFILE="full")[1]["profile"] == "full"
    assert prep(tmp_path, **SHARD, P11CA_PROFILE="full")[0].returncode == 2
    argv = dry("profile", tmp_path, **WORKERS, P11CA_VPY="/venv/python")
    at = argv.index("profile")
    assert argv[0] == "/venv/python" and argv[1].endswith("/first_worker.py")
    assert argv[2] == "worker list.toml" and at == 4
    assert "--slot" not in argv and "--worker-config" not in argv


@pytest.mark.parametrize(("value", "code"), [
    ("folded", 0), ("full", 0), ("false", 0), ("", 0), ("no", 2),
])
def test_the_values_of_summary(tmp_path, value, code):
    assert prep(tmp_path, P11CA_SUMMARY=value)[0].returncode == code


@pytest.mark.parametrize("env", [
    {"P11CA_WORKERS": "2"}, WORKERS | {"P11CA_WORKERS": "0"},
    WORKERS | {"P11CA_SLOT": "1"}, {"P11CA_SHARD_INDEX": "1"},
    SHARD | {"P11CA_RUNTIME_EQUIVALENCE_SHA256": "bad"},
    SHARD | {"P11CA_SHARD_INDEX": "-1"}, SHARD | {"P11CA_FETCH_DATA": "all"},
    {"P11CA_ARGS": "--worker-config=w.toml"}, {"P11CA_ARGS": "--shard-plan plan"},
])
def test_parallel_inputs_rejected_before_provider(tmp_path, env):
    assert prep(tmp_path, **env)[0].returncode == 2


@pytest.mark.parametrize(("args", "word"), [
    ("--slot 1", "slot"), ("--timeout 9 --slot=1", "slot"), ("--marker interop", "marker"),
    ("--match x", "match"), ("--module x.so", "module"), ("-m x.so", "module"),
    ("--pin 1234", "pin"), ("--so-pin=1", "so-pin"), ("--output rich", "--output"),
    ("-o rich", "--output"), ("--output-file x", "--output-file"),
    ("--state-file x", "--state-file"), ("--policy-file x", "--policy-file"),
    ("--timeout 9\n--junit-file=x", "--junit-file"),
])
def test_prepare_refuses_args_that_contradict_the_action(tmp_path, args, word):
    """Doctor and profile would use another token or selection than the tests."""
    proc, _ = prep(tmp_path, P11CA_ARGS=args)
    assert proc.returncode == 2
    (error,) = [line for line in proc.stdout.splitlines() if line.startswith("::error::")]
    assert word in error and "args" in error and "1234" not in error


@pytest.mark.parametrize("args", [
    "--timeout 300 --skip-slow", "-i 3.0", "--interface=3.0", "--destructive", "--marker-x", "",
])
def test_prepare_accepts_other_args(tmp_path, args):
    proc, _ = prep(tmp_path, P11CA_ARGS=args)
    assert proc.returncode == 0, proc.stdout


@pytest.mark.parametrize("mode", ["doctor", "profile"])
def test_the_short_interface_option_reaches_every_step(tmp_path, mode):
    argv = dry(mode, tmp_path, P11CA_ARGS="--timeout 9 -i3.0")
    assert argv[argv.index("--interface") + 1] == "3.0"


@pytest.mark.parametrize("mode", ["input", "system"])
def test_no_module_of_the_workspace_runs_in_the_interpreter_check(tmp_path, mode):
    """`python -c` and `python -m` look into the current directory first."""
    work = tmp_path / "work"
    work.mkdir()
    (work / "ensurepip.py").write_text(f"open({str(tmp_path / 'ran')!r}, 'w')\n", encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "python3").symlink_to(sys.executable)
    env = {"GITHUB_OUTPUT": str(tmp_path / "out.txt"), "RUNNER_TEMP": str(tmp_path / "rt"),
           "RUNNER_ENVIRONMENT": "self-hosted", "PATH": f"{bindir}:{os.environ['PATH']}"}
    if mode == "input":
        env["P11CA_PYTHON"] = sys.executable
    proc = sh("python.sh", env=env, cwd=work)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not (tmp_path / "ran").exists()
