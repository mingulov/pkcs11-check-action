"""vectors.py: source parsing, cache key, freshness bridge, fetch with retry."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

import vectors

KNOWN = ["wycheproof", "cctv", "acvp", "x509-limbo"]


def test_parse_sources_all():
    assert vectors.parse_sources("all", KNOWN) == KNOWN


def test_parse_sources_list():
    assert vectors.parse_sources("cctv, wycheproof cctv", KNOWN) == ["cctv", "wycheproof"]


def test_parse_sources_empty():
    assert vectors.parse_sources("  ", KNOWN) == []


def test_parse_sources_unknown():
    with pytest.raises(ValueError, match="nope"):
        vectors.parse_sources("cctv nope", KNOWN)


def test_cache_key():
    want = "pkcs11-check-vectors-v1-linux-cctv-wycheproof-" + hashlib.sha256(b"x").hexdigest()[:16]
    assert vectors.cache_key("Linux", ["wycheproof", "cctv"], b"x") == want


def test_default_data_dir_env(tmp_path):
    assert vectors.default_data_dir({"PKCS11_CHECK_DATA_DIR": str(tmp_path)}) == tmp_path


def test_default_data_dir_home():
    want = Path.home() / ".local" / "share" / "pkcs11-check" / "data"
    assert vectors.default_data_dir({}) == want


MANIFEST = {"cctv": {"commit": "abc"}, "wycheproof": {"commit": "def"}}


def _versions(data_dir: Path, payload: str) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "versions.json").write_text(payload, encoding="utf-8")


def test_stale_sources_current(tmp_path):
    (tmp_path / "cctv").mkdir()
    _versions(tmp_path, json.dumps({"cctv": {"commit": "abc"}}))
    assert vectors.stale_sources(tmp_path, ["cctv"], MANIFEST) == []


def test_stale_sources_missing_dir(tmp_path):
    _versions(tmp_path, json.dumps({"cctv": {"commit": "abc"}}))
    assert vectors.stale_sources(tmp_path, ["cctv"], MANIFEST) == ["cctv"]


def test_stale_sources_other_commit(tmp_path):
    (tmp_path / "cctv").mkdir()
    _versions(tmp_path, json.dumps({"cctv": {"commit": "old"}}))
    assert vectors.stale_sources(tmp_path, ["cctv"], MANIFEST) == ["cctv"]


def test_stale_sources_corrupt_versions(tmp_path):
    (tmp_path / "cctv").mkdir()
    _versions(tmp_path, "{not json")
    assert vectors.stale_sources(tmp_path, ["cctv"], MANIFEST) == ["cctv"]


def test_pristine_env_drops():
    env = {key: "x" for key in vectors.PRISTINE_DROP} | {"HTTPS_PROXY": "p", "PATH": "/bin"}
    clean = vectors.pristine_env(env)
    assert not set(vectors.PRISTINE_DROP) & set(clean)
    assert clean["HTTPS_PROXY"] == "p"
    assert set(vectors.PRISTINE_DROP) == {
        "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "OPENSSL_CONF",
        "OPENSSL_MODULES", "PYTHONPATH", "PYTHONHOME",
    }


class FakeRun:
    def __init__(self, codes):
        self.codes = list(codes)
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, argv, env=None, check=False):
        self.calls.append((argv, env))
        return subprocess.CompletedProcess(argv, self.codes.pop(0))


def test_fetch_sources_retries_then_succeeds(tmp_path):
    run, slept = FakeRun([1, 0]), []
    failed = vectors.fetch_sources("tool", ["cctv"], tmp_path, run=run, sleep=slept.append)
    assert failed == []
    assert len(run.calls) == 2
    assert slept == [15]


def test_fetch_sources_gives_up(tmp_path):
    run, slept = FakeRun([1, 1, 1]), []
    failed = vectors.fetch_sources("tool", ["cctv"], tmp_path, run=run, sleep=slept.append)
    assert failed == ["cctv"]
    assert len(run.calls) == 3
    assert slept == [15, 45]


def test_fetch_sources_command_shape(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENSSL_CONF", "/poison.cnf")
    run = FakeRun([0])
    vectors.fetch_sources("/t/pkcs11-check", ["cctv"], tmp_path, run=run, sleep=lambda _: None)
    argv, env = run.calls[0]
    assert argv == ["/t/pkcs11-check", "fetch-data", "cctv", "--data-dir", str(tmp_path)]
    assert "OPENSSL_CONF" not in env


needs_tool = pytest.mark.skipif(
    __import__("importlib.util").util.find_spec("pkcs11_check") is None,
    reason="pkcs11-check not installed",
)


@needs_tool
def test_manifest_path_real():
    path = vectors.manifest_path()
    assert path.is_file()
    manifest = vectors.load_manifest(path)
    assert isinstance(manifest["wycheproof"]["commit"], str)


def _outputs(path: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines())


@needs_tool
def test_main_plan_present(tmp_path, monkeypatch):
    manifest = vectors.load_manifest(vectors.manifest_path())
    data = tmp_path / "data"
    (data / "cctv").mkdir(parents=True)
    _versions(data, json.dumps({"cctv": {"commit": manifest["cctv"]["commit"]}}))
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_FETCH_DATA", "cctv")
    monkeypatch.setenv("RUNNER_OS", "Linux")
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(data))
    assert vectors.main(["plan"]) == 0
    got = _outputs(out)
    assert got["vectors"] == "present"
    assert got["sources"] == "cctv"
    assert got["data-dir"] == str(data)
    assert got["key"].startswith("pkcs11-check-vectors-v1-linux-cctv-")


@needs_tool
def test_main_plan_unknown_source(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    monkeypatch.setenv("P11CA_FETCH_DATA", "nope")
    monkeypatch.setenv("RUNNER_OS", "Linux")
    assert vectors.main(["plan"]) == 2
    assert "::error::" in capsys.readouterr().out


@needs_tool
def test_main_fetch_runs_tool_for_stale_only(tmp_path, monkeypatch):
    manifest = vectors.load_manifest(vectors.manifest_path())
    data = tmp_path / "data"
    # A fake tool that "fetches" by stamping versions.json the way the real one does.
    tool = tmp_path / "fake-tool"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys, pathlib\n"
        "name, d = sys.argv[2], pathlib.Path(sys.argv[4])\n"
        "(d / name).mkdir(parents=True, exist_ok=True)\n"
        "v = d / 'versions.json'\n"
        "doc = json.loads(v.read_text()) if v.exists() else {}\n"
        f"doc[name] = {{'commit': {manifest['cctv']['commit']!r}}}\n"
        "v.write_text(json.dumps(doc))\n",
        encoding="utf-8",
    )
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_BIN", str(tool))
    monkeypatch.setenv("P11CA_SOURCES", "cctv")
    monkeypatch.setenv("P11CA_DATA_DIR", str(data))
    assert vectors.main(["fetch"]) == 0
    assert _outputs(out)["vectors"] == "fetched"
    assert (data / "cctv").is_dir()
    # Second time: nothing stale, the tool must not be needed.
    os.remove(out)
    monkeypatch.setenv("P11CA_BIN", str(tmp_path / "does-not-exist"))
    assert vectors.main(["fetch"]) == 0
    assert _outputs(out)["vectors"] == "restored"


def test_known_sources_skip_non_table_keys():
    manifest = {"cctv": {"commit": "a"}, "observed_at": "2026-12-03", "odd": {"url": "x"}}
    assert vectors.known_sources(manifest) == ["cctv"]


def test_main_plan_unknown_source_non_ascii_cp1252(tmp_path):
    import os
    import subprocess
    import sys

    from conftest import SCRIPTS

    out = tmp_path / "out.txt"
    env = dict(os.environ, PYTHONIOENCODING="cp1252", P11CA_FETCH_DATA="π",
               GITHUB_OUTPUT=str(out), RUNNER_OS="Windows")
    proc = subprocess.run([sys.executable, str(SCRIPTS / "vectors.py"), "plan"], env=env,
                          capture_output=True, check=False)
    assert proc.returncode == 2, proc.stderr.decode("utf-8", "replace")
    assert "::error::fetch-data" in proc.stdout.decode("utf-8")
