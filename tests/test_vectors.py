"""vectors.py: source parsing, per-source cache keys, data-dir lock, fetch with retry."""

from __future__ import annotations

import ctypes
import json
import os
import stat
import subprocess
import sys
import threading
import time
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


def test_per_source_key_independent_of_other_sources():
    # Exact format, one source per key: only the OS, this source and its pin.
    # Other sources have no parameter to leak through, so a pin move elsewhere
    # can never invalidate this source's cache entry.
    key = vectors.cache_key("linux", "cctv", "abc123")
    assert key == "pkcs11-check-vectors-v1-linux-cctv-abc123"
    assert vectors.cache_key("linux", "cctv", "def456") != key
    assert vectors.cache_key("linux", "wycheproof", "abc123") != key
    assert vectors.cache_key("windows", "cctv", "abc123") != key
    assert "wycheproof" not in key and "def456" not in key


def test_key_has_no_absolute_path(tmp_path):
    # The key stays portable across runners: it never embeds the data dir (or
    # any path), so an entry restores wherever the run keeps its vectors.
    key = vectors.cache_key("linux", "cctv", "abc123")
    assert "/" not in key and "\\" not in key
    assert not os.path.isabs(key)
    assert str(tmp_path) not in key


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


def test_lock_waits_then_proceeds(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    entered = threading.Event()

    def waiter():
        with vectors.data_lock(data, timeout_s=30):
            entered.set()

    with vectors.data_lock(data, timeout_s=30):
        thread = threading.Thread(target=waiter)
        thread.start()
        assert not entered.wait(timeout=2), "second holder entered a held lock"
    assert entered.wait(timeout=30), "waiter never acquired the freed lock"
    thread.join(timeout=30)
    assert not thread.is_alive()
    # Released: a fresh acquire succeeds immediately and leaves nothing behind.
    with vectors.data_lock(data, timeout_s=5):
        pass
    assert not (tmp_path / "data.lock").exists()


def test_lock_timeout_message_names_path(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    with vectors.data_lock(data, timeout_s=30):
        with pytest.raises(TimeoutError) as excinfo:
            with vectors.data_lock(data, timeout_s=1):
                pass
    message = str(excinfo.value)
    assert str(data) in message
    assert "timed out" in message


def test_stale_lock_with_dead_pid_is_taken(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = tmp_path / "data.lock"
    lock_dir.mkdir()
    # A genuinely dead pid: spawn and reap a trivial process.
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    assert proc.wait(timeout=30) == 0
    (lock_dir / "pid").write_text(str(proc.pid), encoding="utf-8")
    old = time.time() - 3600
    os.utime(lock_dir, (old, old))
    with vectors.data_lock(data, timeout_s=30):
        assert (lock_dir / "pid").read_text(encoding="utf-8").strip() == str(os.getpid())
    assert not lock_dir.exists(), "lock dir left behind after release"


def test_lock_without_pid_file_is_taken_when_old(tmp_path):
    # No pid file and an old mtime: the holder crashed between mkdir and the
    # pid write, so the lock is stale and must be taken over.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = tmp_path / "data.lock"
    lock_dir.mkdir()
    old = time.time() - 3600
    os.utime(lock_dir, (old, old))
    with vectors.data_lock(data, timeout_s=30):
        pass
    assert not lock_dir.exists()


def test_lock_with_garbage_pid_is_taken_when_old(tmp_path):
    # An unparsable pid file behaves like a missing one: stale only once old.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = tmp_path / "data.lock"
    lock_dir.mkdir()
    (lock_dir / "pid").write_text("not-a-pid", encoding="utf-8")
    old = time.time() - 3600
    os.utime(lock_dir, (old, old))
    with vectors.data_lock(data, timeout_s=30):
        pass
    assert not lock_dir.exists()


def test_lock_without_pid_file_waits_when_fresh(tmp_path):
    # No pid file but a fresh mtime: the holder may be between mkdir and the
    # pid write, so the lock must be waited on, never stolen.
    data = tmp_path / "data"
    data.mkdir()
    (tmp_path / "data.lock").mkdir()
    with pytest.raises(TimeoutError):
        with vectors.data_lock(data, timeout_s=1):
            pass


class _FakeKernel32:
    """Fake ctypes.windll.kernel32 for win32 liveness tests (Linux-safe)."""

    def __init__(self, *, open_handle=1234, exit_code=259, exit_ok=True,
                 last_error=0, open_exc=None):
        self.open_handle = open_handle
        self.exit_code = exit_code
        self.exit_ok = exit_ok
        self.last_error = last_error
        self.open_exc = open_exc
        self.open_calls = 0
        self.closed: list[int] = []

    def OpenProcess(self, _access, _inherit, _pid):
        self.open_calls += 1
        if self.open_exc is not None:
            raise self.open_exc
        return self.open_handle

    def GetExitCodeProcess(self, _handle, lp_exit_code):
        ctypes.cast(lp_exit_code, ctypes.POINTER(ctypes.c_ulong)).contents.value = (
            self.exit_code
        )
        return 1 if self.exit_ok else 0

    def GetLastError(self):
        return self.last_error

    def CloseHandle(self, handle):
        self.closed.append(handle)
        return 1


class _FakeWindll:
    def __init__(self, kernel32):
        self.kernel32 = kernel32


def _mock_win32(monkeypatch, kernel32):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "windll", _FakeWindll(kernel32), raising=False)


def test_win32_pid_alive_live_holder(monkeypatch):
    kernel = _FakeKernel32(open_handle=1234, exit_code=259)  # STILL_ACTIVE
    _mock_win32(monkeypatch, kernel)
    assert vectors._pid_alive(424242) is True
    assert kernel.open_calls >= 1, "win32 branch never consulted OpenProcess"
    assert kernel.closed == [1234], "process handle leaked"


def test_win32_pid_alive_dead_holder_exit_code(monkeypatch):
    # Exit code != STILL_ACTIVE means dead, even for a pid that is live here:
    # os.getpid() is alive on Linux, so the pre-fix os.kill path is True.
    kernel = _FakeKernel32(open_handle=1234, exit_code=0)
    _mock_win32(monkeypatch, kernel)
    assert vectors._pid_alive(os.getpid()) is False
    assert kernel.open_calls >= 1, "win32 branch never consulted OpenProcess"


def test_win32_pid_alive_open_fails_invalid_param_is_dead(monkeypatch):
    kernel = _FakeKernel32(open_handle=0, last_error=87)  # ERROR_INVALID_PARAMETER
    _mock_win32(monkeypatch, kernel)
    assert vectors._pid_alive(os.getpid()) is False


def test_win32_pid_alive_open_fails_access_denied_is_alive(monkeypatch):
    kernel = _FakeKernel32(open_handle=0, last_error=5)  # ERROR_ACCESS_DENIED
    _mock_win32(monkeypatch, kernel)
    assert vectors._pid_alive(424242) is True


def test_win32_probe_error_means_wait(monkeypatch):
    # The probe itself failed: the holder is UNKNOWN, not dead → wait.
    kernel = _FakeKernel32(open_exc=OSError("cannot probe"))
    _mock_win32(monkeypatch, kernel)
    assert vectors._pid_alive(424242) is True


def test_posix_probe_error_means_wait(monkeypatch):
    # An unexpected OSError from os.kill (the Windows sig-0 WinError 87 style
    # failure mode) must mean WAIT (alive), never takeover or a traceback.
    monkeypatch.setattr(sys, "platform", "linux")

    def boom(_pid, _sig):
        raise OSError("cannot probe")

    monkeypatch.setattr(os, "kill", boom)
    assert vectors._pid_alive(424242) is True


def test_win32_lock_live_holder_waits(tmp_path, monkeypatch):
    # Pid is dead on Linux (pre-fix os.kill path would steal it); the mocked
    # win32 probe says live, so data_lock must wait and time out naming path.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = tmp_path / "data.lock"
    lock_dir.mkdir()
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    assert proc.wait(timeout=30) == 0
    (lock_dir / "pid").write_text(str(proc.pid), encoding="utf-8")
    kernel = _FakeKernel32(open_handle=999, exit_code=259)
    _mock_win32(monkeypatch, kernel)
    with pytest.raises(TimeoutError) as excinfo:
        with vectors.data_lock(data, timeout_s=1):
            pass
    assert str(data) in str(excinfo.value)
    assert kernel.open_calls >= 1, "win32 branch never consulted OpenProcess"
    assert lock_dir.exists(), "live holder's lock was stolen"
    assert (lock_dir / "pid").read_text(encoding="utf-8").strip() == str(proc.pid)


def test_win32_lock_dead_holder_is_taken(tmp_path, monkeypatch):
    # Pid is live on Linux (pre-fix os.kill path would wait on it); the mocked
    # win32 probe says dead, so data_lock must take over promptly.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = tmp_path / "data.lock"
    lock_dir.mkdir()
    (lock_dir / "pid").write_text(str(os.getppid()), encoding="utf-8")
    kernel = _FakeKernel32(open_handle=999, exit_code=1)  # != STILL_ACTIVE
    _mock_win32(monkeypatch, kernel)
    with vectors.data_lock(data, timeout_s=5):
        assert (lock_dir / "pid").read_text(encoding="utf-8").strip() == str(os.getpid())
    assert kernel.open_calls >= 1, "win32 branch never consulted OpenProcess"
    assert not lock_dir.exists()


def test_lock_takeover_failure_times_out_without_busy_spin(tmp_path, monkeypatch):
    # A stale lock whose rmtree persistently fails (foreign-owned dir,
    # read-only dir, Windows handle lock) must still hit the deadline and
    # raise TimeoutError naming the path — never busy-spin on bare continue.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = tmp_path / "data.lock"
    lock_dir.mkdir()
    old = time.time() - 3600
    os.utime(lock_dir, (old, old))
    calls: list[int] = []

    def failing_rmtree(*_args, **_kwargs):
        calls.append(1)
        # Silent failure, as the real rmtree(ignore_errors=True) behaves:
        # the lock dir is left in place, so every lap retries the takeover.

    monkeypatch.setattr(vectors.shutil, "rmtree", failing_rmtree)
    start = time.monotonic()
    with pytest.raises(TimeoutError) as excinfo:
        with vectors.data_lock(data, timeout_s=1):
            pass
    elapsed = time.monotonic() - start
    assert str(data) in str(excinfo.value)
    assert elapsed >= 0.9, f"deadline not honored: returned in {elapsed:.2f}s"
    assert len(calls) < 20, f"busy-spin: {len(calls)} takeovers in {elapsed:.2f}s"
    assert lock_dir.exists()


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
    assert json.loads(got["keys"]) == {
        "cctv": f"pkcs11-check-vectors-v1-Linux-cctv-{manifest['cctv']['commit']}"
    }
    assert str(data) not in got["keys"], "keys must not embed the data dir"
    assert "key" not in got, "superseded single-key output is gone"
    for name in vectors.known_sources(manifest):
        assert got[f"requested-{name}"] == ("true" if name == "cctv" else "false"), name


@needs_tool
def test_main_plan_keys_cover_every_requested_source(tmp_path, monkeypatch):
    manifest = vectors.load_manifest(vectors.manifest_path())
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_FETCH_DATA", "cctv wycheproof")
    monkeypatch.setenv("RUNNER_OS", "Linux")
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(tmp_path / "data"))
    assert vectors.main(["plan"]) == 0
    got = _outputs(out)
    assert got["vectors"] == "missing"
    assert json.loads(got["keys"]) == {
        name: f"pkcs11-check-vectors-v1-Linux-{name}-{manifest[name]['commit']}"
        for name in ("cctv", "wycheproof")
    }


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


@needs_tool
def test_concurrent_fetch_second_leg_skips_download(tmp_path):
    # Two legs racing into one empty data dir: the lock serializes the
    # downloads, the loser re-checks under the lock and finds the source
    # fresh, so the tool runs once and the legs report fetched + restored.
    manifest = vectors.load_manifest(vectors.manifest_path())
    data = tmp_path / "data"
    tool = tmp_path / "fake-tool"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys, time, pathlib\n"
        "name, d = sys.argv[2], pathlib.Path(sys.argv[4])\n"
        "time.sleep(2)\n"  # hold the lock: an unlocked rival would overlap
        "(d / name).mkdir(parents=True, exist_ok=True)\n"
        "v = d / 'versions.json'\n"
        "doc = json.loads(v.read_text()) if v.exists() else {}\n"
        f"doc[name] = {{'commit': {manifest['cctv']['commit']!r}}}\n"
        "v.write_text(json.dumps(doc))\n"
        "open(d.parent / 'calls.log', 'a').write('fetch\\n')\n",
        encoding="utf-8",
    )
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    barrier = threading.Barrier(2)
    codes: dict[int, int] = {}

    def leg(n: int) -> None:
        out = tmp_path / f"out{n}.txt"
        env = {
            "P11CA_BIN": str(tool),
            "P11CA_SOURCES": "cctv",
            "P11CA_DATA_DIR": str(data),
            "GITHUB_OUTPUT": str(out),
        }
        barrier.wait(timeout=30)  # raises if the other leg never arrives
        codes[n] = vectors._fetch(env)

    threads = [threading.Thread(target=leg, args=(n,)) for n in (1, 2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not any(thread.is_alive() for thread in threads)
    assert codes == {1: 0, 2: 0}
    got = sorted(_outputs(tmp_path / f"out{n}.txt")["vectors"] for n in (1, 2))
    assert got == ["fetched", "restored"]
    assert (tmp_path / "calls.log").read_text(encoding="utf-8") == "fetch\n"
    assert (data / "cctv").is_dir()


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
