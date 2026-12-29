"""vectors.py: source parsing, per-source cache keys, data-dir lock, fetch with retry."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import socket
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
    assert key == "pkcs11-check-vectors-v2-linux-cctv-abc123"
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


def _pin(data_dir: Path, source: str, pin: str) -> None:
    (data_dir / source).mkdir(parents=True, exist_ok=True)
    (data_dir / source / ".p11ca-pin").write_text(pin, encoding="utf-8")


def test_stale_sources_current(tmp_path):
    _pin(tmp_path, "cctv", "abc")
    _versions(tmp_path, json.dumps({"cctv": {"commit": "abc"}}))
    assert vectors.stale_sources(tmp_path, ["cctv"], MANIFEST) == []


def test_stale_sources_missing_dir(tmp_path):
    _versions(tmp_path, json.dumps({"cctv": {"commit": "abc"}}))
    assert vectors.stale_sources(tmp_path, ["cctv"], MANIFEST) == ["cctv"]


def test_stale_sources_other_commit(tmp_path):
    _pin(tmp_path, "cctv", "old")
    _versions(tmp_path, json.dumps({"cctv": {"commit": "old"}}))
    assert vectors.stale_sources(tmp_path, ["cctv"], MANIFEST) == ["cctv"]


def test_stale_sources_pin_decides_despite_corrupt_versions(tmp_path):
    # Freshness is decided by pin equality, never by the shared versions.json:
    # a corrupt versions.json cannot stale a source whose pin matches.
    _pin(tmp_path, "cctv", "abc")
    _versions(tmp_path, "{not json")
    assert vectors.stale_sources(tmp_path, ["cctv"], MANIFEST) == []


def test_restored_pins_decide_freshness_two_sources(tmp_path):
    # Clobber regression: two cache entries restore as bare subdir+pin pairs
    # with NO shared versions.json (it is no longer cached, so restores cannot
    # clobber each other's rows); each source is fresh when its restored pin
    # equals its manifest pin.
    for name in ("cctv", "wycheproof"):
        _pin(tmp_path, name, MANIFEST[name]["commit"])
    assert vectors.stale_sources(tmp_path, ["cctv", "wycheproof"], MANIFEST) == []


def test_restored_pin_mismatch_stales_only_that_source(tmp_path):
    # A pin move in one source stales only that source's entry.
    _pin(tmp_path, "cctv", "abc")
    _pin(tmp_path, "wycheproof", "moved")
    assert vectors.stale_sources(tmp_path, ["cctv", "wycheproof"], MANIFEST) == [
        "wycheproof"
    ]


def test_source_without_pin_file_is_stale(tmp_path):
    # A present source tree WITHOUT its pin record is treated as not-present
    # (a pinless/legacy entry): it must be downloaded fresh even when the
    # leftover versions.json row matches.
    (tmp_path / "cctv").mkdir()
    _versions(tmp_path, json.dumps({"cctv": {"commit": "abc"}}))
    assert vectors.stale_sources(tmp_path, ["cctv"], MANIFEST) == ["cctv"]


def test_merge_restored_pins_leaves_unrequested_rows_untouched(tmp_path):
    _pin(tmp_path, "cctv", "abc")
    _versions(
        tmp_path, json.dumps({"cctv": {"commit": "old"}, "wycheproof": {"commit": "def"}})
    )
    vectors.merge_restored_pins(tmp_path, ["cctv"])
    assert json.loads((tmp_path / "versions.json").read_text(encoding="utf-8")) == {
        "cctv": {"commit": "abc"},
        "wycheproof": {"commit": "def"},
    }


def test_merge_restored_pins_creates_versions_when_missing(tmp_path):
    # Fresh runner: restores land on an empty dir with no versions.json at all.
    _pin(tmp_path, "cctv", "abc")
    vectors.merge_restored_pins(tmp_path, ["cctv"])
    assert json.loads((tmp_path / "versions.json").read_text(encoding="utf-8")) == {
        "cctv": {"commit": "abc"}
    }


def test_merge_restored_pins_recovers_corrupt_versions(tmp_path):
    _pin(tmp_path, "cctv", "abc")
    _versions(tmp_path, "{not json")
    vectors.merge_restored_pins(tmp_path, ["cctv"])
    assert json.loads((tmp_path / "versions.json").read_text(encoding="utf-8")) == {
        "cctv": {"commit": "abc"}
    }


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
    # --force: a tree that failed its check can still have a complete record of the tool, which
    # would then download nothing.
    assert argv == [
        "/t/pkcs11-check", "fetch-data", "cctv", "--data-dir", str(tmp_path), "--force",
    ]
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
        # The lock lives inside the data dir itself, never beside it (a
        # root-owned parent dir must not block acquisition).
        assert (data / ".p11ca.lock").is_dir()
        assert not (tmp_path / "data.lock").exists()
    assert not (data / ".p11ca.lock").exists()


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
    lock_dir = data / ".p11ca.lock"
    lock_dir.mkdir()
    # A genuinely dead pid: spawn and reap a trivial process.
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    assert proc.wait(timeout=30) == 0
    (lock_dir / "pid").write_text(
        f"{socket.gethostname()}\n{proc.pid}", encoding="utf-8"
    )
    # Fresh mtime: the takeover must come from the dead same-host pid, not the
    # age rule.
    with vectors.data_lock(data, timeout_s=30):
        assert (lock_dir / "pid").read_text(encoding="utf-8") == (
            f"{socket.gethostname()}\n{os.getpid()}"
        )
    assert not lock_dir.exists(), "lock dir left behind after release"


def test_lock_without_pid_file_is_taken_when_old(tmp_path):
    # No pid file and an old mtime: the holder crashed between mkdir and the
    # pid write, so the lock is stale and must be taken over.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = data / ".p11ca.lock"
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
    lock_dir = data / ".p11ca.lock"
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
    (data / ".p11ca.lock").mkdir()
    with pytest.raises(TimeoutError):
        with vectors.data_lock(data, timeout_s=1):
            pass


def test_lock_foreign_host_dead_pid_waits(tmp_path):
    # A pid from another host says nothing about liveness here (pid numbers
    # are meaningless across hosts): even old and dead-over-there, the lock is
    # never taken over via the pid — wait for the deadline instead.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = data / ".p11ca.lock"
    lock_dir.mkdir()
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    assert proc.wait(timeout=30) == 0
    entry = f"definitely-foreign-host.invalid\n{proc.pid}"
    assert entry.splitlines()[0] != socket.gethostname()
    (lock_dir / "pid").write_text(entry, encoding="utf-8")
    old = time.time() - 3600
    os.utime(lock_dir, (old, old))
    with pytest.raises(TimeoutError) as excinfo:
        with vectors.data_lock(data, timeout_s=1):
            pass
    assert str(data) in str(excinfo.value)
    assert lock_dir.exists(), "foreign host's lock was stolen"
    assert (lock_dir / "pid").read_text(encoding="utf-8") == entry


def test_lock_own_pid_is_taken_promptly(tmp_path):
    # Our own pid in the file is a leftover (a live holder cannot be us while
    # we are probing): stale at once, whatever the mtime.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = data / ".p11ca.lock"
    lock_dir.mkdir()
    (lock_dir / "pid").write_text(
        f"{socket.gethostname()}\n{os.getpid()}", encoding="utf-8"
    )
    start = time.monotonic()
    with vectors.data_lock(data, timeout_s=30):
        pass
    assert time.monotonic() - start < 10, "own-pid takeover was not prompt"
    assert not lock_dir.exists()


def test_takeover_waits_for_in_process_acquire(tmp_path):
    # Live-lock-takeover race: a rival takeover must never run between a
    # winner's pid write and its _HELD_LOCKS registration. The main thread
    # simulates the winner mid-acquire (dir + own-pid file written, key not
    # registered yet) while holding _HELD_GUARD; the worker's takeover must
    # block until the guard is released, then see the registration and wait
    # (False) instead of stealing the live lock.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = data / ".p11ca.lock"
    lock_dir.mkdir()
    pid_file = lock_dir / "pid"
    me = f"{socket.gethostname()}\n{os.getpid()}"
    pid_file.write_text(me, encoding="utf-8")
    key = vectors._held_key(lock_dir)
    results: list[bool] = []
    worker = threading.Thread(
        target=lambda: results.append(vectors._take_over_stale_lock(lock_dir, pid_file))
    )
    vectors._HELD_GUARD.acquire()
    try:
        worker.start()
        worker.join(timeout=0.5)
        assert worker.is_alive(), "takeover ran inside an in-process acquire"
        vectors._HELD_LOCKS.add(key)  # winner completes registration
    finally:
        vectors._HELD_GUARD.release()
    try:
        worker.join(timeout=10)
        assert not worker.is_alive(), "takeover hung after the guard was released"
        assert results == [False]
        assert lock_dir.is_dir(), "takeover removed a live lock"
        assert pid_file.read_text(encoding="utf-8") == me
    finally:
        vectors._HELD_LOCKS.discard(key)
        shutil.rmtree(lock_dir, ignore_errors=True)


def test_takeover_holds_guard_across_remove(tmp_path, monkeypatch):
    # Decide-and-remove atomicity: a takeover must still hold _HELD_GUARD
    # while it removes the lock dir, so no in-process acquire can slip its
    # pid write + registration between the staleness decision and the removal
    # (which would delete a live lock and let both legs fetch). The gated
    # rmtree freezes the worker mid-remove; the main thread must NOT be able
    # to take the guard at that point.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = data / ".p11ca.lock"
    lock_dir.mkdir()
    (lock_dir / "pid").write_text(
        f"{socket.gethostname()}\n{os.getpid()}", encoding="utf-8"
    )
    assert vectors._held_key(lock_dir) not in vectors._HELD_LOCKS
    real_rmtree = shutil.rmtree
    entered = threading.Event()
    release = threading.Event()

    def gated_rmtree(*args, **kwargs):
        entered.set()
        assert release.wait(timeout=10), "rmtree gate never released"
        return real_rmtree(*args, **kwargs)

    monkeypatch.setattr(vectors.shutil, "rmtree", gated_rmtree)
    results: list[bool] = []
    worker = threading.Thread(
        target=lambda: results.append(
            vectors._take_over_stale_lock(lock_dir, lock_dir / "pid")
        )
    )
    try:
        worker.start()
        assert entered.wait(timeout=10), "takeover never reached rmtree"
        got_guard = vectors._HELD_GUARD.acquire(timeout=0.5)
        try:
            assert not got_guard, "takeover dropped the guard before removing the lock"
        finally:
            if got_guard:
                vectors._HELD_GUARD.release()
            release.set()
        worker.join(timeout=10)
        assert not worker.is_alive()
        assert results == [True]
    finally:
        vectors._HELD_LOCKS.discard(vectors._held_key(lock_dir))
        real_rmtree(lock_dir, ignore_errors=True)


def test_lock_legacy_pid_file_uses_age_rule(tmp_path):
    # A bare pid (the pre-hostname format) is unparsable now: it takes the
    # pidless path, so a FRESH legacy lock is waited on even when the pid is
    # dead — never taken over via the pid.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = data / ".p11ca.lock"
    lock_dir.mkdir()
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    assert proc.wait(timeout=30) == 0
    (lock_dir / "pid").write_text(str(proc.pid), encoding="utf-8")
    with pytest.raises(TimeoutError):
        with vectors.data_lock(data, timeout_s=1):
            pass
    assert lock_dir.exists()


def test_lock_inside_data_dir_with_readonly_parent(tmp_path):
    # Persistent dirs often live under a root-owned parent (e.g.
    # PKCS11_CHECK_DATA_DIR=/opt/vectors): the lock lives inside the data dir,
    # so acquisition needs no write access to the parent.
    parent = tmp_path / "parent"
    data = parent / "data"
    data.mkdir(parents=True)
    os.chmod(parent, 0o555)
    try:
        with vectors.data_lock(data, timeout_s=30):
            assert (data / ".p11ca.lock").is_dir()
            assert not (parent / "data.lock").exists()
    finally:
        os.chmod(parent, 0o755)
    assert not (data / ".p11ca.lock").exists()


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
    lock_dir = data / ".p11ca.lock"
    lock_dir.mkdir()
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    assert proc.wait(timeout=30) == 0
    entry = f"{socket.gethostname()}\n{proc.pid}"
    (lock_dir / "pid").write_text(entry, encoding="utf-8")
    kernel = _FakeKernel32(open_handle=999, exit_code=259)
    _mock_win32(monkeypatch, kernel)
    with pytest.raises(TimeoutError) as excinfo:
        with vectors.data_lock(data, timeout_s=1):
            pass
    assert str(data) in str(excinfo.value)
    assert kernel.open_calls >= 1, "win32 branch never consulted OpenProcess"
    assert lock_dir.exists(), "live holder's lock was stolen"
    assert (lock_dir / "pid").read_text(encoding="utf-8") == entry


def test_win32_lock_dead_holder_is_taken(tmp_path, monkeypatch):
    # Pid is live on Linux (pre-fix os.kill path would wait on it); the mocked
    # win32 probe says dead, so data_lock must take over promptly.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = data / ".p11ca.lock"
    lock_dir.mkdir()
    (lock_dir / "pid").write_text(
        f"{socket.gethostname()}\n{os.getppid()}", encoding="utf-8"
    )
    kernel = _FakeKernel32(open_handle=999, exit_code=1)  # != STILL_ACTIVE
    _mock_win32(monkeypatch, kernel)
    with vectors.data_lock(data, timeout_s=5):
        assert (lock_dir / "pid").read_text(encoding="utf-8") == (
            f"{socket.gethostname()}\n{os.getpid()}"
        )
    assert kernel.open_calls >= 1, "win32 branch never consulted OpenProcess"
    assert not lock_dir.exists()


def test_lock_takeover_failure_times_out_without_busy_spin(tmp_path, monkeypatch):
    # A stale lock whose rmtree persistently fails (foreign-owned dir,
    # read-only dir, Windows handle lock) must still hit the deadline and
    # raise TimeoutError naming the path — never busy-spin on bare continue.
    data = tmp_path / "data"
    data.mkdir()
    lock_dir = data / ".p11ca.lock"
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
    _pin(data, "cctv", manifest["cctv"]["commit"])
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
        "cctv": f"pkcs11-check-vectors-v2-Linux-cctv-{manifest['cctv']['commit']}"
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
        name: f"pkcs11-check-vectors-v2-Linux-{name}-{manifest[name]['commit']}"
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
def test_fetch_writes_pin_records_for_downloaded_sources(tmp_path, monkeypatch):
    # Every downloaded source gets a pin record (<source>/.p11ca-pin) carrying
    # the manifest pin, so the saved cache entry restores self-describing.
    manifest = vectors.load_manifest(vectors.manifest_path())
    data = tmp_path / "data"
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
    assert (data / "cctv" / ".p11ca-pin").read_text(encoding="utf-8") == (
        manifest["cctv"]["commit"]
    )


@needs_tool
def test_fetch_restored_pins_report_restored_without_tool(tmp_path, monkeypatch):
    # End-to-end clobber fix: two entries restored as bare subdir+pin pairs
    # (no shared versions.json) are both fresh — fetch reports restored, never
    # invokes the tool, and merges the pins back into versions.json.
    manifest = vectors.load_manifest(vectors.manifest_path())
    data = tmp_path / "data"
    for name in ("cctv", "wycheproof"):
        _pin(data, name, manifest[name]["commit"])
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_BIN", str(tmp_path / "does-not-exist"))
    monkeypatch.setenv("P11CA_SOURCES", "cctv wycheproof")
    monkeypatch.setenv("P11CA_DATA_DIR", str(data))
    assert vectors.main(["fetch"]) == 0
    assert _outputs(out)["vectors"] == "restored"
    merged = json.loads((data / "versions.json").read_text(encoding="utf-8"))
    assert merged == {
        name: {"commit": manifest[name]["commit"]} for name in ("cctv", "wycheproof")
    }


@needs_tool
def test_fetch_lock_oserror_is_clear_error(tmp_path, monkeypatch, capsys):
    # A lock acquisition that fails outright (an unwritable data dir) reports
    # through the same clear channel as the lock timeout: ::error:: naming the
    # path and exit 1, never a bare traceback.
    data = tmp_path / "data"
    data.mkdir()
    lock_path = data / ".p11ca.lock"

    def broken_lock(_path, _timeout_s=600):
        raise PermissionError(13, "Permission denied", str(lock_path))

    monkeypatch.setattr(vectors, "data_lock", broken_lock)
    env = {
        "P11CA_BIN": "tool",
        "P11CA_SOURCES": "cctv",
        "P11CA_DATA_DIR": str(data),
    }
    assert vectors._fetch(env) == 1
    out = capsys.readouterr().out
    assert "::error::fetch-data:" in out
    assert str(lock_path) in out
    assert "Traceback" not in out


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


def test_verify_uses_manifest_hashes(tmp_path):
    """verify() honors the manifest pin AND the fetch-time tree record.

    The name is plan-literal; the design follows Ruling T3-verify
    (2026-12-05-phase3-scale-and-supply-chain/progress.md): the manifest's
    archive_sha256 covers the upstream zip, so it cannot verify extracted
    files without re-downloading and reconstituting the archive — and the
    manifest carries no per-file hashes. verify() therefore checks the
    manifest pin plus a canonical tree hash recorded at fetch time: pin
    mismatch, tree mismatch, and missing/corrupt records all fail closed
    (refetch once — the data dir self-heals, but the cache entry needs manual
    deletion), never crash, never grandfather.
    """
    manifest = {"cctv": {"commit": "abc"}}
    data = tmp_path / "data"
    subdir = data / "cctv"
    nested = subdir / "nested"
    nested.mkdir(parents=True)
    (subdir / "cases.json").write_text('{"v": 1}', encoding="utf-8")
    (nested / "more.json").write_text("[1, 2]", encoding="utf-8")

    def write_record(pin, tree):
        (subdir / ".p11ca-tree").write_text(
            json.dumps({"pin": pin, "tree": tree}, sort_keys=True), encoding="utf-8"
        )

    # Missing record -> False (old record-less entries refetch once — the data
    # dir heals, but the cache entry needs manual deletion).
    assert vectors.verify(data, "cctv", manifest) is False
    # Both match -> True.
    write_record("abc", vectors.tree_hash(subdir))
    assert vectors.verify(data, "cctv", manifest) is True
    # Pin moved -> False (re-download under the new pin).
    write_record("moved", vectors.tree_hash(subdir))
    assert vectors.verify(data, "cctv", manifest) is False
    # Tree tampered after the record was written -> False.
    write_record("abc", vectors.tree_hash(subdir))
    (subdir / "cases.json").write_text('{"v": "tampered"}', encoding="utf-8")
    assert vectors.verify(data, "cctv", manifest) is False
    # Corrupt record -> False (fail-safe toward refetch, never a crash).
    (subdir / ".p11ca-tree").write_text("{not json", encoding="utf-8")
    assert vectors.verify(data, "cctv", manifest) is False
    # Well-formed JSON of the wrong shape -> False.
    (subdir / ".p11ca-tree").write_text("[]", encoding="utf-8")
    assert vectors.verify(data, "cctv", manifest) is False


@needs_tool
def test_tampered_source_refetched_others_kept(tmp_path, monkeypatch, capsys):
    # Review Focus 4: two sources restored this run, one file tampered in one
    # -> that source is refetched (the tool runs for it), the other is kept
    # (no tool run touches it).
    manifest = vectors.load_manifest(vectors.manifest_path())
    data = tmp_path / "data"
    for name in ("cctv", "wycheproof"):
        subdir = data / name
        subdir.mkdir(parents=True)
        (subdir / "cases.json").write_text('{"v": 1}', encoding="utf-8")
        (subdir / ".p11ca-pin").write_text(manifest[name]["commit"], encoding="utf-8")
        (subdir / ".p11ca-tree").write_text(
            json.dumps(
                {"pin": manifest[name]["commit"], "tree": vectors.tree_hash(subdir)},
                sort_keys=True,
            ),
            encoding="utf-8",
        )
    kept_record = (data / "wycheproof" / ".p11ca-tree").read_text(encoding="utf-8")
    (data / "cctv" / "cases.json").write_text('{"v": "tampered"}', encoding="utf-8")
    tool = tmp_path / "fake-tool"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, pathlib\n"
        "name, d = sys.argv[2], pathlib.Path(sys.argv[4])\n"
        "(d / name / 'cases.json').write_text('{\"v\": 1}', encoding='utf-8')\n"
        "open(d.parent / 'calls.log', 'a').write(name + '\\n')\n",
        encoding="utf-8",
    )
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_BIN", str(tool))
    monkeypatch.setenv("P11CA_SOURCES", "cctv wycheproof")
    monkeypatch.setenv("P11CA_DATA_DIR", str(data))
    monkeypatch.setenv("P11CA_RESTORED_CCTV", "true")
    monkeypatch.setenv("P11CA_RESTORED_WYCHEPROOF", "true")
    assert vectors.main(["fetch"]) == 0
    assert _outputs(out)["vectors"] == "fetched"
    assert (tmp_path / "calls.log").read_text(encoding="utf-8") == "cctv\n"
    assert (data / "wycheproof" / "cases.json").read_text(encoding="utf-8") == '{"v": 1}'
    assert (data / "wycheproof" / ".p11ca-tree").read_text(encoding="utf-8") == kept_record
    assert vectors.verify(data, "cctv", manifest) is True
    announced = capsys.readouterr().out
    assert "::warning::" in announced and "cctv" in announced
    assert "wycheproof" not in announced


def _recorded_tree(tmp_path, name="cctv", pin="abc"):
    """A source dir with a matching pin + tree record; returns (data, subdir)."""
    manifest = {name: {"commit": pin}}
    data = tmp_path / "data"
    subdir = data / name
    (subdir / "nested").mkdir(parents=True)
    (subdir / "cases.json").write_text('{"v": 1}', encoding="utf-8")
    (subdir / "nested" / "more.json").write_text("[1, 2]", encoding="utf-8")
    (subdir / ".p11ca-pin").write_text(pin, encoding="utf-8")
    (subdir / ".p11ca-tree").write_text(
        json.dumps({"pin": pin, "tree": vectors.tree_hash(subdir)}, sort_keys=True),
        encoding="utf-8",
    )
    assert vectors.verify(data, name, manifest) is True
    return data, subdir, manifest


def test_verify_detects_added_dir_symlink(tmp_path):
    # os.walk lists dir-symlinks in dirnames (not filenames): they must still
    # be hashed by target, so an added one fails verification.
    data, subdir, manifest = _recorded_tree(tmp_path)
    (subdir / "dlink").symlink_to("nested")
    assert vectors.verify(data, "cctv", manifest) is False


def test_verify_detects_dir_symlink_retarget(tmp_path):
    # A dir-symlink pointing elsewhere is a different tree, even though the
    # regular files are untouched.
    data, subdir, manifest = _recorded_tree(tmp_path)
    (subdir / "other").mkdir()
    before = vectors.tree_hash(subdir)
    (subdir / "dlink").symlink_to("nested")
    hashed_with_link = vectors.tree_hash(subdir)
    assert hashed_with_link != before
    (subdir / "dlink").unlink()
    (subdir / "dlink").symlink_to("other")
    assert vectors.tree_hash(subdir) != hashed_with_link
    assert vectors.verify(data, "cctv", manifest) is False


def test_tree_hash_ignores_empty_dirs(tmp_path):
    # Explicit blind spot: empty (non-link) dirs carry no content, so they are
    # invisible to the hash. Pinned so the invisibility stays deliberate.
    data, subdir, manifest = _recorded_tree(tmp_path)
    before = vectors.tree_hash(subdir)
    (subdir / "empty").mkdir()
    (subdir / "nested" / "deeper").mkdir()
    assert vectors.tree_hash(subdir) == before
    assert vectors.verify(data, "cctv", manifest) is True


def test_tree_hash_missing_root_raises(tmp_path):
    # A missing root must not hash as the empty tree: it raises, and verify
    # (which treats OSError as False) fails closed through the missing record.
    missing = tmp_path / "no-such-dir"
    with pytest.raises(OSError):
        vectors.tree_hash(missing)
    data = tmp_path / "data"
    manifest = {"cctv": {"commit": "abc"}}
    assert vectors.verify(data, "cctv", manifest) is False


def test_tree_hash_distinguishes_symlink_from_marker_content_file(tmp_path):
    # Type-confusion pin (M1): a symlink `x -> target` must NOT hash like a
    # regular file `x` whose bytes are the old symlink marker
    # b"link\x00"+target. Each framed entry carries a type byte (b"F"/b"L"),
    # so no file listing and no symlink listing ever frame alike.
    link_tree = tmp_path / "link"
    link_tree.mkdir()
    (link_tree / "x").symlink_to("target")
    file_tree = tmp_path / "file"
    file_tree.mkdir()
    (file_tree / "x").write_bytes(b"link\x00" + b"target")
    assert vectors.tree_hash(link_tree) != vectors.tree_hash(file_tree)


def _tampered_restored_pair(tmp_path):
    """Two real-manifest sources with matching records; cctv tampered after.

    Returns (manifest, data). Both sources carry pin + tree records, then one
    file in cctv is tampered so verification fails for cctv only.
    """
    manifest = vectors.load_manifest(vectors.manifest_path())
    data = tmp_path / "data"
    for name in ("cctv", "wycheproof"):
        subdir = data / name
        subdir.mkdir(parents=True)
        (subdir / "cases.json").write_text('{"v": 1}', encoding="utf-8")
        (subdir / ".p11ca-pin").write_text(manifest[name]["commit"], encoding="utf-8")
        (subdir / ".p11ca-tree").write_text(
            json.dumps(
                {"pin": manifest[name]["commit"], "tree": vectors.tree_hash(subdir)},
                sort_keys=True,
            ),
            encoding="utf-8",
        )
    (data / "cctv" / "cases.json").write_text('{"v": "tampered"}', encoding="utf-8")
    return manifest, data


def _healing_tool(tmp_path):
    """A fake tool that restores cases.json and logs each fetched source."""
    tool = tmp_path / "fake-tool"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, pathlib\n"
        "name, d = sys.argv[2], pathlib.Path(sys.argv[4])\n"
        "(d / name / 'cases.json').write_text('{\"v\": 1}', encoding='utf-8')\n"
        "open(d.parent / 'calls.log', 'a').write(name + '\\n')\n",
        encoding="utf-8",
    )
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    return tool


@needs_tool
def test_verify_warning_printed_exactly_once_per_failing_source(
    tmp_path, monkeypatch, capsys
):
    # Both sources restored this run and both tampered: each source's warning
    # appears EXACTLY once (the quiet pre-lock gate must not double-warn with
    # the under-lock re-check).
    manifest, data = _tampered_restored_pair(tmp_path)
    (data / "wycheproof" / "cases.json").write_text('{"v": "tampered"}', encoding="utf-8")
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_BIN", str(_healing_tool(tmp_path)))
    monkeypatch.setenv("P11CA_SOURCES", "cctv wycheproof")
    monkeypatch.setenv("P11CA_DATA_DIR", str(data))
    monkeypatch.setenv("P11CA_RESTORED_CCTV", "true")
    monkeypatch.setenv("P11CA_RESTORED_WYCHEPROOF", "true")
    assert vectors.main(["fetch"]) == 0
    assert _outputs(out)["vectors"] == "fetched"
    warns = [line for line in capsys.readouterr().out.splitlines() if "::warning::" in line]
    assert len(warns) == 2
    assert sum("cctv" in line for line in warns) == 1
    assert sum("wycheproof" in line for line in warns) == 1
    assert vectors.verify(data, "cctv", manifest) is True
    assert vectors.verify(data, "wycheproof", manifest) is True


@needs_tool
def test_verify_warning_names_cache_key_and_delete_command(tmp_path, monkeypatch, capsys):
    # I1-docs pin: the locked re-check warning names the exact cache key and
    # the `gh cache delete` command that clears the failing entry. The key is
    # computed with vectors.cache_key from the same inputs vplan uses
    # (RUNNER_OS env with the same default + manifest pin), so it matches the
    # stored entry by construction.
    manifest, data = _tampered_restored_pair(tmp_path)
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_BIN", str(_healing_tool(tmp_path)))
    monkeypatch.setenv("P11CA_SOURCES", "cctv")
    monkeypatch.setenv("P11CA_DATA_DIR", str(data))
    monkeypatch.setenv("P11CA_RESTORED_CCTV", "true")
    monkeypatch.setenv("RUNNER_OS", "Linux")
    assert vectors.main(["fetch"]) == 0
    announced = capsys.readouterr().out
    key = vectors.cache_key("Linux", "cctv", manifest["cctv"]["commit"])
    assert "failed verification after restore; refetching" in announced
    assert key in announced
    assert f"gh cache delete {key}" in announced


@needs_tool
def test_failed_refetch_of_verify_failed_source_errors(tmp_path, monkeypatch, capsys):
    # A verify-failed source whose refetch fails (the fake tool exits 1) ends
    # the run as an error: rc == 1 plus a ::error:: line, never a silent
    # restore of the failing tree.
    _manifest, data = _tampered_restored_pair(tmp_path)
    tool = tmp_path / "fake-tool"
    tool.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n", encoding="utf-8")
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    real_fetch_sources = vectors.fetch_sources
    monkeypatch.setattr(
        vectors,
        "fetch_sources",
        lambda tool, sources, data_dir: real_fetch_sources(
            tool, sources, data_dir, sleep=lambda _: None
        ),
    )
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_BIN", str(tool))
    monkeypatch.setenv("P11CA_SOURCES", "cctv")
    monkeypatch.setenv("P11CA_DATA_DIR", str(data))
    monkeypatch.setenv("P11CA_RESTORED_CCTV", "true")
    assert vectors.main(["fetch"]) == 1
    announced = capsys.readouterr().out
    assert "::warning::" in announced and "cctv" in announced
    assert "::error::fetch-data failed for: cctv" in announced


@needs_tool
def test_record_less_restored_entry_warns_and_refetches(tmp_path, monkeypatch, capsys):
    # Record-less end-to-end: an entry restored this run with a matching pin
    # but no .p11ca-tree record warns and is refetched (the tool runs for it),
    # leaving a valid record behind in the data dir.
    manifest = vectors.load_manifest(vectors.manifest_path())
    data = tmp_path / "data"
    subdir = data / "cctv"
    subdir.mkdir(parents=True)
    (subdir / "cases.json").write_text('{"v": 1}', encoding="utf-8")
    (subdir / ".p11ca-pin").write_text(manifest["cctv"]["commit"], encoding="utf-8")
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_BIN", str(_healing_tool(tmp_path)))
    monkeypatch.setenv("P11CA_SOURCES", "cctv")
    monkeypatch.setenv("P11CA_DATA_DIR", str(data))
    monkeypatch.setenv("P11CA_RESTORED_CCTV", "true")
    assert vectors.main(["fetch"]) == 0
    assert _outputs(out)["vectors"] == "fetched"
    assert (tmp_path / "calls.log").read_text(encoding="utf-8") == "cctv\n"
    assert vectors.verify(data, "cctv", manifest) is True
    announced = capsys.readouterr().out
    assert "::warning::" in announced and "cctv" in announced


@needs_tool
def test_present_pin_without_record_refetched_quietly_when_fetch_runs(
    tmp_path, monkeypatch, capsys
):
    # Ruling T3-verify v2: a present source with a pin but no record (an
    # earlier run died between the writes) is verified when a fetch runs for
    # another source. It refetches QUIETLY — no warning, since it never came
    # from the cache, so there is no entry to delete — and leaves a valid
    # record behind, so the save step cannot persist the record-less tree.
    manifest = vectors.load_manifest(vectors.manifest_path())
    data = tmp_path / "data"
    subdir = data / "cctv"
    subdir.mkdir(parents=True)
    (subdir / "cases.json").write_text('{"v": 1}', encoding="utf-8")
    (subdir / ".p11ca-pin").write_text(manifest["cctv"]["commit"], encoding="utf-8")
    assert not (subdir / ".p11ca-tree").exists()
    # wycheproof is missing entirely, so the fetch runs. The fake tool
    # materializes whichever source it is asked for and logs each call.
    tool = tmp_path / "fake-tool"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, pathlib\n"
        "name, d = sys.argv[2], pathlib.Path(sys.argv[4])\n"
        "(d / name).mkdir(parents=True, exist_ok=True)\n"
        "(d / name / 'cases.json').write_text('{\"v\": 1}', encoding='utf-8')\n"
        "open(d.parent / 'calls.log', 'a').write(name + '\\n')\n",
        encoding="utf-8",
    )
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_BIN", str(tool))
    monkeypatch.setenv("P11CA_SOURCES", "cctv wycheproof")
    monkeypatch.setenv("P11CA_DATA_DIR", str(data))
    assert vectors.main(["fetch"]) == 0
    assert _outputs(out)["vectors"] == "fetched"
    assert sorted((tmp_path / "calls.log").read_text(encoding="utf-8").splitlines()) == [
        "cctv",
        "wycheproof",
    ]
    assert vectors.verify(data, "cctv", manifest) is True
    assert vectors.verify(data, "wycheproof", manifest) is True
    assert "::warning::" not in capsys.readouterr().out


@needs_tool
@pytest.mark.parametrize("hit", ["false", "", None], ids=["false", "empty", "omitted"])
def test_unrestored_source_skips_verification(tmp_path, monkeypatch, capsys, hit):
    # cache-hit false/empty/omitted skips verification: a tampered tree that
    # was NOT restored this run warns nothing and fetches nothing (the tool
    # path does not even exist, so any fetch attempt would explode).
    manifest, data = _tampered_restored_pair(tmp_path)
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("P11CA_BIN", str(tmp_path / "does-not-exist"))
    monkeypatch.setenv("P11CA_SOURCES", "cctv")
    monkeypatch.setenv("P11CA_DATA_DIR", str(data))
    if hit is not None:
        monkeypatch.setenv("P11CA_RESTORED_CCTV", hit)
    assert vectors.main(["fetch"]) == 0
    assert _outputs(out)["vectors"] == "restored"
    assert "::warning::" not in capsys.readouterr().out
    assert (data / "cctv" / "cases.json").read_text(encoding="utf-8") == (
        '{"v": "tampered"}'
    )
    assert vectors.verify(data, "cctv", manifest) is False


FULL = {"commit": "abc", "repo": "https://x/y", "archive_sha256": "1" * 64, "include_sha256": ""}


def test_the_record_of_the_tool_stays_whole(tmp_path):
    """The tool calls a source stale if its row has only the commit."""
    _pin(tmp_path, "cctv", "abc")
    _versions(tmp_path, json.dumps({"cctv": FULL}))
    vectors.merge_restored_pins(tmp_path, ["cctv"])
    assert json.loads((tmp_path / "versions.json").read_text(encoding="utf-8")) == {"cctv": FULL}


def test_a_restored_source_brings_the_record_of_the_tool(tmp_path):
    _pin(tmp_path, "cctv", "abc")
    (tmp_path / "cctv" / vectors._TREE_FILENAME).write_text(
        json.dumps({"pin": "abc", "tree": "t", "receipt": FULL}), encoding="utf-8")
    vectors.merge_restored_pins(tmp_path, ["cctv"])
    assert json.loads((tmp_path / "versions.json").read_text(encoding="utf-8")) == {"cctv": FULL}
