"""pkcs11-check-action KAT vectors: sources, per-source cache keys, data-dir lock, fetch.

Runs under the venv interpreter that has pkcs11-check installed, because the
cache keys and the freshness check read the installed tool's own pin manifest
(sources.toml). Inputs arrive via environment variables (P11CA_*).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import tomllib
from collections.abc import Callable, Iterator, Mapping
from importlib.resources import files
from pathlib import Path

# Network work must not inherit a caller's loader/OpenSSL/Python overrides: a
# custom OpenSSL on LD_LIBRARY_PATH or an OPENSSL_CONF loading a missing
# provider breaks HTTPS for the interpreter. Proxy and CA-bundle variables stay.
PRISTINE_DROP = (
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
    "PYTHONPATH",
    "PYTHONHOME",
)


def known_sources(manifest: Mapping[str, object]) -> list[str]:
    """Source tables of the manifest; other top-level keys (metadata) are not sources."""
    return [
        name for name, entry in manifest.items() if isinstance(entry, dict) and "commit" in entry
    ]


def parse_sources(value: str, known: list[str]) -> list[str]:
    """'all' or a comma/space separated list -> ordered, de-duplicated source names."""
    if value.strip() == "all":
        return list(known)
    names: list[str] = []
    for name in re.split(r"[\s,]+", value.strip()):
        if not name or name in names:
            continue
        if name not in known:
            raise ValueError(f"unknown vector source: {name} (known: {', '.join(known)})")
        names.append(name)
    return names


def manifest_path() -> Path:
    """The installed tool's vector pin manifest."""
    return Path(str(files("pkcs11_check") / "testcases" / "data" / "sources.toml"))


def load_manifest(path: Path) -> dict[str, dict[str, object]]:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def cache_key(runner_os: str, source: str, pin: str) -> str:
    """Exact-pin cache key for one source: a hit means exactly the pinned version.

    The key carries only these fields verbatim: no path (entries restore
    wherever the run keeps its data dir), no other source's pin (a pin move
    elsewhere never invalidates this source's entry).
    """
    return f"pkcs11-check-vectors-v2-{runner_os}-{source}-{pin}"


# How old a lock without a readable pid file must be before it is stale. The
# mkdir-to-pid-write gap is two adjacent syscalls, so anything this old is a
# crashed acquire, not a slow writer. Locks with a live owner pid are never
# stale, however old.
_STALE_AFTER_S = 60
# Poll interval while waiting for a held lock.
_POLL_S = 0.5

# Lock dirs currently held by THIS process, by absolute path. Threads of one
# process share a pid, so the pid file alone cannot tell "another thread of
# ours holds it" (wait) from "a leftover file with our pid" (stale): the
# in-process set disambiguates, and the own-pid takeover only fires when no
# thread here holds the lock.
#
# _HELD_GUARD is an RLock held across two regions: data_lock's whole acquire
# (mkdir + pid write + registration) and _take_over_stale_lock's whole
# decide-and-remove. A takeover must never delete a lock whose owner is
# between mkdir and registration, so a rival takeover runs either fully
# before an acquire or fully after it — never inside it. RLock, not Lock:
# the takeover path re-enters the guard on the same thread via
# _owner_is_stale, which must not deadlock; cross-thread exclusion is
# unchanged. There is only one lock, so no lock ordering to get wrong; the
# poll sleep stays outside the guard, and the release path needs only the
# brief discard it already has.
_HELD_LOCKS: set[Path] = set()
_HELD_GUARD = threading.RLock()


def _held_key(lock_dir: Path) -> Path:
    return Path(os.path.abspath(lock_dir))


def _win32_pid_alive(pid: int) -> bool:
    """True when pid names a live process on Windows (win32 only).

    OpenProcess + GetExitCodeProcess: an exit code of STILL_ACTIVE (259) means
    running; anything else means dead. A NULL handle with ERROR_INVALID_PARAMETER
    (87) means the pid names no process (dead); a NULL handle with any other
    error (e.g. access denied) means the process exists but is not queryable,
    so it must be treated as alive. Any probe failure that cannot prove the
    holder dead is treated as ALIVE (wait, never take over): taking over a live
    holder would corrupt the shared data dir, while waiting is bounded by the
    lock deadline + TimeoutError. Only called when sys.platform == "win32";
    ctypes.windll must never be evaluated on POSIX.
    """
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            ERROR_INVALID_PARAMETER = 87
            return kernel32.GetLastError() != ERROR_INVALID_PARAMETER
        try:
            STILL_ACTIVE = 259
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return True  # status unreadable -> unknown -> wait
            return exit_code.value == STILL_ACTIVE
        finally:
            with contextlib.suppress(OSError):
                kernel32.CloseHandle(handle)
    except OSError:
        # Safety-critical direction (see _pid_alive): a probe error means the
        # holder is UNKNOWN, not dead -> wait. The deadline covers stuck holders.
        return True


def _pid_alive(pid: int) -> bool:
    """True when pid names a live process on this host (EPERM means alive)."""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        # os.kill(pid, 0) is not a liveness probe on Windows: sig 0 is the
        # special CTRL_C_EVENT console signal, not an existence check (it can
        # raise WinError 87 or deliver Ctrl+C to a live holder). Use the Win32
        # API instead; the ctypes.windll access lives in _win32_pid_alive so
        # POSIX never evaluates it.
        return _win32_pid_alive(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        # Safety-critical direction: an unexpected probe error means the holder
        # is UNKNOWN, not dead -> treat as alive (wait, never take over).
        # Taking over a live holder would corrupt the shared data dir, while
        # waiting is bounded by the lock deadline, which raises TimeoutError
        # naming the path.
        return True
    return True


def _parse_owner(pid_text: str) -> tuple[str, int] | None:
    """(hostname, pid) from pid-file content, or None when it is missing, a
    legacy bare pid (from before hostnames were recorded), or otherwise
    unparsable. Never raises."""
    lines = pid_text.strip().splitlines()
    if len(lines) != 2 or not lines[0].strip():
        return None
    try:
        return (lines[0].strip(), int(lines[1].strip()))
    except ValueError:
        return None


def _owner_is_stale(lock_dir: Path, pid_text: str) -> bool:
    """True when the given pid-file content proves the lock is abandoned."""
    owner = _parse_owner(pid_text)
    if owner is None:
        # No (or legacy/unparsable) pid file: the age rule. The mkdir-to-pid
        # gap is two adjacent syscalls, so anything this old is a crashed
        # acquire, never a slow writer.
        try:
            age = time.time() - lock_dir.stat().st_mtime
        except OSError:
            return True  # vanished mid-check; retry the mkdir
        return age >= _STALE_AFTER_S
    host, pid = owner
    if host != socket.gethostname():
        # A foreign hostname: NEVER stale via the pid. Pid numbers are
        # meaningless across hosts, so there is no safe prompt takeover — wait
        # for the deadline (fail-safe direction).
        return False
    if pid == os.getpid():
        # Our own pid: stale — UNLESS another thread of this process holds the
        # lock right now (threads share our pid, so the file may name a live
        # holder that is us). A leftover with our pid and no in-process holder
        # is a crashed acquire: take it over. (Nested inside the takeover's
        # guard hold; the guard is an RLock so same-thread reentry is fine.)
        with _HELD_GUARD:
            if _held_key(lock_dir) in _HELD_LOCKS:
                return False
        return True
    return not _pid_alive(pid)


def _take_over_stale_lock(lock_dir: Path, pid_file: Path) -> bool:
    """Remove the lock dir when it is provably stale; True means retry mkdir.

    Same-host dead owner pid: stale at once, whatever the mtime — a dead owner
    can no longer write. The owner's own pid: stale too (see _owner_is_stale).
    A foreign hostname: never stale via the pid — wait for the deadline. No
    (or legacy/unparsable) pid file: stale only once older than
    _STALE_AFTER_S, so a holder between mkdir and the pid write is never
    robbed. A live owner pid: never stale. The pid file is re-read just before
    removal, so a rival that took over first is waited on instead, and a pid
    reused between the two reads is waited on instead. In-process rivals are
    serialized through _HELD_GUARD: this whole decide-and-remove runs under
    it, as does data_lock's acquire, so a takeover can never delete a lock
    whose owner is between mkdir and registration. Two rival PROCESSES
    taking over
    within the same few syscalls of each other is a theoretical race this
    mkdir+pid design cannot close (normal acquisition is race-free through
    mkdir atomicity), accepted: takeovers only happen after a crash.

    Residual, accepted as exotic: hosts that share a data dir while sharing a
    hostname but NOT a pid namespace (e.g. k8s pods mounting one volume, if
    their hostnames ever coincide) can misread liveness — the probe only sees
    this namespace. Pod hostnames normally differ, so this needs deliberate
    effort to hit.
    """
    # Atomic against in-process acquires (see _HELD_GUARD): the decision and
    # the removal never straddle another thread's pid write + registration.
    # The nested guard takes inside _owner_is_stale are same-thread reentry
    # (hence the RLock), not cross-thread waits.
    with _HELD_GUARD:
        try:
            pid_text = pid_file.read_text(encoding="utf-8").strip()
        except OSError:
            pid_text = ""
        if not _owner_is_stale(lock_dir, pid_text):
            return False
        try:
            fresh = pid_file.read_text(encoding="utf-8").strip()
        except OSError:
            fresh = ""
        if fresh != pid_text:
            return False  # someone else acted since; wait on them instead
        if fresh and not _owner_is_stale(lock_dir, fresh):
            return False  # pid reused between the two reads; wait instead
        shutil.rmtree(lock_dir, ignore_errors=True)
        return True


def _holder_suffix(pid_file: Path) -> str:
    try:
        pid_text = pid_file.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    if not pid_text:
        return ""
    owner = _parse_owner(pid_text)
    if owner is None:
        return f" (locked by {pid_text.splitlines()[0]})"
    host, pid = owner
    return f" (held by pid {pid} on {host})"


def _release_lock(lock_dir: Path, pid_file: Path, me: str) -> None:
    """Remove our lock dir; never remove a lock another pid owns now."""
    try:
        if pid_file.read_text(encoding="utf-8").strip() != me:
            return
    except OSError:
        return
    with contextlib.suppress(OSError):
        pid_file.unlink()
        lock_dir.rmdir()


@contextlib.contextmanager
def data_lock(path: Path, timeout_s: int = 600) -> Iterator[None]:
    """Serialize writers to one shared vector data dir.

    Scope: concurrent legs sharing a data dir (self-hosted runners with a
    persistent PKCS11_CHECK_DATA_DIR, or overlapping jobs) must not download
    into it at once: the tool writes per-source dirs plus versions.json, and
    interleaved downloads corrupt each other's trees. Only the download
    section takes this lock. Readers (the plan's freshness check, the tool run
    itself) take no lock: a torn read only marks a source stale, and the fetch
    re-checks under the lock before downloading.

    The lock is the directory "<path>/.p11ca.lock" inside the data dir itself
    (mkdir is atomic), holding a pid file with the owner's hostname and pid;
    see _take_over_stale_lock for when a leftover lock is taken over. Inside,
    not beside: persistent data dirs often sit under a root-owned parent
    (e.g. PKCS11_CHECK_DATA_DIR=/opt/vectors), where a sibling lock would die
    with PermissionError. The per-source cache paths name explicit source
    subdirs, so the lock file can never be saved into (or restored from) a
    cache entry. Raises TimeoutError naming path when the lock is still held
    after timeout_s.
    """
    lock_dir = path / ".p11ca.lock"
    pid_file = lock_dir / "pid"
    me = f"{socket.gethostname()}\n{os.getpid()}"
    held = _held_key(lock_dir)
    deadline = time.monotonic() + timeout_s
    while True:
        # Atomic against in-process takeovers (see _HELD_GUARD): a rival's
        # decide-and-remove runs either fully before this acquire or fully
        # after it, never between the pid write and the registration.
        with _HELD_GUARD:
            with contextlib.suppress(FileExistsError):
                lock_dir.mkdir()
                pid_file.write_text(me, encoding="utf-8")
                _HELD_LOCKS.add(held)
                break
        # The takeover path shares the deadline check + sleep below: a takeover
        # whose rmtree persistently fails (foreign-owned stale lock, read-only
        # dir, Windows handle lock) must still time out naming the path, never
        # busy-spin on a bare continue. A successful takeover simply retries
        # the mkdir on the next lap.
        _take_over_stale_lock(lock_dir, pid_file)
        if time.monotonic() >= deadline:
            raise TimeoutError(
                f"timed out after {timeout_s:g}s waiting for the vector data lock "
                f"on {path}{_holder_suffix(pid_file)}: another fetch into {path} "
                f"is still running"
            )
        time.sleep(_POLL_S)
    try:
        yield
    finally:
        with _HELD_GUARD:
            _HELD_LOCKS.discard(held)
        _release_lock(lock_dir, pid_file, me)


def default_data_dir(env: Mapping[str, str]) -> Path:
    """Where the tool reads vectors: PKCS11_CHECK_DATA_DIR, else its XDG default."""
    override = env.get("PKCS11_CHECK_DATA_DIR")
    if override:
        return Path(override)
    return Path.home() / ".local" / "share" / "pkcs11-check" / "data"


# Name of the pin record _fetch writes into every downloaded source dir. Each
# cache entry carries its own record, so freshness never depends on the shared
# versions.json (restored entries would clobber each other's rows).
_PIN_FILENAME = ".p11ca-pin"


def _receipt(source_dir: Path, pin: str) -> object:
    """The tool's own row for a source from the cache, or only the commit without one."""
    try:
        record = json.loads((source_dir / _TREE_FILENAME).read_text(encoding="utf-8"))
        row = record["receipt"]
    except (OSError, ValueError, KeyError, TypeError):
        row = None
    return row if isinstance(row, dict) and row.get("commit") == pin else {"commit": pin}


def _written_row(data_dir: Path, name: str) -> object:
    """What the tool wrote about a source into versions.json, or None."""
    try:
        recorded = json.loads((data_dir / "versions.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return recorded.get(name) if isinstance(recorded, dict) else None


def merge_restored_pins(data_dir: Path, sources: list[str]) -> None:
    """Copy restored per-source pins into versions.json (requested rows only).

    Cache restores land as bare subdir+pin pairs with no versions.json; the
    tool still reads versions.json, so merge each requested source's pin
    record back into it. Rows of unrequested sources are left untouched, and
    nothing is written when no requested source has a pin record.
    """
    pins: dict[str, str] = {}
    receipts: dict[str, object] = {}
    for name in sources:
        try:
            pin = (data_dir / name / _PIN_FILENAME).read_text(encoding="utf-8").strip()
        except (OSError, ValueError):
            continue
        if pin:
            pins[name] = pin
            receipts[name] = _receipt(data_dir / name, pin)
    if not pins:
        return
    versions_file = data_dir / "versions.json"
    try:
        recorded = json.loads(versions_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        recorded = {}
    if not isinstance(recorded, dict):
        recorded = {}
    for name, pin in pins.items():
        row = recorded.get(name)
        # The row that the tool wrote says more than the commit: keep it.
        if not isinstance(row, dict) or row.get("commit") != pin:
            recorded[name] = receipts[name]
    versions_file.write_text(json.dumps(recorded, sort_keys=True), encoding="utf-8")


# Bridge until pkcs11-check#132: replace with fetch-data --status --output json
def stale_sources(
    data_dir: Path, sources: list[str], manifest: Mapping[str, Mapping[str, object]]
) -> list[str]:
    """Sources whose directory is missing or whose pin record is not the pin.

    Staleness is decided by pin equality with the manifest pin; the shared
    versions.json plays no part (see merge_restored_pins). A present source
    WITHOUT its pin file is treated as not-present and re-downloaded.
    """
    stale = []
    for name in sources:
        pinned = manifest.get(name, {}).get("commit")
        try:
            pin = (data_dir / name / _PIN_FILENAME).read_text(encoding="utf-8").strip()
        except (OSError, ValueError):
            pin = ""
        if not pin or pin != pinned or not (data_dir / name).is_dir():
            stale.append(name)
    return stale


# Name of the tree record _fetch writes into every downloaded source dir,
# next to the pin record: {"pin": <manifest pin>, "tree": <tree_hash hex>}.
# It travels with the cache entry (the whole subdir is cached), so a restored
# entry carries proof of what the tree looked like when the tool wrote it.
_TREE_FILENAME = ".p11ca-tree"


def _hash_file(path: Path) -> tuple[bytes, int]:
    """(SHA-256 digest, size) of one file, streamed so large trees stay cheap."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.digest(), size


def tree_hash(root: Path) -> str:
    """Canonical digest of a source tree: sorted paths, types, sizes, content hashes.

    Each entry contributes its posix relative path (length-prefixed, so no two
    listings frame alike), a type byte (b"F" for regular files, b"L" for
    symlinks — so a file and a symlink never frame alike even when their
    bytes coincide), its size, and the SHA-256 of its contents; the entries
    are sorted and hashed together. Symlinks — file and directory alike — are
    hashed by their target path, never followed (vectors are regular files in
    practice, and following could escape the subdir and break determinism).
    Our own sidecars (.p11ca-pin, .p11ca-tree) are excluded — they are ours,
    not the tool's — as is anything neither a regular file nor a symlink.
    Empty (non-link) directories are invisible to the hash: they carry no
    content, so this blind spot is benign. FIFOs, sockets, and devices
    contribute nothing, and unreadable directories contribute nothing too: any
    readability flip changes the hash, mismatches the record, and refetches
    (fail-safe).
    """
    if not root.is_dir():
        raise NotADirectoryError(f"tree root is not a directory: {root}")
    entries: list[tuple[bytes, bytes, int, bytes]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # os.walk lists dir-symlinks in dirnames and never descends into them
        # (followlinks=False is the default): hash them by target, exactly
        # like file symlinks below, so an added or retargeted one moves the
        # hash.
        for dirname in dirnames:
            link = Path(dirpath) / dirname
            if not link.is_symlink():
                continue
            rel_bytes = link.relative_to(root).as_posix().encode("utf-8", "surrogateescape")
            target = os.readlink(link).encode("utf-8", "surrogateescape")
            marker = b"link\x00" + target
            entries.append((rel_bytes, b"L", len(marker), hashlib.sha256(marker).digest()))
        for filename in filenames:
            path = Path(dirpath) / filename
            rel = path.relative_to(root).as_posix()
            if "/" not in rel and filename in (_PIN_FILENAME, _TREE_FILENAME):
                continue
            rel_bytes = rel.encode("utf-8", "surrogateescape")
            if path.is_symlink():
                target = os.readlink(path).encode("utf-8", "surrogateescape")
                marker = b"link\x00" + target
                entries.append((rel_bytes, b"L", len(marker), hashlib.sha256(marker).digest()))
                continue
            if not path.is_file():
                continue
            digest, size = _hash_file(path)
            entries.append((rel_bytes, b"F", size, digest))
    state = hashlib.sha256()
    for rel_bytes, kind, size, digest in sorted(entries):
        state.update(struct.pack(">Q", len(rel_bytes)))
        state.update(rel_bytes)
        state.update(kind)
        state.update(struct.pack(">Q", size))
        state.update(digest)
    return state.hexdigest()


def verify(
    data_dir: Path, source: str, manifest: Mapping[str, Mapping[str, object]]
) -> bool:
    """True when the restored source still matches its fetch-time record.

    The record exists and parses, its pin equals the manifest pin, and the
    canonical tree hash matches. A missing or corrupt record fails closed
    (False: refetch once — the data dir self-heals, but the cache entry must
    be deleted manually) — never a crash, never grandfathered.
    """
    pinned = manifest.get(source, {}).get("commit")
    if not pinned:
        return False
    try:
        record = json.loads(
            (data_dir / source / _TREE_FILENAME).read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return False
    if not isinstance(record, dict):
        return False
    if record.get("pin") != pinned:
        return False
    tree = record.get("tree")
    if not isinstance(tree, str) or not tree:
        return False
    try:
        current = tree_hash(data_dir / source)
    except OSError:
        return False
    return tree == current


def _restored_this_run(env: Mapping[str, str], source: str) -> bool:
    """Whether this source's cache entry was restored earlier in this run."""
    key = "P11CA_RESTORED_" + source.upper().replace("-", "_")
    return env.get(key, "") == "true"


def _unverified_restored(
    env: Mapping[str, str],
    data_dir: Path,
    sources: list[str],
    stale: list[str],
    manifest: Mapping[str, Mapping[str, object]],
) -> list[str]:
    """Fresh-by-pin restored sources whose trees fail verification, in order."""
    stale_set = set(stale)
    return [
        name
        for name in sources
        if name not in stale_set
        and _restored_this_run(env, name)
        and not verify(data_dir, name, manifest)
    ]


def _unverified_present(
    env: Mapping[str, str],
    data_dir: Path,
    sources: list[str],
    stale: list[str],
    manifest: Mapping[str, Mapping[str, object]],
) -> list[str]:
    """Fresh-by-pin present sources whose trees fail verification, in order.

    Present means NOT restored this run: a persistent-dir tree that was
    already there (possibly record-less after a crashed run, or locally
    modified). Only consulted when a fetch already runs — the pure-present
    fast path never verifies — and failures refetch quietly: a present tree
    never came from the cache, so there is no entry to delete.
    """
    stale_set = set(stale)
    return [
        name
        for name in sources
        if name not in stale_set
        and not _restored_this_run(env, name)
        and not verify(data_dir, name, manifest)
    ]


def pristine_env(env: Mapping[str, str]) -> dict[str, str]:
    return {key: value for key, value in env.items() if key not in PRISTINE_DROP}


def fetch_sources(
    tool: str,
    sources: list[str],
    data_dir: Path,
    attempts: int = 3,
    delays: tuple[float, ...] = (15, 45),
    run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    sleep: Callable[[float], None] = time.sleep,
) -> list[str]:
    """Fetch each source, retrying transient failures; return the ones still failing."""
    failed = []
    env = pristine_env(os.environ)
    for name in sources:
        # --force: these are missing or failed their check, whatever the tool has recorded.
        argv = [tool, "fetch-data", name, "--data-dir", str(data_dir), "--force"]
        for attempt in range(attempts):
            if run(argv, env=env, check=False).returncode == 0:
                break
            if attempt < attempts - 1:
                delay = delays[min(attempt, len(delays) - 1)]
                print(f"fetch-data {name} failed; retrying in {delay:g}s", flush=True)
                sleep(delay)
        else:
            failed.append(name)
    return failed


def _write_outputs(env: Mapping[str, str], values: dict[str, str]) -> None:
    path = env.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("".join(f"{key}={value}\n" for key, value in values.items()))


def _plan(env: Mapping[str, str]) -> int:
    path = manifest_path()
    manifest = load_manifest(path)
    try:
        sources = parse_sources(env.get("P11CA_FETCH_DATA", ""), known_sources(manifest))
    except ValueError as exc:
        print(f"::error::fetch-data: {exc}", flush=True)
        return 2
    data_dir = default_data_dir(env)
    present = not stale_sources(data_dir, sources, manifest)
    runner_os = env.get("RUNNER_OS", "unknown")
    keys = {
        name: cache_key(runner_os, name, str(manifest[name].get("commit"))) for name in sources
    }
    outputs = {
        "sources": " ".join(sources),
        "keys": json.dumps(keys, sort_keys=True),
        "data-dir": str(data_dir),
        "vectors": "present" if present else "missing",
    }
    for name in known_sources(manifest):
        outputs[f"requested-{name}"] = "true" if name in sources else "false"
    _write_outputs(env, outputs)
    return 0


def _fetch(env: Mapping[str, str]) -> int:
    manifest = load_manifest(manifest_path())
    sources = env.get("P11CA_SOURCES", "").split()
    data_dir = Path(env.get("P11CA_DATA_DIR", ""))
    merge_restored_pins(data_dir, sources)
    stale = stale_sources(data_dir, sources, manifest)
    # Restored entries must also verify: a quiet gate here (the under-lock
    # re-check below is authoritative and warns), so the fast path still
    # returns early only when there is truly nothing to fetch.
    stale += _unverified_restored(env, data_dir, sources, stale, manifest)
    if stale:
        # A fetch will run, and the save step stores EVERY requested source:
        # present sources must verify too, or a record-less or modified tree
        # would be saved under the cache key. Quiet: present trees never came
        # from the cache, so there is no entry to delete.
        stale += _unverified_present(env, data_dir, sources, stale, manifest)
    if not stale:
        _write_outputs(env, {"vectors": "restored"})
        return 0
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        with data_lock(data_dir):
            # Another leg may have fetched while we waited: re-check under the
            # lock so only one leg downloads, and a leg that downloaded nothing
            # reports restored (nothing new to save) rather than fetched.
            merge_restored_pins(data_dir, sources)
            stale = stale_sources(data_dir, sources, manifest)
            for name in _unverified_restored(env, data_dir, sources, stale, manifest):
                # The key is computed with cache_key from the same inputs vplan
                # uses (RUNNER_OS env with the same default + manifest pin), so
                # it names the stored entry by construction.
                key = cache_key(
                    env.get("RUNNER_OS", "unknown"),
                    name,
                    str(manifest.get(name, {}).get("commit")),
                )
                print(
                    f"::warning::vectors: {name} failed verification after "
                    f"restore; refetching. The cache entry cannot be replaced "
                    f"automatically and must be deleted, or this repeats every "
                    f"run: gh cache delete {key}",
                    flush=True,
                )
                stale.append(name)
            if stale:
                # A fetch runs: present sources verify quietly (same split as
                # the pre-lock gate above — only restored failures warn).
                stale += _unverified_present(env, data_dir, sources, stale, manifest)
            if not stale:
                _write_outputs(env, {"vectors": "restored"})
                return 0
            failed = fetch_sources(env.get("P11CA_BIN", "pkcs11-check"), stale, data_dir)
            for name in stale:
                if name not in failed:
                    pin = str(manifest.get(name, {}).get("commit"))
                    record = {"pin": pin, "tree": tree_hash(data_dir / name)}
                    if isinstance(row := _written_row(data_dir, name), dict):
                        record["receipt"] = row
                    # Record BEFORE pin: a crash between the writes then leaves
                    # no pin, which already counts as stale — never a pin
                    # without a record. The record references the pin value,
                    # known from the manifest before either write.
                    (data_dir / name / _TREE_FILENAME).write_text(
                        json.dumps(record, sort_keys=True), encoding="utf-8"
                    )
                    (data_dir / name / _PIN_FILENAME).write_text(pin, encoding="utf-8")
            merge_restored_pins(data_dir, sources)
    except (TimeoutError, OSError) as exc:
        print(f"::error::fetch-data: {exc}", flush=True)
        return 1
    if failed:
        print(f"::error::fetch-data failed for: {', '.join(failed)}", flush=True)
        return 1
    _write_outputs(env, {"vectors": "fetched"})
    return 0


def main(argv: list[str] | None = None) -> int:
    # Runner consoles (Windows: cp1252) must not turn an ::error:: line into a traceback.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = sys.argv[1:] if argv is None else argv
    command = args[0] if args else ""
    if command == "plan":
        return _plan(os.environ)
    if command == "fetch":
        return _fetch(os.environ)
    print("usage: vectors.py plan | fetch", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
