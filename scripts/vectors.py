"""pkcs11-check-action KAT vectors: which sources, cache key, freshness, fetch with retry.

Runs under the venv interpreter that has pkcs11-check installed, because the
cache key and the freshness check read the installed tool's own pin manifest
(sources.toml). Inputs arrive via environment variables (P11CA_*).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Mapping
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


def cache_key(runner_os: str, sources: list[str], manifest_bytes: bytes) -> str:
    """Exact-pin cache key: a hit means exactly the pinned vector versions."""
    digest = hashlib.sha256(manifest_bytes).hexdigest()[:16]
    return f"pkcs11-check-vectors-v1-{runner_os.lower()}-{'-'.join(sorted(sources))}-{digest}"


def default_data_dir(env: Mapping[str, str]) -> Path:
    """Where the tool reads vectors: PKCS11_CHECK_DATA_DIR, else its XDG default."""
    override = env.get("PKCS11_CHECK_DATA_DIR")
    if override:
        return Path(override)
    return Path.home() / ".local" / "share" / "pkcs11-check" / "data"


# Bridge until pkcs11-check#132: replace with fetch-data --status --output json
def stale_sources(
    data_dir: Path, sources: list[str], manifest: Mapping[str, Mapping[str, object]]
) -> list[str]:
    """Sources whose directory is missing or whose recorded commit is not the pin."""
    try:
        recorded = json.loads((data_dir / "versions.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        recorded = {}
    if not isinstance(recorded, dict):
        recorded = {}
    stale = []
    for name in sources:
        entry = recorded.get(name)
        got = entry.get("commit") if isinstance(entry, dict) else None
        pinned = manifest.get(name, {}).get("commit")
        if not (data_dir / name).is_dir() or got is None or got != pinned:
            stale.append(name)
    return stale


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
        argv = [tool, "fetch-data", name, "--data-dir", str(data_dir)]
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
    _write_outputs(
        env,
        {
            "sources": " ".join(sources),
            "key": cache_key(env.get("RUNNER_OS", "unknown"), sources, path.read_bytes()),
            "data-dir": str(data_dir),
            "vectors": "present" if present else "missing",
        },
    )
    return 0


def _fetch(env: Mapping[str, str]) -> int:
    manifest = load_manifest(manifest_path())
    sources = env.get("P11CA_SOURCES", "").split()
    data_dir = Path(env.get("P11CA_DATA_DIR", ""))
    stale = stale_sources(data_dir, sources, manifest)
    if not stale:
        _write_outputs(env, {"vectors": "restored"})
        return 0
    data_dir.mkdir(parents=True, exist_ok=True)
    failed = fetch_sources(env.get("P11CA_BIN", "pkcs11-check"), stale, data_dir)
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
