"""pkcs11-check-action tool venv: cache key, reuse gate, plan/check CLI.

The tool venv lives at $RUNNER_TEMP/p11ca-venv/<key> so later calls in the
same job reuse it, and actions/cache ships it across jobs. `plan` computes the
key, the version the reuse gate expects, and the venv root (in-process
RUNNER_TEMP, container-correct) without installing; `check`
is the reuse gate install.sh runs before deciding to rebuild. Stdlib only.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

VERSION_RE = re.compile(r"[0-9A-Za-z.+!_-]+")
MINOR_RE = re.compile(r"^(\d+)\.(\d+)$")

# `latest` tracks the newest release from the floor below the next major. The
# bounds are OWNED by scripts/install.sh (MIN_TOOL_VERSION /
# MAX_TOOL_VERSION_EXCL); this mirror keeps the plan's pip dry-run on the same
# spec the install runs, and test_tool_spec_latest_matches_install_bounds
# fails when the two drift apart.
LATEST_MIN_VERSION = "0.5.0"
LATEST_MAX_VERSION_EXCL = "1.0"
LATEST_SPEC = f"pkcs11-check>={LATEST_MIN_VERSION},<{LATEST_MAX_VERSION_EXCL}"


def tool_spec(version: str) -> str:
    """'latest'/'' -> the capped range spec, else a pin."""
    if version in ("", "latest"):
        return LATEST_SPEC
    if not VERSION_RE.fullmatch(version):
        raise ValueError(
            "pkcs11-check-version must be 'latest' or a version such as 0.5.0, "
            f"got '{version}'"
        )
    return f"pkcs11-check=={version}"


def py_minor(version: str) -> str:
    """'3.13.1' or 'Python 3.13.1' -> '3.13': the visible key element only.

    Patch releases do NOT share a cache key: the full version string feeds
    the digest in cache_key(), so a patch bump moves the key even though the
    visible py<maj.min> element stays the same.
    """
    text = version.removeprefix("Python").strip()
    fields = text.split(".")
    if len(fields) >= 2 and MINOR_RE.fullmatch(f"{fields[0]}.{fields[1]}"):
        return f"{fields[0]}.{fields[1]}"
    raise ValueError(f"cannot read a Python major.minor from {version!r}")


def _slug(text: str) -> str:
    """Lowercased, path-free: anything outside [a-z0-9] becomes '-'."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def cache_key(
    os: str,
    arch: str,
    py_version: str,
    tool_spec: str,
    resolved_hash: str,
    runner_temp: str = "",
    base_prefix: str = "",
) -> str:
    """p11ca-tool-<os>-<arch>-py<maj.min>-<sha16>-<temp8>.

    The sha16 element is sha256(spec + hash + full version + base prefix)
    [:16]: the full interpreter version string and the interpreter's real
    (symlink-resolved) base prefix are hashed in so a patch bump or an
    interpreter move changes the key — otherwise a restore would hit a stale
    entry whose venv points at a dead interpreter, and the rebuild would try
    to save under the same immutable key actions/cache already holds. The
    visible py<maj.min> element stays major.minor only. The trailing element
    is sha256(RUNNER_TEMP)[:8]: venv entry points carry absolute shebangs
    (an absolute path on Windows), so a cache restored where RUNNER_TEMP
    differs holds a venv whose bin/pkcs11-check points at a dead prefix.
    Keying the path hash keeps such a cache from restoring onto the wrong
    directory. Every hashed element lands as hex, so the key stays path-free.
    """
    digest = hashlib.sha256(
        (tool_spec + resolved_hash + py_version + base_prefix).encode("utf-8")
    ).hexdigest()[:16]
    temp = hashlib.sha256(runner_temp.encode("utf-8")).hexdigest()[:8]
    return (
        f"p11ca-tool-{_slug(os)}-{_slug(arch)}-py{py_minor(py_version)}"
        f"-{digest}-{temp}"
    )


def venv_python(venv: Path) -> Path:
    """The venv interpreter, in its platform layout (Windows uses Scripts)."""
    if os.environ.get("RUNNER_OS") == "Windows":
        return venv / "Scripts" / "python.exe"
    return venv / "bin" / "python"


def _version_lt(a: str, b: str) -> bool:
    """True when release a < release b, comparing leading numeric fields
    ("0.3.3+main.abc" -> 0 3 3; missing fields count as 0). Mirrors the
    version_lt() in install.sh, which owns the floor this compares against."""
    fields = []
    for text in (a, b):
        match = re.match(r"[0-9.]*", text)
        parts = (match.group() if match else "").split(".")
        fields.append([int(part) if part.isdigit() else 0 for part in parts])
    for i in range(4):
        x = fields[0][i] if i < len(fields[0]) else 0
        y = fields[1][i] if i < len(fields[1]) else 0
        if x != y:
            return x < y
    return False


def _venv_problem(
    venv: Path, expected: str, min_version: str = ""
) -> str | None:
    """None when the venv is live; otherwise why it must be rebuilt."""
    interp = venv_python(venv)
    if not interp.is_file():
        return "venv interpreter missing"
    if not os.access(interp, os.X_OK):
        return "venv interpreter not executable"
    try:
        proc = subprocess.run(
            [str(interp), "-V"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return "venv interpreter failed to run"
    if proc.returncode != 0:
        return "venv interpreter failed to run"
    try:
        proc = subprocess.run(
            [str(interp), "-c",
             "from importlib.metadata import version; print(version('pkcs11-check'))"],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return "pkcs11-check version query failed"
    if proc.returncode != 0:
        return "pkcs11-check version query failed"
    installed = proc.stdout.strip()
    if not installed:
        return "pkcs11-check is not installed in the venv"
    if expected and installed != expected:
        return f"pkcs11-check {installed} does not match expected {expected}"
    # The floor applies even on an exact match, so a below-floor pin cached
    # under an older floor (or left by a rejected install) cannot reuse.
    # Empty expected happens ONLY for latest-under-fallback: a pin always
    # carries its pin as the expectation, and a resolved `latest` carries
    # the version parsed from the pip report. There is no exact version to
    # match, so (with the floor install.sh passes in) any installed version
    # at or above the minimum reuses; without a floor, any installed version
    # does (the single-arg/test form only).
    if min_version and _version_lt(installed, min_version):
        return (
            f"pkcs11-check {installed} is older than "
            f"the minimum supported {min_version}"
        )
    return None


def venv_ok(venv: Path, expected: str = "", min_version: str = "") -> bool:
    """True when the venv interpreter is executable, runs, and the installed
    pkcs11-check matches `expected` exactly when non-empty and, whenever
    `min_version` is given, is at or above it (with empty `expected` and no
    floor, any installed version reuses)."""
    return _venv_problem(venv, expected, min_version) is None


def _today() -> str:
    return datetime.datetime.now(datetime.UTC).date().isoformat()


def resolved_hash(
    python: str,
    spec: str,
    run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    today: str = "",
) -> tuple[str, str]:
    """(hash, expected version) for a spec, uniformly for pinned and latest.

    The hash is over the `pip install --dry-run --report` output, so the key
    follows the resolved dependency tree, not just the requested spec. When
    pip is too old for --report (or the dry-run fails), the hash falls back to
    spec+date, so the cache for `latest` stays daily; a pinned spec then keeps
    its pin as the expectation, while `latest` expects nothing (install.sh
    rebuilds instead of reusing an unverified venv).
    """
    pinned = spec.split("==", 1)[1] if "==" in spec else ""
    report: bytes | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix="p11ca-report-", suffix=".json", delete=False
        ) as fh:
            report_path = fh.name
        try:
            # --ignore-installed/--break-system-packages are no-ops for
            # correctness here (--dry-run writes nothing) but make the report
            # complete on any interpreter: without them, a base interpreter
            # that already has packages installed (or is externally managed)
            # omits them from the report, or pip refuses to run at all.
            proc = run(
                [python, "-P", "-m", "pip", "install", "--dry-run", "--report",
                 report_path, "--ignore-installed", "--break-system-packages",
                 spec],
                capture_output=True, text=True, timeout=120)
        finally:
            try:
                with open(report_path, "rb") as fh:
                    report = fh.read()
            except OSError:
                report = None
            try:
                os.unlink(report_path)
            except OSError:
                pass
        if proc.returncode != 0 or not report:
            raise subprocess.CalledProcessError(
                proc.returncode, proc.args, proc.stdout, proc.stderr)
    except (OSError, subprocess.SubprocessError, ValueError):
        report = None
    if report is None:
        return f"{spec}-{today or _today()}", pinned
    version = ""
    try:
        installs = json.loads(report.decode("utf-8")).get("install", [])
        version = next(
            entry["metadata"]["version"] for entry in installs
            if str(entry.get("metadata", {}).get("name", "")).lower() == "pkcs11-check"
        )
    except (ValueError, KeyError, StopIteration, AttributeError):
        version = ""
    return hashlib.sha256(report).hexdigest(), version or pinned


#: Settings of pip that do not change what it installs or from where. What a config file says is
#: listed beside its name.
_HARMLESS = frozenset({
    "break-system-packages", "cache-dir", "config-file", "disable-pip-version-check",
    "no-cache-dir", "no-color", "no-input", "progress-bar", "quiet", "require-virtualenv",
    "retries", "root-user-action", "timeout", "user", "verbose",
})


# Then nobody knows whether a mirror is set, so the packages must not come from anywhere else.
_UNREADABLE = "they cannot be read"


def pip_settings(
    env: Mapping[str, str], run: Callable[..., subprocess.CompletedProcess] = subprocess.run
) -> list[str]:
    """Names of the settings of pip that uv does not know, such as `index-url` of a mirror."""
    names = [
        key[len("PIP_"):].lower().replace("_", "-")
        for key, value in env.items() if key.upper().startswith("PIP_") and value
    ]
    try:
        # `global.index-url='https://...'`, one for each line. -P: no module of the checkout.
        proc = run([sys.executable, "-P", "-m", "pip", "config", "list"],
                   capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return [_UNREADABLE]
    if proc.returncode != 0:
        return [_UNREADABLE]
    names += re.findall(r"^[\w:-]+\.([\w-]+)=", proc.stdout or "", re.MULTILINE)
    return sorted({name.replace("_", "-").lower() for name in names} - _HARMLESS)


def _pip_settings() -> int:
    """Exit 1 and the reason when pip must stay the installer."""
    if names := pip_settings(os.environ):
        print("the job has settings for pip: " + ", ".join(names))
        return 1
    return 0


def python_version(
    python: str, run: Callable[..., subprocess.CompletedProcess] = subprocess.run
) -> str:
    """The interpreter's full version string (sys.version).

    The whole string feeds the cache-key digest so a patch bump moves the
    key; py_minor() derives the visible py<maj.min> element from it.
    """
    try:
        proc = run(
            [python, "-c", "import sys; print(sys.version)"],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"cannot run {python}: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"cannot run {python}: {(proc.stderr or '').strip()}")
    try:
        py_minor(proc.stdout.strip())
    except ValueError as exc:
        raise RuntimeError(f"cannot read {python}'s version: {exc}") from exc
    return proc.stdout.strip()


def _write_outputs(env: Mapping[str, str], values: dict[str, str]) -> None:
    path = env.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("".join(f"{key}={value}\n" for key, value in values.items()))


def _plan(env: Mapping[str, str]) -> int:
    python = env.get("P11CA_PY", "")
    if not python:
        print("::error::toolcache plan: P11CA_PY is not set", flush=True)
        return 2
    if not env.get("GITHUB_OUTPUT"):
        print("::error::toolcache plan: GITHUB_OUTPUT is not set", flush=True)
        return 2
    # In-process RUNNER_TEMP: native D:\... on Windows (byte-identical to
    # ${{ runner.temp }} there), identical strings on Linux/macOS,
    # container-correct /__w/_temp in containers — where ${{ runner.temp }}
    # expands to a host path that does not exist inside the container.
    venv_root = env.get("RUNNER_TEMP", "")
    if not venv_root:
        print("::error::toolcache plan: RUNNER_TEMP is not set", flush=True)
        return 2
    try:
        spec = tool_spec(env.get("P11CA_VERSION", ""))
    except ValueError as exc:
        print(f"::error::{exc}", flush=True)
        return 2
    try:
        full_version = python_version(python)
    except RuntimeError as exc:
        print(f"::error::{exc}", flush=True)
        return 2
    if env.get("P11CA_UV"):
        # Nothing is cached across jobs then, so the key only has to be the same in one job.
        digest, expected = f"{spec}-uv", spec.partition("==")[2]
    else:
        digest, expected = resolved_hash(python, spec)
    # plan runs ON the picked interpreter ("$P11CA_PY" ... toolcache.py plan),
    # so in-process sys.base_prefix is that interpreter's base; realpath
    # resolves symlinked installs (e.g. setup-python shims) to one spelling.
    key = cache_key(
        env.get("RUNNER_OS", "unknown"), env.get("RUNNER_ARCH", "unknown"),
        full_version, spec, digest, venv_root,
        os.path.realpath(sys.base_prefix))
    _write_outputs(env, {
        "cache-key": key, "expected-version": expected,
        "venv-root": venv_root})
    print(f"install-plan: key={key} expected-version={expected}", flush=True)
    return 0


def _check(args: list[str]) -> int:
    if len(args) not in (3, 4):
        print("usage: toolcache.py check VENV EXPECTED [MIN_VERSION]",
              file=sys.stderr)
        return 2
    problem = _venv_problem(
        Path(args[1]), args[2], args[3] if len(args) == 4 else "")
    if problem is None:
        return 0
    print(f"toolcache: {problem}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = sys.argv[1:] if argv is None else argv
    command = args[0] if args else ""
    if command == "plan":
        return _plan(os.environ)
    if command == "check":
        return _check(args)
    if command == "pip-settings":
        return _pip_settings()
    print("usage: toolcache.py plan | pip-settings | check VENV EXPECTED [MIN_VERSION]",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
