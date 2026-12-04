"""pkcs11-check-action tool venv: cache key, reuse gate, plan/check CLI.

The tool venv lives at $RUNNER_TEMP/p11ca-venv/<key> so later calls in the
same job reuse it, and actions/cache ships it across jobs. `plan` computes the
key (and the version the reuse gate expects) without installing; `check`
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


def tool_spec(version: str) -> str:
    """'latest'/'' -> bare spec, else a pinned == spec; rejects metachars."""
    if version in ("", "latest"):
        return "pkcs11-check"
    if not VERSION_RE.fullmatch(version):
        raise ValueError(
            "pkcs11-check-version must be 'latest' or a version such as 0.3.2, "
            f"got '{version}'"
        )
    return f"pkcs11-check=={version}"


def py_minor(version: str) -> str:
    """'3.13.1' or 'Python 3.13.1' -> '3.13'; patch releases share a venv."""
    text = version.removeprefix("Python").strip()
    fields = text.split(".")
    if len(fields) >= 2 and MINOR_RE.fullmatch(f"{fields[0]}.{fields[1]}"):
        return f"{fields[0]}.{fields[1]}"
    raise ValueError(f"cannot read a Python major.minor from {version!r}")


def _slug(text: str) -> str:
    """Lowercased, path-free: anything outside [a-z0-9] becomes '-'."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def cache_key(
    os: str, arch: str, py_version: str, tool_spec: str, resolved_hash: str
) -> str:
    """p11ca-tool-<os>-<arch>-py<maj.min>-<sha256(spec + hash)[:16]>."""
    digest = hashlib.sha256((tool_spec + resolved_hash).encode("utf-8")).hexdigest()[:16]
    return f"p11ca-tool-{_slug(os)}-{_slug(arch)}-py{py_minor(py_version)}-{digest}"


def venv_python(venv: Path) -> Path:
    """The venv interpreter, in its platform layout (Windows uses Scripts)."""
    if os.environ.get("RUNNER_OS") == "Windows":
        return venv / "Scripts" / "python.exe"
    return venv / "bin" / "python"


def _venv_problem(venv: Path, expected: str) -> str | None:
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
    return None


def venv_ok(venv: Path, expected: str = "") -> bool:
    """True when the venv interpreter is executable, runs, and the installed
    pkcs11-check matches `expected` (any installed version when empty)."""
    return _venv_problem(venv, expected) is None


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
            proc = run(
                [python, "-m", "pip", "install", "--dry-run", "--report",
                 report_path, spec],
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


def python_minor(
    python: str, run: Callable[..., subprocess.CompletedProcess] = subprocess.run
) -> str:
    """The interpreter's major.minor, e.g. '3.13'."""
    try:
        proc = run(
            [python, "-c",
             "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')"],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"cannot run {python}: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"cannot run {python}: {(proc.stderr or '').strip()}")
    try:
        return py_minor(proc.stdout.strip())
    except ValueError as exc:
        raise RuntimeError(f"cannot read {python}'s version: {exc}") from exc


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
    try:
        spec = tool_spec(env.get("P11CA_VERSION", ""))
    except ValueError as exc:
        print(f"::error::{exc}", flush=True)
        return 2
    try:
        minor = python_minor(python)
    except RuntimeError as exc:
        print(f"::error::{exc}", flush=True)
        return 2
    digest, expected = resolved_hash(python, spec)
    key = cache_key(
        env.get("RUNNER_OS", "unknown"), env.get("RUNNER_ARCH", "unknown"),
        minor, spec, digest)
    _write_outputs(env, {"cache-key": key, "expected-version": expected})
    print(f"install-plan: key={key} expected-version={expected}", flush=True)
    return 0


def _check(args: list[str]) -> int:
    if len(args) != 3:
        print("usage: toolcache.py check VENV EXPECTED", file=sys.stderr)
        return 2
    problem = _venv_problem(Path(args[1]), args[2])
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
    print("usage: toolcache.py plan | check VENV EXPECTED", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
