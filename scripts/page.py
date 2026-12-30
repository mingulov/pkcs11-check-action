#!/usr/bin/env python3
"""Let pkcs11-check make its own page about the run: REPORT_DIR/page.md.

The job summary shows this page, so a newer pkcs11-check brings a better page without a change
here. pkcs11-check 0.5.0 has no such command. Then there is no page, and the summary is the one
of report.py. The same is true when the command fails: a page never changes the result of a job.
Env: P11CA_BIN (pkcs11-check), P11CA_REPORT_DIR, P11CA_NAME (the title), P11CA_BEFORE (an earlier
report as a results.json or its folder, or empty), P11CA_BEFORE_NAME, P11CA_BEFORE_SPEC (the
keyword that found it, such as `release`; empty for a path). Stdlib only.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

from report import _annotate, reference_mismatch

_SECONDS = 300
#: argparse of 0.5.0, which takes the word `page` for an argument of its older report.
_NO_COMMAND = "the following arguments are required: --report-log"


def reporter(tool: str) -> str:
    """pkcs11-check-report stands beside pkcs11-check."""
    path = Path(tool)
    return str(path.with_name("pkcs11-check-report" + (".exe" if path.suffix == ".exe" else "")))


def before_folder(value: str, report_dir: Path, found: bool = False) -> Path | None:
    """The folder of the earlier report. One that a lookup found must be of the same check. One
    that the user named can be of another module or another version."""
    if not value:
        return None
    folder = Path(value)
    if folder.is_file():
        folder = folder.parent
    if not (folder / "results.json").is_file():
        return None
    if found and reference_mismatch(folder, report_dir):
        return None
    return folder


def make(env: Mapping[str, str]) -> bool:
    report_dir = Path(env["P11CA_REPORT_DIR"])
    page = report_dir / "page.md"
    if not (report_dir / "results.json").is_file():
        return False
    command = [reporter(env["P11CA_BIN"]), "page", str(report_dir), "--output", str(page)]
    if name := env.get("P11CA_NAME", ""):
        command.append(f"--name={name}")
    before = before_folder(
        env.get("P11CA_BEFORE", ""), report_dir, bool(env.get("P11CA_BEFORE_SPEC"))
    )
    if before is not None:
        command += ["--before", str(before)]
        if since := env.get("P11CA_BEFORE_NAME", ""):
            command.append(f"--before-name={since}")
    try:
        done = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=_SECONDS,
        )
        code, said = done.returncode, done.stderr.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        code, said = -1, str(exc)
    if code == 0 and page.is_file():
        if said:
            print(said)
        return True
    page.unlink(missing_ok=True)  # Half a page is no page.
    if _NO_COMMAND in said:
        print("This pkcs11-check makes no page. The summary is the one of the action.")
    else:
        _annotate("warning", "pkcs11-check page", f"no page (exit {code}): {said[-500:]}")
    return False


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        make(os.environ)
    except OSError as exc:
        _annotate("warning", "pkcs11-check page", f"no page: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
