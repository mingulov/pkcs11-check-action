"""Shared test helpers: scripts/ on sys.path, fixture paths, synthetic run writer.

Asset-path tests MUST control PATH (a fake `gh` first on PATH, or a scrubbed
PATH with no `gh` at all): an uncontrolled PATH would shell out to the real
`gh` — network access, the 120s timeout, environment-dependent results. No
autouse fixture provides this (deliberate — see Ruling T6-M4-decline), so
every test that can reach the release-asset path sets PATH itself.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
FIXTURES = Path(__file__).resolve().parent / "fixtures"

sys.path.insert(0, str(SCRIPTS))


#: The installer is chosen by the settings of pip. An environment made by uv has no pip.
needs_pip = pytest.mark.skipif(
    importlib.util.find_spec("pip") is None, reason="this Python has no pip"
)


def shell_under_test() -> str:
    """Interpreter the shell tests run scripts under.

    P11CA_TEST_BASH overrides the default to run the same tests locally
    under macOS /bin/bash 3.2.
    """
    return os.environ.get("P11CA_TEST_BASH", "bash")


def _write_run(
    tmp_path: Path,
    summary: dict | None = None,
    units: list[dict] | None = None,
    records: list[dict | str] | None = None,
    provenance: dict | None = None,
) -> Path:
    """Write results.json + report.jsonl into tmp_path; str records are written raw."""
    doc: dict = {"tool": "pkcs11-check", "kind": "test-run", "summary": summary or {}}
    doc["units"] = units or []
    if provenance is not None:
        doc["provenance"] = provenance
    (tmp_path / "results.json").write_text(json.dumps(doc), encoding="utf-8")
    lines = []
    for record in records or []:
        lines.append(record if isinstance(record, str) else json.dumps(record))
    (tmp_path / "report.jsonl").write_text("\n".join(lines) + ("\n" if lines else ""),
                                           encoding="utf-8")
    return tmp_path


@pytest.fixture
def write_run():
    return _write_run


def make_test_report(nodeid: str, outcome: str, when: str = "call") -> dict:
    """A pytest-reportlog TestReport record."""
    return {"$report_type": "TestReport", "nodeid": nodeid, "when": when, "outcome": outcome}
