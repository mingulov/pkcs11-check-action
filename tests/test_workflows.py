"""Static contract of this repo's own CI workflows (not shipped to users)."""

from __future__ import annotations

import pytest

from conftest import ROOT

yaml = pytest.importorskip("yaml")

WORKFLOWS = ROOT / ".github" / "workflows"


def _load(name: str) -> dict:
    doc = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    # PyYAML reads the bare key `on` as boolean True.
    if True in doc:
        doc["on"] = doc.pop(True)
    return doc


@pytest.mark.parametrize("name", ["ci.yml", "provider-matrix.yml"])
def test_workflows_cancel_superseded_runs(name):
    concurrency = _load(name)["concurrency"]
    assert "github.workflow" in concurrency["group"]
    assert "github.ref" in concurrency["group"]
    assert concurrency["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"


def test_ci_runs_weekly():
    assert _load("ci.yml")["on"]["schedule"]


def test_softhsm_installed_once():
    helper = ROOT / ".github" / "actions" / "softhsm-token" / "action.yml"
    assert "apt-get install -y softhsm2" in helper.read_text(encoding="utf-8")
    assert "apt-get install -y softhsm2" not in (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
