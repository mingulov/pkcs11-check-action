"""One summary table across matrix legs (scripts/rollup.py, R3.7)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import rollup


def _leg(
    root: Path,
    name: str,
    *,
    code: int,
    message: str,
    reference: str,
    counts: dict[str, int],
    identity: str = "leg-linux-x64-0123abcd",
) -> Path:
    leg = root / name
    leg.mkdir()
    (leg / "verdict.json").write_text(
        json.dumps({"code": code, "message": message, "reference": reference}),
        encoding="utf-8",
    )
    summary = {"passed": 0, "failed": 0, "crashed": 0, "total": 0} | counts
    (leg / "results.json").write_text(
        json.dumps({"summary": summary, "units": []}), encoding="utf-8"
    )
    (leg / "identity.txt").write_text(
        f"identity={identity}\nconfig=cfg\n", encoding="utf-8"
    )
    return leg


def _env(tmp_path: Path, root: Path, **overrides: str) -> dict[str, str]:
    env = {
        "P11CA_ROLLUP_DIR": str(root),
        "P11CA_FAIL_ON": "fail",
        "GITHUB_OUTPUT": str(tmp_path / "out.txt"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
    }
    env.update(overrides)
    return env


def _outputs(tmp_path: Path) -> dict[str, str]:
    pairs = (
        line.split("=", 1)
        for line in (tmp_path / "out.txt").read_text(encoding="utf-8").splitlines()
    )
    return {key: value for key, value in pairs}


def test_rollup_table_and_worst(tmp_path):
    root = tmp_path / "dl"
    root.mkdir()
    _leg(
        root, "matrix-a", code=0, message="clean", reference="compared",
        counts={"passed": 10, "total": 10},
    )
    _leg(
        root, "matrix-b", code=1, message="regressions vs baseline",
        reference="compared", counts={"passed": 9, "failed": 1, "total": 10},
    )
    _leg(
        root, "matrix-c", code=2, message="pkcs11-check could not produce evidence",
        reference="mismatch", counts={},
    )
    assert rollup.main(_env(tmp_path, root)) == 1
    table = (tmp_path / "summary.md").read_text(encoding="utf-8")
    for needle in (
        "matrix-a", "matrix-b", "matrix-c",
        "pass", "fail", "error",
        "10 passed, 0 failed, 0 crashed, 10 total",
        "9 passed, 1 failed, 0 crashed, 10 total",
        "compared", "mismatch",
    ):
        assert needle in table, needle
    outputs = _outputs(tmp_path)
    assert outputs["worst"] == "error"
    legs = json.loads(outputs["legs"])
    assert [leg["name"] for leg in legs] == ["matrix-a", "matrix-b", "matrix-c"]
    assert [leg["verdict"] for leg in legs] == ["pass", "fail", "error"]
    assert legs[1]["counts"]["failed"] == 1
    assert legs[0]["reference"] == "compared"
    assert legs[0]["identity"] == "leg-linux-x64-0123abcd"


def test_rollup_missing_leg_listed(tmp_path):
    # Review Focus 5: a setup-failed leg uploads a partial artifact without
    # results.json; the rollup lists it as "no report", ranking as error.
    root = tmp_path / "dl"
    root.mkdir()
    _leg(
        root, "matrix-ok", code=0, message="clean", reference="compared",
        counts={"passed": 1, "total": 1},
    )
    bare = root / "matrix-broken"
    bare.mkdir()
    (bare / "identity.txt").write_text("identity=x\n", encoding="utf-8")
    assert rollup.main(_env(tmp_path, root)) == 1
    table = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "matrix-broken" in table
    assert "no report" in table
    outputs = _outputs(tmp_path)
    assert outputs["worst"] == "error"
    legs = {leg["name"]: leg for leg in json.loads(outputs["legs"])}
    assert legs["matrix-broken"]["verdict"] == "no report"


@pytest.mark.parametrize(
    ("fail_on", "want"),
    [("fail", 1), ("error", 0), ("never", 0)],
)
def test_rollup_fail_on_gates_exit(tmp_path, fail_on, want):
    root = tmp_path / "dl"
    root.mkdir()
    _leg(
        root, "matrix-a", code=1, message="findings (fail-on-findings is true)",
        reference="", counts={"failed": 2, "total": 2},
    )
    assert rollup.main(_env(tmp_path, root, P11CA_FAIL_ON=fail_on)) == want
    assert _outputs(tmp_path)["worst"] == "fail"


def test_rollup_rejects_unknown_fail_on(tmp_path, capsys):
    root = tmp_path / "dl"
    root.mkdir()
    assert rollup.main(_env(tmp_path, root, P11CA_FAIL_ON="bogus")) == 2
    assert "::error::" in capsys.readouterr().out


def test_rollup_empty_root_is_loud(tmp_path):
    # Nothing matched the pattern (usually a misconfigured pattern): worst
    # is error so the default fail-on fails instead of passing vacuous.
    root = tmp_path / "dl"
    root.mkdir()
    assert rollup.main(_env(tmp_path, root)) == 1
    assert _outputs(tmp_path)["worst"] == "error"
    assert _outputs(tmp_path)["legs"] == "[]"
    assert "no legs" in (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert rollup.main(_env(tmp_path, root, P11CA_FAIL_ON="never")) == 0
