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
        "10 passed, 0 failed, 0 crashed, 0 xfailed, 0 skipped, 10 total",
        "9 passed, 1 failed, 0 crashed, 0 xfailed, 0 skipped, 10 total",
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


def test_rollup_single_match_root_is_one_leg(tmp_path):
    # v8.0.2 downloads a single pattern match DIRECTLY into `path` (no
    # subdir): when the root holds report files it is one additional leg,
    # named by its identity=.
    root = tmp_path / "dl"
    root.mkdir()
    (root / "verdict.json").write_text(
        json.dumps(
            {"code": 1, "message": "regressions vs baseline", "reference": "compared"}
        ),
        encoding="utf-8",
    )
    (root / "results.json").write_text(
        json.dumps(
            {
                "summary": {"passed": 9, "failed": 1, "crashed": 0, "total": 10},
                "units": [],
            }
        ),
        encoding="utf-8",
    )
    (root / "identity.txt").write_text("identity=sole-leg\n", encoding="utf-8")
    assert rollup.main(_env(tmp_path, root)) == 1
    table = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "sole-leg" in table
    outputs = _outputs(tmp_path)
    assert outputs["worst"] == "fail"
    legs = json.loads(outputs["legs"])
    assert len(legs) == 1
    assert legs[0]["verdict"] == "fail"


def test_rollup_root_leg_without_identity_is_single(tmp_path):
    # Root-leg fallback name when no identity= line is available.
    root = tmp_path / "dl"
    root.mkdir()
    (root / "verdict.json").write_text(
        json.dumps({"code": 0, "message": "clean", "reference": "compared"}),
        encoding="utf-8",
    )
    (root / "results.json").write_text(
        json.dumps(
            {
                "summary": {"passed": 1, "failed": 0, "crashed": 0, "total": 1},
                "units": [],
            }
        ),
        encoding="utf-8",
    )
    assert rollup.main(_env(tmp_path, root)) == 0
    legs = json.loads(_outputs(tmp_path)["legs"])
    assert len(legs) == 1
    assert legs[0]["name"] == "(single)"
    assert legs[0]["verdict"] == "pass"


def test_rollup_root_leg_ignores_subdirs(tmp_path):
    # A root leg means exactly one artifact matched, so no other legs can
    # exist: a stray subdir inside the root is ignored, not a second row.
    root = tmp_path / "dl"
    root.mkdir()
    (root / "verdict.json").write_text(
        json.dumps({"code": 0, "message": "clean", "reference": "compared"}),
        encoding="utf-8",
    )
    (root / "results.json").write_text(
        json.dumps(
            {
                "summary": {"passed": 1, "failed": 0, "crashed": 0, "total": 1},
                "units": [],
            }
        ),
        encoding="utf-8",
    )
    (root / "identity.txt").write_text("identity=sole-leg\n", encoding="utf-8")
    (root / "stray-subdir").mkdir()
    assert rollup.main(_env(tmp_path, root)) == 0
    (record,) = json.loads(_outputs(tmp_path)["legs"])
    assert record["name"] == "sole-leg"


@pytest.mark.parametrize("verdict", [None, [], {"message": "no code here"}])
def test_rollup_results_without_verdict_is_error(tmp_path, verdict):
    # I2a: results.json present but verdict.json missing/invalid — evidence
    # without a verdict is a tooling bug → error row.
    root = tmp_path / "dl"
    root.mkdir()
    leg = root / "matrix-a"
    leg.mkdir()
    (leg / "results.json").write_text(
        json.dumps(
            {
                "summary": {"passed": 1, "failed": 0, "crashed": 0, "total": 1},
                "units": [],
            }
        ),
        encoding="utf-8",
    )
    if verdict is not None:
        (leg / "verdict.json").write_text(json.dumps(verdict), encoding="utf-8")
    assert rollup.main(_env(tmp_path, root)) == 1
    assert _outputs(tmp_path)["worst"] == "error"
    (record,) = json.loads(_outputs(tmp_path)["legs"])
    assert record["verdict"] == "error"
    assert record["message"] == "verdict.json missing or invalid"


def test_rollup_verdict_without_results_is_no_report(tmp_path):
    # I2b / RF5 refactor-guard: the realistic partial — verdict code 1
    # "did not run", NO results.json. read_leg checks results first and
    # never trusts the verdict code alone → stays `no report`, ranked error.
    root = tmp_path / "dl"
    root.mkdir()
    leg = root / "matrix-broken"
    leg.mkdir()
    (leg / "verdict.json").write_text(
        json.dumps(
            {
                "code": 1,
                "message": "pkcs11-check did not run (a previous step failed)",
                "reference": "",
            }
        ),
        encoding="utf-8",
    )
    assert rollup.main(_env(tmp_path, root)) == 1
    assert _outputs(tmp_path)["worst"] == "error"
    (record,) = json.loads(_outputs(tmp_path)["legs"])
    assert record["verdict"] == "no report"
    assert record["code"] == 1
    assert "did not run" in (tmp_path / "summary.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("code", [True, False, "1", "0"])
def test_rollup_non_int_codes_are_errors(tmp_path, code):
    # I2c: bool/str verdict codes are not policy codes → error rows.
    root = tmp_path / "dl"
    root.mkdir()
    leg = root / "matrix-a"
    leg.mkdir()
    (leg / "verdict.json").write_text(
        json.dumps({"code": code, "message": "m", "reference": "r"}), encoding="utf-8"
    )
    (leg / "results.json").write_text(
        json.dumps(
            {
                "summary": {"passed": 1, "failed": 0, "crashed": 0, "total": 1},
                "units": [],
            }
        ),
        encoding="utf-8",
    )
    assert rollup.main(_env(tmp_path, root)) == 1
    (record,) = json.loads(_outputs(tmp_path)["legs"])
    assert record["verdict"] == "error"
    assert record["message"] == "verdict.json missing or invalid"


def test_rollup_escapes_message_and_reference_cells(tmp_path):
    # I2c: `|` and newlines in message/reference cells cannot break the table.
    root = tmp_path / "dl"
    root.mkdir()
    _leg(
        root, "matrix-a", code=0, message="a|b\nc", reference="x|y\nz",
        counts={"passed": 1, "total": 1},
    )
    assert rollup.main(_env(tmp_path, root)) == 0
    table = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "a\\|b c" in table
    assert "x\\|y z" in table
    assert "a|b" not in table


def test_rollup_lone_file_leg_is_listed(tmp_path):
    # M5: single-file legs (archive:false artifacts) are files, not dirs —
    # listed as `no report` rows instead of silently skipped.
    root = tmp_path / "dl"
    root.mkdir()
    (root / "matrix-lone").write_text("bytes, not a report", encoding="utf-8")
    assert rollup.main(_env(tmp_path, root)) == 1
    assert _outputs(tmp_path)["worst"] == "error"
    (record,) = json.loads(_outputs(tmp_path)["legs"])
    assert record["name"] == "matrix-lone"
    assert record["verdict"] == "no report"


@pytest.mark.parametrize("deep", ["verdict.json", "results.json"])
@pytest.mark.parametrize("depth", [2000, 20000])
def test_rollup_deep_json_does_not_crash(tmp_path, deep, depth):
    # M6: pathological nesting degrades to a row, never propagates
    # RecursionError out of the rollup. (2000 parses under the C scanner;
    # 20000 trips it — both must degrade, not crash.)
    root = tmp_path / "dl"
    root.mkdir()
    leg = _leg(
        root, "matrix-deep", code=0, message="clean", reference="compared",
        counts={"passed": 1, "total": 1},
    )
    (leg / deep).write_text("[" * depth + "]" * depth, encoding="utf-8")
    assert rollup.main(_env(tmp_path, root)) == 1
    (record,) = json.loads(_outputs(tmp_path)["legs"])
    assert record["verdict"] in ("no report", "error")


@pytest.mark.parametrize(
    ("fail_on", "want"),
    [("error", 1), ("never", 0)],
)
def test_rollup_fail_on_with_error_worst(tmp_path, fail_on, want):
    # M7: the error-worst row of the fail matrix.
    root = tmp_path / "dl"
    root.mkdir()
    _leg(
        root, "matrix-a", code=2, message="setup failed", reference="",
        counts={},
    )
    assert rollup.main(_env(tmp_path, root, P11CA_FAIL_ON=fail_on)) == want
    assert _outputs(tmp_path)["worst"] == "error"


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
