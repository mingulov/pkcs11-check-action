"""Static contract of action.yml: inputs, outputs, step order, env-only shell inputs."""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess

import pytest

import vectors
from conftest import ROOT

yaml = pytest.importorskip("yaml")

ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
STEPS = ACTION["runs"]["steps"]

INPUTS = [
    "module", "pin", "so-pin", "slot", "worker-config", "workers", "shard-plan", "shard-index",
    "shard-attempt-id", "shard-resource-id", "runtime-equivalence-sha256",
    "marker", "match", "fetch-data", "args", "baseline", "since", "since-name",
    "fail-on-findings", "known-failures", "profile", "summary", "upload-artifacts", "artifact-name",
    "pkcs11-check-version", "python", "cache",
]
DEFAULTS = {
    "worker-config": "", "workers": "", "shard-plan": "", "shard-index": "",
    "shard-attempt-id": "", "shard-resource-id": "", "runtime-equivalence-sha256": "",
    "pin": "1234", "so-pin": "", "slot": "0", "marker": "smoke", "match": "", "fetch-data": "",
    "args": "", "baseline": "", "since": "", "since-name": "", "fail-on-findings": "auto",
    "summary": "folded",
    "upload-artifacts": "true",
    "known-failures": "", "profile": "false",
    "artifact-name": "", "pkcs11-check-version": "latest", "python": "", "cache": "true",
}
OUTPUTS = {
    "exit-code", "result", "report-dir", "passed", "failed", "crashed", "timeout", "xfailed",
    "skipped", "total", "xpassed", "error", "incomplete", "regressions", "vectors",
    "tool-version", "tool-reused", "artifact-name", "artifact-url", "identity", "reference",
    "junit-file", "unknown-failures",
}

_COND_TOKEN_RE = re.compile(r"\(|\)|&&|\|\||==|!=|'[^']*'|\"[^\"]*\"|[A-Za-z0-9_.-]+")


def _tokenize_condition(text):
    tokens, pos = [], 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        match = _COND_TOKEN_RE.match(text, pos)
        assert match, f"cannot tokenize condition near {text[pos:pos + 20]!r}"
        tokens.append(match.group(0))
        pos = match.end()
    assert tokens, "empty `if:` condition"
    return tokens


def _parse_condition(text):
    """Parse a step `if:` condition into nested ("op", [operands]) tuples.

    Covers what action.yml uses: ==, !=, &&, ||, parens, dotted references
    and quoted literals. Anything else fails loudly.
    """
    tokens = _tokenize_condition(text)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def next_token():
        nonlocal pos
        token = tokens[pos]
        pos += 1
        return token

    def parse_or():
        operands = [parse_and()]
        while peek() == "||":
            next_token()
            operands.append(parse_and())
        return ("or", operands) if len(operands) > 1 else operands[0]

    def parse_and():
        operands = [parse_equality()]
        while peek() == "&&":
            next_token()
            operands.append(parse_equality())
        return ("and", operands) if len(operands) > 1 else operands[0]

    def parse_equality():
        left = parse_primary()
        if peek() in ("==", "!="):
            return (next_token(), [left, parse_primary()])
        return left

    def parse_primary():
        token = next_token()
        if token == "(":
            node = parse_or()
            assert next_token() == ")", f"unbalanced parens in {text!r}"
            return node
        if token.startswith(("'", '"')):
            return ("lit", token[1:-1])
        assert re.fullmatch(r"[A-Za-z0-9_.-]+", token), f"bad operand {token!r} in {text!r}"
        return ("ref", token)

    node = parse_or()
    assert pos == len(tokens), f"trailing tokens in {text!r}"
    return node


def _normalize_condition(node):
    """Canonical form of a parsed condition: redundant parens never enter the
    AST, and commutative operands (&&, ||, ==, !=) are flattened and sorted, so
    harmless rewrites compare equal while any semantic change does not."""
    op = node[0]
    if op in ("ref", "lit"):
        return node
    operands = []
    for child in node[1]:
        child = _normalize_condition(child)
        if child[0] == op and op in ("or", "and"):
            operands.extend(child[1])
        else:
            operands.append(child)
    if op in ("or", "and", "==", "!="):
        operands.sort(key=repr)
    return (op, tuple(operands))


def _assert_same_condition(actual, expected):
    want = _normalize_condition(expected)
    got = _normalize_condition(_parse_condition(actual))
    assert got == want, (
        f"`if:` condition changed semantics:\nactual: {actual}\n got: {got!r}\nwant: {want!r}"
    )


def test_inputs_with_defaults():
    assert list(ACTION["inputs"]) == INPUTS
    assert ACTION["inputs"]["module"]["required"] is True
    for name, default in DEFAULTS.items():
        assert ACTION["inputs"][name]["default"] == default, name


def test_fail_on_findings_default_is_auto():
    assert ACTION["inputs"]["fail-on-findings"]["default"] == "auto"


def test_outputs():
    assert set(ACTION["outputs"]) == OUTPUTS
    want = "${{ steps.vfetch.outputs.vectors || steps.vplan.outputs.vectors || 'none' }}"
    assert ACTION["outputs"]["vectors"]["value"] == want


VECTOR_SOURCES = ["wycheproof", "cctv", "acvp", "x509-limbo"]

needs_tool = pytest.mark.skipif(
    importlib.util.find_spec("pkcs11_check") is None,
    reason="pkcs11-check not installed",
)


def test_step_ids_in_order():
    ids = [step.get("id") for step in STEPS if step.get("id")]
    order = ["prepare", "pick-python", "py", "install-plan", "trestore", "install", "tsave",
             "vplan",
             "vrestore-wycheproof", "vrestore-cctv", "vrestore-acvp", "vrestore-x509-limbo",
             "vfetch",
             "vsave-wycheproof", "vsave-cctv", "vsave-acvp", "vsave-x509-limbo",
             "doctor", "test", "profile", "ref", "refdl",
             "baseline", "profile-report", "since", "sincedl", "page", "report", "upload", "policy"]
    assert ids == [i for i in order if i in ids]
    assert {"prepare", "py", "install", "doctor", "test", "report", "upload", "policy"} <= set(ids)


@pytest.mark.parametrize("step", [s for s in STEPS if "run" in s], ids=lambda s: s.get("id", "?"))
def test_run_bodies_take_values_from_env_only(step):
    assert "${{" not in step["run"]
    assert step.get("shell") == "bash"


def test_never_writes_job_env_or_path():
    sources = [ROOT / "action.yml", *sorted((ROOT / "scripts").glob("*"))]
    for path in sources:
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            # A reference ($GITHUB_ENV, ${GITHUB_PATH}, env["GITHUB_ENV"]), not prose.
            assert not re.search(r"(\$\{?|[\"'])GITHUB_(ENV|PATH)\b", text), path.name


def test_setup_python_leaves_caller_alone():
    py = next(s for s in STEPS if s.get("id") == "py")
    assert py["with"]["update-environment"] is False


def test_always_steps():
    by_id = {s.get("id"): s for s in STEPS}
    assert by_id["report"]["if"] == "always()"
    assert by_id["policy"]["if"] == "always()"
    assert by_id["upload"]["if"].startswith("always() && inputs.upload-artifacts == 'true'")
    # The policy reads the evidence itself, so it holds even when the report step crashed.
    policy_env = by_id["policy"]["env"]
    assert policy_env["P11CA_REPORT_DIR"] == "${{ steps.prepare.outputs.report-dir }}"
    assert "P11CA_INCOMPLETE" not in policy_env


def test_vector_cache_wiring():
    by_id = {s.get("id"): s for s in STEPS}
    ids = [step.get("id") for step in STEPS]
    missing = ("==", [("ref", "steps.vplan.outputs.vectors"), ("lit", "missing")])
    _assert_same_condition(by_id["vfetch"]["if"], missing)
    for name in VECTOR_SOURCES:
        restore, save = by_id[f"vrestore-{name}"], by_id[f"vsave-{name}"]
        assert restore["uses"].startswith("actions/cache/restore@")
        assert save["uses"].startswith("actions/cache/save@")
        for step in (restore, save):
            # Stable path: the restore target is the same data dir the run
            # reads (doctor/test get it from the same output), so a cache hit
            # lands exactly where the tool looks; the bare per-source subdir
            # (carrying its own .p11ca-pin record) keeps each source's entry
            # valid independent of the others, with no shared versions.json
            # for restores to clobber.
            assert step["with"]["path"].splitlines() == [
                "${{ steps.vplan.outputs.data-dir }}/" + name,
            ]
            assert step["with"]["key"] == (
                "${{ fromJSON(steps.vplan.outputs.keys)['" + name + "'] }}"
            )
        requested = (
            "==", [("ref", f"steps.vplan.outputs.requested-{name}"), ("lit", "true")],
        )
        _assert_same_condition(restore["if"], ("and", [missing, requested]))
        _assert_same_condition(save["if"], ("and", [
            ("==", [("ref", "steps.vfetch.outputs.vectors"), ("lit", "fetched")]),
            requested,
        ]))
        # Concurrent legs race to save one key; losing that race must not
        # fail the run.
        assert save["continue-on-error"] is True
        # Restores precede the fetch (which reports restored vs fetched from
        # the post-restore tree); saves follow it.
        assert ids.index(f"vrestore-{name}") < ids.index("vfetch") < ids.index(f"vsave-{name}")


def test_action_cache_steps_use_venv_root_output():
    # R2.3: the venv cache path is shell-built from the plan's venv-root
    # (in-process RUNNER_TEMP, container-correct), never ${{ runner.temp }}
    # (a host path that does not exist inside container jobs).
    by_id = {s.get("id"): s for s in STEPS}
    for step_id in ("trestore", "tsave"):
        step = by_id[step_id]
        assert step["with"]["path"] == (
            "${{ steps.install-plan.outputs.venv-root }}/p11ca-venv"
        ), step_id
        assert step["with"]["key"] == (
            "${{ steps.install-plan.outputs.cache-key }}"
        ), step_id
    # uv installs faster than a cache is restored.
    pip = "steps.install-plan.outputs.uv == ''"
    assert by_id["trestore"]["if"] == f"inputs.cache == 'true' && {pip}"
    assert by_id["tsave"]["if"] == (
        f"always() && inputs.cache == 'true' && {pip}"
        " && steps.install.outputs.reused == 'false'"
    )


def test_vfetch_restored_env_wiring():
    # R3.3: the fetch learns per-source restore hits from the matching
    # vrestore cache-hit outputs, so only restored entries pay for
    # verification (present entries skip it).
    by_id = {s.get("id"): s for s in STEPS}
    env = by_id["vfetch"]["env"]
    for name in VECTOR_SOURCES:
        var = "P11CA_RESTORED_" + name.upper().replace("-", "_")
        assert env[var] == "${{ steps.vrestore-" + name + ".outputs.cache-hit }}", var


@needs_tool
def test_vector_cache_pairs_match_manifest_sources():
    # One restore+save pair per known source: when the tool's manifest grows,
    # this fails visibly until action.yml gains the new source's steps.
    names = vectors.known_sources(vectors.load_manifest(vectors.manifest_path()))
    by_id = {step.get("id"): step for step in STEPS}
    restores = sorted(i[len("vrestore-"):] for i in by_id if i.startswith("vrestore-"))
    saves = sorted(i[len("vsave-"):] for i in by_id if i.startswith("vsave-"))
    assert restores == sorted(names), "one restore step per manifest source"
    assert saves == sorted(names), "one save step per manifest source"


def test_doctor_and_test_see_the_vector_dir():
    by_id = {s.get("id"): s for s in STEPS}
    for step_id in ("doctor", "test"):
        assert by_id[step_id]["env"]["P11CA_DATA_DIR"] == "${{ steps.vplan.outputs.data-dir }}"


def test_baseline_step():
    by_id = {s.get("id"): s for s in STEPS}
    step = by_id["baseline"]
    # A baseline at hand (an explicit path, or a found reference already local:
    # a release asset, or a downloaded artifact) and comparable results.
    exit_0_or_1 = ("or", [
        ("==", [("ref", "steps.test.outputs.exit-code"), ("lit", "0")]),
        ("==", [("ref", "steps.test.outputs.exit-code"), ("lit", "1")]),
    ])
    _assert_same_condition(step["if"], ("and", [
        ("or", [
            ("!=", [("ref", "steps.prepare.outputs.baseline"), ("lit", "")]),
            ("and", [
                ("==", [("ref", "steps.ref.outputs.found"), ("lit", "true")]),
                ("or", [
                    ("==", [("ref", "steps.ref.outputs.source"), ("lit", "asset")]),
                    ("==", [("ref", "steps.refdl.outcome"), ("lit", "success")]),
                ]),
            ]),
        ]),
        exit_0_or_1,
    ]))
    assert step["env"]["P11CA_BASELINE"] == (
        "${{ steps.prepare.outputs.baseline || steps.ref.outputs.path }}"
    )
    assert "scripts/baseline.sh" in step["run"]
    for consumer in ("report", "policy"):
        env = by_id[consumer]["env"]
        assert env["P11CA_BASELINE_EXIT"] == "${{ steps.baseline.outputs.exit-code }}"
        assert env["P11CA_BASELINE"] == (
            "${{ steps.baseline.outputs.baseline || steps.prepare.outputs.baseline }}"
        )
        assert env["P11CA_BASELINE_SPEC"] == "${{ steps.prepare.outputs.baseline-spec }}"
        assert env["P11CA_REFERENCE_NOTE"] == "${{ steps.ref.outputs.description }}"
        assert env["P11CA_REFERENCE_DOWNLOAD"] == "${{ steps.refdl.outcome }}"


def test_reference_steps():
    by_id = {s.get("id"): s for s in STEPS}
    ref = by_id["ref"]
    # A keyword baseline was requested, and the run produced comparable results.
    _assert_same_condition(ref["if"], ("and", [
        ("!=", [("ref", "steps.prepare.outputs.baseline-spec"), ("lit", "")]),
        ("or", [
            ("==", [("ref", "steps.test.outputs.exit-code"), ("lit", "0")]),
            ("==", [("ref", "steps.test.outputs.exit-code"), ("lit", "1")]),
        ]),
    ]))
    assert ref["env"]["P11CA_TOKEN"] == "${{ github.token }}"
    assert ref["env"]["P11CA_IDENTITY"] == "${{ steps.prepare.outputs.identity }}"
    assert ref["env"]["P11CA_ARTIFACT_EXACT"] == "${{ inputs.artifact-name }}"
    assert "scripts/reference.py" in ref["run"] and "resolve" in ref["run"]
    dl = by_id["refdl"]
    assert re.fullmatch(r"actions/download-artifact@[0-9a-f]{40}", dl["uses"])
    assert dl["continue-on-error"] is True
    _assert_same_condition(
        dl["if"], ("==", [("ref", "steps.ref.outputs.source"), ("lit", "artifact")])
    )
    assert dl["with"] == {
        "name": "${{ steps.ref.outputs.artifact-name }}",
        "run-id": "${{ steps.ref.outputs.run-id }}",
        "github-token": "${{ github.token }}",
        "repository": "${{ github.repository }}",
        "path": "${{ steps.ref.outputs.path }}",
    }
    # The report for the page is found in the same way, in a folder of its own.
    since, sincedl = by_id["since"], by_id["sincedl"]
    assert since["run"] == ref["run"]
    assert since["env"] == ref["env"] | {
        "P11CA_BASELINE_SPEC": "${{ steps.prepare.outputs.since-spec }}",
        "P11CA_REFERENCE_NAME": "since",
    }
    assert since["if"] == ref["if"].replace("baseline-spec", "since-spec")
    assert sincedl["if"] == dl["if"].replace(".ref.", ".since.")
    assert sincedl["uses"] == dl["uses"] and sincedl["continue-on-error"] is True
    assert sincedl["with"] == {
        key: value.replace(".ref.", ".since.") for key, value in dl["with"].items()
    }
    # The token reaches only the reference lookups and their downloads.
    for step in STEPS:
        if step.get("id") not in ("ref", "refdl", "since", "sincedl"):
            assert "github.token" not in str(step), step.get("id")


def test_the_page_never_fails_the_step():
    page = next(s for s in STEPS if s.get("id") == "page")
    assert page["continue-on-error"] is True
    # A result to show exists only after exit 0 or 1.
    assert "exit-code == '0'" in page["if"] and "exit-code == '1'" in page["if"]
    assert "P11CA_PIN" not in page["env"]


def test_identity_output():
    assert ACTION["outputs"]["identity"]["value"] == "${{ steps.prepare.outputs.identity }}"


def test_action_output_reference_declared():
    # The report step decides the final value: the lookup status (none-*) passed through,
    # or compared / unusable / mismatch once the reference was downloaded and paired.
    assert ACTION["outputs"]["reference"]["value"] == "${{ steps.report.outputs.reference }}"
    by_id = {s.get("id"): s for s in STEPS}
    assert by_id["report"]["env"]["P11CA_REFERENCE_STATUS"] == "${{ steps.ref.outputs.status }}"


def test_junit_file_output_declared():
    # run.sh test writes junit-file (the report-dir path when the tool wrote
    # junit.xml, empty otherwise); the action passes it straight through.
    output = ACTION["outputs"]["junit-file"]
    assert output["value"] == "${{ steps.test.outputs.junit-file }}"
    assert "empty" in output["description"]


COMPARE = yaml.safe_load((ROOT / "compare" / "action.yml").read_text(encoding="utf-8"))


def test_compare_contract():
    assert list(COMPARE["inputs"]) == [
        "baseline", "current", "fail-on-regressions", "pkcs11-check-version",
    ]
    assert COMPARE["inputs"]["fail-on-regressions"]["default"] == "false"
    assert COMPARE["inputs"]["pkcs11-check-version"]["default"] == "latest"
    assert set(COMPARE["outputs"]) == {"regressions", "exit-code"}
    steps = COMPARE["runs"]["steps"]
    for step in steps:
        if "run" in step:
            assert "${{" not in step["run"]
            assert step["shell"] == "bash"
    py = next(s for s in steps if s.get("id") == "py")
    assert py["with"]["update-environment"] is False
    summary = next(s for s in steps if s.get("id") == "summary")
    assert summary["if"] == "always()"
    assert "../scripts/report.py" in summary["run"]
    # R2.3 wiring: install.sh requires P11CA_CACHE_KEY, so the compare action
    # plans the install (cache key, expected version) exactly like the main
    # action; the install step consumes both plan outputs and passes no dead
    # third arg (install.sh ignores it — the venv lives under the plan's
    # venv-root like everywhere else).
    by_id = {s.get("id"): s for s in steps}
    ids = [s.get("id") for s in steps]
    assert ids.index("py") < ids.index("install-plan") < ids.index("install")
    plan = by_id["install-plan"]
    assert plan["shell"] == "bash"
    assert plan["env"]["P11CA_PY"] == "${{ steps.py.outputs.python-path }}"
    assert plan["env"]["P11CA_VERSION"] == "${{ inputs.pkcs11-check-version }}"
    assert "../scripts/plan.sh" in plan["run"]
    assert "pristine.sh" in plan["run"]
    install = by_id["install"]
    assert install["env"]["P11CA_CACHE_KEY"] == (
        "${{ steps.install-plan.outputs.cache-key }}"
    )
    assert install["env"]["P11CA_EXPECTED_VERSION"] == (
        "${{ steps.install-plan.outputs.expected-version }}"
    )
    assert 'install.sh" "$P11CA_PY" "$P11CA_VERSION"' in install["run"]
    assert "$P11CA_WORK_DIR/venv" not in install["run"]


ATTACH = yaml.safe_load((ROOT / "attach" / "action.yml").read_text(encoding="utf-8"))


def test_attach_contract():
    assert list(ATTACH["inputs"]) == ["report-dir", "identity", "tag", "attest"]
    assert ATTACH["inputs"]["tag"]["default"] == ""
    assert ATTACH["inputs"]["attest"]["default"] == "false"
    assert set(ATTACH["outputs"]) == {"asset-url", "zip-path"}
    steps = {s.get("id"): s for s in ATTACH["runs"]["steps"]}
    assert steps["py"]["with"]["update-environment"] is False
    assert steps["attach"]["env"]["P11CA_TOKEN"] == "${{ github.token }}"
    assert "../scripts/attach.py" in steps["attach"]["run"]
    assert "pristine.sh" in steps["attach"]["run"]


@pytest.mark.parametrize("doc", [ACTION, COMPARE, ATTACH], ids=["action", "compare", "attach"])
def test_third_party_actions_pinned_to_sha(doc):
    for step in doc["runs"]["steps"]:
        uses = step.get("uses", "")
        if uses and not uses.startswith("./"):
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", uses), uses


def test_steps_pin_internal_knobs():
    # A job-level env with these names must not redirect or neuter the action.
    by_id = {s.get("id"): s for s in STEPS}
    for step_id in ("doctor", "test"):
        assert by_id[step_id]["env"]["P11CA_DRY_RUN"] == ""
        assert by_id[step_id]["env"]["P11CA_DRY_RUN_ENV"] == ""
    env = by_id["baseline"]["env"]
    assert env["P11CA_CURRENT"] == "${{ steps.prepare.outputs.report-dir }}/results.json"
    assert env["P11CA_OUT"] == "${{ steps.prepare.outputs.report-dir }}/baseline-compare.txt"


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
@pytest.mark.parametrize(
    "action", ["action.yml", "compare/action.yml", "attach/action.yml", "rollup/action.yml"]
)
def test_composite_run_bodies_pass_shellcheck(tmp_path, action):
    doc = yaml.safe_load((ROOT / action).read_text(encoding="utf-8"))
    for index, step in enumerate(doc["runs"]["steps"]):
        if "run" not in step:
            continue
        script = tmp_path / f"step{index}.sh"
        script.write_text("#!/usr/bin/env bash\n" + step["run"], encoding="utf-8")
        proc = subprocess.run(["shellcheck", "-S", "info", str(script)],
                              capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"{action} step {step.get('id', index)}:\n{proc.stdout}"


def test_prepare_hashes_the_matrix_leg():
    # Probed in CI: a composite action reads the caller's matrix ({"leg": "one"}), so the
    # identity follows the leg's values, not its position in the matrix.
    prepare = next(s for s in STEPS if s.get("id") == "prepare")
    assert prepare["env"]["P11CA_LEG"] == "${{ toJSON(matrix) }}"


def test_description_under_125_chars():
    # The Marketplace truncates long descriptions; keep ours short.
    assert len(ACTION["description"]) < 125


def test_prepare_hashes_fetch_data_and_whether_so_pin_is_set():
    prepare = next(s for s in STEPS if s.get("id") == "prepare")
    assert prepare["env"]["P11CA_FETCH_DATA"] == "${{ inputs.fetch-data }}"
    assert prepare["env"]["P11CA_SO_PIN_SET"] == "${{ inputs.so-pin != '' }}"
    assert "P11CA_SO_PIN" not in prepare["env"] and "P11CA_PIN" not in prepare["env"]


def test_prepare_validates_cache():
    prepare = next(s for s in STEPS if s.get("id") == "prepare")
    assert prepare["env"]["P11CA_CACHE"] == "${{ inputs.cache }}"


def test_action_yml_report_gets_phase_outcomes():
    by_id = {s.get("id"): s for s in STEPS}
    report_env = by_id["report"]["env"]
    assert report_env["P11CA_OUTCOME_INSTALL"] == "${{ steps.install.outcome }}"
    assert report_env["P11CA_OUTCOME_VFETCH"] == "${{ steps.vfetch.outcome }}"
    assert report_env["P11CA_OUTCOME_DOCTOR"] == "${{ steps.doctor.outcome }}"
    assert report_env["P11CA_OUTCOME_TEST"] == "${{ steps.test.outcome }}"
    assert report_env["P11CA_WORK_DIR"] == "${{ steps.prepare.outputs.work-dir }}"
    # Each phase tees its combined output to its log; the fetch step's phase is "vectors".
    assert by_id["install"]["env"]["P11CA_LOG"] == (
        "${{ steps.prepare.outputs.work-dir }}/logs/install.log"
    )
    assert by_id["vfetch"]["env"]["P11CA_LOG"] == (
        "${{ steps.prepare.outputs.work-dir }}/logs/vectors.log"
    )
    assert by_id["doctor"]["env"]["P11CA_LOG"] == (
        "${{ steps.prepare.outputs.work-dir }}/logs/doctor.log"
    )
    assert by_id["test"]["env"]["P11CA_LOG"] == (
        "${{ steps.prepare.outputs.work-dir }}/logs/test.log"
    )
    # pristine.sh still wraps the fetch; the tee sits outside it and keeps the exit code.
    fetch_run = by_id["vfetch"]["run"]
    assert "pristine.sh" in fetch_run
    assert "| tee" in fetch_run and "PIPESTATUS" in fetch_run


def test_action_yml_report_gets_call_and_pin_env():
    by_id = {s.get("id"): s for s in STEPS}
    report_env = by_id["report"]["env"]
    assert report_env["P11CA_CALL"] == "${{ steps.prepare.outputs.invocation }}"
    assert report_env["P11CA_ARTIFACT_NAME"] == "${{ inputs.artifact-name }}"
    assert report_env["P11CA_PIN_SET"] == "${{ inputs.pin != '' }}"
    assert report_env["P11CA_JOB_PIN_SET"] == "${{ steps.prepare.outputs.job-pin-set }}"


def test_action_setup_python_conditional():
    assert ACTION["inputs"]["python"]["default"] == ""
    by_id = {s.get("id"): s for s in STEPS}
    ids = [step.get("id") for step in STEPS]
    assert ids.index("pick-python") < ids.index("py")
    picker = by_id["pick-python"]
    assert picker["shell"] == "bash"
    assert picker["env"]["P11CA_PYTHON"] == "${{ inputs.python }}"
    assert "scripts/python.sh" in picker["run"]
    _assert_same_condition(
        by_id["py"]["if"],
        ("==", [("ref", "steps.pick-python.outputs.source"), ("lit", "setup-python")]),
    )
    # The picker outputs an empty python path for source=setup-python, so the
    # || falls through to setup-python's own path; every other source wins.
    assert by_id["install"]["env"]["P11CA_PY"] == (
        "${{ steps.pick-python.outputs.python || steps.py.outputs.python-path }}"
    )


def test_all_p11ca_py_envs_resolve_the_picked_interpreter():
    # When setup-python is skipped (containers, self-hosted, uv fallback),
    # steps.py.outputs.python-path is empty, so every P11CA_PY must prefer the
    # picker's output and only fall through to setup-python's path.
    by_id = {s.get("id"): s for s in STEPS}
    users = {i: s["env"]["P11CA_PY"] for i, s in by_id.items() if "P11CA_PY" in s.get("env", {})}
    assert {"install-plan", "install", "ref", "baseline", "report", "policy"} <= set(users)
    for step_id, value in users.items():
        assert "steps.pick-python.outputs.python" in value, step_id
        assert value == (
            "${{ steps.pick-python.outputs.python || steps.py.outputs.python-path }}"
        ), step_id


def test_action_cache_steps_present_and_gated_by_input():
    assert ACTION["inputs"]["cache"]["default"] == "true"
    by_id = {s.get("id"): s for s in STEPS}
    ids = [step.get("id") for step in STEPS]
    assert ids.index("py") < ids.index("install-plan")
    assert ids.index("install-plan") < ids.index("trestore") < ids.index("install")
    assert ids.index("install") < ids.index("tsave") < ids.index("vplan")
    # The plan computes the key without installing, so the venv path is known
    # even with cache: false (in-job reuse still applies); it always runs.
    plan = by_id["install-plan"]
    assert plan["shell"] == "bash"
    assert plan["env"]["P11CA_PY"] == (
        "${{ steps.pick-python.outputs.python || steps.py.outputs.python-path }}"
    )
    assert plan["env"]["P11CA_VERSION"] == "${{ inputs.pkcs11-check-version }}"
    assert "scripts/plan.sh" in plan["run"]
    assert by_id["install"]["env"]["P11CA_UV"] == "${{ steps.install-plan.outputs.uv }}"
    assert "pristine.sh" in plan["run"]  # the dry-run is network work
    assert "if" not in plan
    restore, save = by_id["trestore"], by_id["tsave"]
    assert restore["uses"].startswith("actions/cache/restore@")
    assert save["uses"].startswith("actions/cache/save@")
    for step in (restore, save):
        assert step["with"]["path"] == (
            "${{ steps.install-plan.outputs.venv-root }}/p11ca-venv")
        assert step["with"]["key"] == "${{ steps.install-plan.outputs.cache-key }}"
    _assert_same_condition(
        restore["if"], ("and", [
            ("==", [("ref", "inputs.cache"), ("lit", "true")]),
            ("==", [("ref", "steps.install-plan.outputs.uv"), ("lit", "")]),
        ]))
    # The save always runs (a failed test phase must not lose the venv), but
    # only when caching is on and the install did not reuse.
    assert save["if"].startswith("always()")
    assert "inputs.cache == 'true'" in save["if"]
    assert "steps.install.outputs.reused == 'false'" in save["if"]
    assert save["continue-on-error"] is True
    install = by_id["install"]
    assert install["env"]["P11CA_CACHE_KEY"] == (
        "${{ steps.install-plan.outputs.cache-key }}"
    )
    assert install["env"]["P11CA_EXPECTED_VERSION"] == (
        "${{ steps.install-plan.outputs.expected-version }}"
    )
    assert "P11CA_WORK_DIR" not in install["env"]
    assert 'install.sh" "$P11CA_PY" "$P11CA_VERSION"' in install["run"]
    assert ACTION["outputs"]["tool-reused"]["value"] == "${{ steps.install.outputs.reused }}"


def test_rollup_contract():
    # R3.7: the action downloads (SHA-pinned download-artifact, one dir per
    # artifact) and the script reads local files; legs/fail-on surface as
    # documented in the README rollup section.
    doc = yaml.safe_load((ROOT / "rollup" / "action.yml").read_text(encoding="utf-8"))
    assert list(doc["inputs"]) == ["pattern", "fail-on"]
    assert doc["inputs"]["pattern"]["default"] == "pkcs11-check-*"
    assert doc["inputs"]["fail-on"]["default"] == "fail"
    assert set(doc["outputs"]) == {"worst", "legs"}
    steps = doc["runs"]["steps"]
    for step in steps:
        if "run" in step:
            assert "${{" not in step["run"]
            assert step["shell"] == "bash"
    by_id = {s.get("id"): s for s in steps}
    assert by_id["py"]["with"]["update-environment"] is False
    dl = by_id["download"]
    assert re.fullmatch(r"actions/download-artifact@[0-9a-f]{40}", dl["uses"])
    assert dl["with"]["pattern"] == "${{ inputs.pattern }}"
    assert dl["with"]["merge-multiple"] is False
    assert dl["with"]["path"] == "${{ steps.prepare.outputs.dir }}"
    assert "P11CA_ROLLUP_DIR" in by_id["rollup"]["env"]
    assert by_id["rollup"]["env"]["P11CA_FAIL_ON"] == "${{ inputs.fail-on }}"
    assert "../scripts/rollup.py" in by_id["rollup"]["run"]
    assert "pristine.sh" in by_id["rollup"]["run"]


def test_parallel_inputs_reach_validation_and_execution():
    steps = {step["id"]: step for step in STEPS if "id" in step}
    assert steps["doctor"]["if"] == "inputs.worker-config == '' && inputs.shard-plan == ''"
    for name in ("worker-config", "workers", "shard-plan", "shard-index", "shard-attempt-id",
                 "shard-resource-id", "runtime-equivalence-sha256"):
        key = "P11CA_" + name.upper().replace("-", "_")
        for step in ("prepare", "test"):
            assert steps[step]["env"][key] == "${{ inputs." + name + " }}"
