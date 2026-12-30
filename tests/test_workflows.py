"""Static contract of this repo's own CI workflows (not shipped to users)."""

from __future__ import annotations

import fnmatch
import re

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


@pytest.mark.parametrize("name", ["ci.yml", "provider-matrix.yml", "behavior-profile.yml"])
def test_workflows_cancel_superseded_runs(name):
    concurrency = _load(name)["concurrency"]
    assert "github.workflow" in concurrency["group"]
    assert "github.ref" in concurrency["group"]
    assert concurrency["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"


def test_a_job_that_builds_a_moving_branch_leaves_nothing_for_other_jobs():
    doc = _load("behavior-profile.yml")
    assert doc["permissions"] == {"contents": "read"}
    steps = doc["jobs"]["softhsm2"]["steps"]
    assert steps[0]["with"]["persist-credentials"] is False
    calls = [step["with"] for step in steps if step.get("uses") == "./"]
    assert [call["cache"] for call in calls] == [False, False]
    assert re.fullmatch("[0-9a-f]{40}", doc["env"]["RELEASE_COMMIT"])


def test_jobs_with_a_cache_have_no_secrets_and_no_write_rights():
    """behavior-profile.yml runs code that is not pinned, and that code can write a cache."""
    for path in sorted(WORKFLOWS.glob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert "secrets." not in path.read_text(encoding="utf-8"), path.name
        for name, job in doc["jobs"].items():
            rights = job.get("permissions", doc.get("permissions"))
            assert isinstance(rights, dict), f"{path.name}: {name}"
            if "write" in rights.values():
                uses = [str(step.get("uses", "")) for step in job.get("steps", [])]
                assert not [one for one in uses if one.startswith("./") or "cache" in one], name


def test_ci_runs_weekly():
    assert _load("ci.yml")["on"]["schedule"]


_SOFTHSM_INSTALL_RE = re.compile(r"\bapt-get\s+install\b[^|&;\n]*\bsofthsm2\b")


def _all_run_bodies(doc):
    if "jobs" in doc:
        steps = [
            step
            for job in doc["jobs"].values()
            for step in (job.get("steps") or [])
        ]
    else:
        steps = doc["runs"]["steps"]
    return [step.get("run", "") for step in steps if isinstance(step, dict)]


def test_softhsm_installed_once():
    helper = yaml.safe_load(
        (ROOT / ".github" / "actions" / "softhsm-token" / "action.yml").read_text(
            encoding="utf-8"
        )
    )
    assert any(_SOFTHSM_INSTALL_RE.search(body) for body in _all_run_bodies(helper))
    installers = [
        f"{job_id}/{step.get('name')}"
        for job_id, job in _load("ci.yml")["jobs"].items()
        # Container legs cannot use the apt+sudo helper (fedora/almalinux have
        # no apt; containers run as root without sudo): they install per-distro.
        if job_id != "containers"
        for step in (job.get("steps") or [])
        if _SOFTHSM_INSTALL_RE.search(step.get("run", ""))
    ]
    assert installers == []


def test_tool_canary_targets_upstream_main():
    doc = _load("tool-canary.yml")
    assert doc["on"]["schedule"] and "workflow_dispatch" in doc["on"]
    assert doc["permissions"] == {"contents": "read"}
    steps = [s for job in doc["jobs"].values() for s in (job.get("steps") or [])]
    upstream = [s for s in steps if s.get("with", {}).get("repository") == "mingulov/pkcs11-check"]
    assert upstream and all(s["with"].get("persist-credentials") is False for s in upstream)
    calls = [s for s in steps if s.get("uses") == "./"]
    versions = {s["id"]: s["with"]["pkcs11-check-version"] for s in calls}
    assert {"first", "second", "parallel"} <= versions.keys()
    assert all(v == "${{ steps.build.outputs.version }}" for v in versions.values())
    assert {"action.yml", "scripts/**"} <= set(doc["on"]["pull_request"]["paths"])
    e2e = doc["jobs"]["e2e"]
    assert "PIP_FIND_LINKS" in e2e["env"]


def test_ci_exercises_reference_lookup():
    job = _load("ci.yml")["jobs"]["reference"]
    assert job["permissions"] == {"contents": "read", "actions": "read"}
    runs = " ".join(s.get("run", "") for s in job["steps"])
    assert "scripts/reference.py find-in-run" in runs
    calls = [s for s in job["steps"] if s.get("uses") == "./"]
    assert any(s["with"].get("baseline") == "branch" for s in calls)


def test_issue_templates():
    folder = ROOT / ".github" / "ISSUE_TEMPLATE"
    bug = yaml.safe_load((folder / "bug.yml").read_text(encoding="utf-8"))
    ids = {item.get("id") for item in bug["body"] if isinstance(item, dict)}
    assert {"action-ref", "tool-version", "provider", "runner", "doctor", "report"} <= ids
    config = yaml.safe_load((folder / "config.yml").read_text(encoding="utf-8"))
    urls = [link["url"] for link in config["contact_links"]]
    assert "https://github.com/mingulov/pkcs11-check/issues" in urls


def test_ci_tests_a_network_hsm_in_a_service_container():
    job = _load("ci.yml")["jobs"]["network-hsm"]
    image = job["services"]["nethsm"]["image"]
    assert re.fullmatch(r"nitrokey/nethsm:[\w.-]+@sha256:[0-9a-f]{64}", image)
    runs = " ".join(s.get("run", "") for s in job["steps"])
    assert "sha256sum -c" in runs and "/provision" in runs
    call = next(s for s in job["steps"] if s.get("uses") == "./")
    assert call["env"]["P11NETHSM_CONFIG_FILE"].endswith("p11nethsm.conf")


_COMPARISON_RE = re.compile(
    r"\s*(?P<lhs>[A-Za-z0-9_.-]+)\s*(?P<op>==|!=)\s*(?P<rhs>'[^']*'|\"[^\"]*\")\s*"
)


def _assert_comparison(cond, lhs, op, rhs):
    match = _COMPARISON_RE.fullmatch(cond)
    assert match, f"not a simple comparison: {cond!r}"
    assert (match.group("lhs"), match.group("op"), match.group("rhs")[1:-1]) == (
        lhs, op, rhs,
    )


def test_matrix_windows_leg_exercises_vectors_baseline_and_compare():
    doc = _load("provider-matrix.yml")
    legs = {
        leg["provider"]: leg for leg in doc["jobs"]["provider"]["strategy"]["matrix"]["include"]
    }
    assert legs["softhsm2-windows"]["fetch-data"] == "cctv"
    steps = doc["jobs"]["provider"]["steps"]
    check = next(s for s in steps if s.get("id") == "check")
    assert check["with"]["fetch-data"] == "${{ matrix.fetch-data }}"
    again = next(s for s in steps if s.get("id") == "again")
    _assert_comparison(again["if"], "runner.os", "==", "Windows")
    assert again["with"]["baseline"] == "${{ steps.check.outputs.report-dir }}"
    parity = next(s for s in steps if s.get("id") == "parity")
    assert parity["uses"] == "./compare"
    _assert_comparison(parity["if"], "runner.os", "==", "Windows")


def _is_own_branch_baseline(value):
    # `branch:` plus head_ref-or-ref_name: the previous trusted run of this branch.
    if not isinstance(value, str) or not value.startswith("branch:") or "||" not in value:
        return False
    head, ref = value.find("github.head_ref"), value.find("github.ref_name")
    return head != -1 and ref != -1 and head < ref


def test_ci_reference_job_can_find_a_real_reference():
    # `branch:<this branch>` finds the previous trusted (push/dispatch) run of the same branch,
    # so the found -> download -> compare path runs on real runners, not only "no reference".
    job = _load("ci.yml")["jobs"]["reference"]
    calls = [s for s in job["steps"] if s.get("uses") == "./"]
    own = [s for s in calls if _is_own_branch_baseline(s["with"].get("baseline"))]
    assert len(own) == 1 and own[0]["with"].get("upload-artifacts", "true") != "false"


def test_no_leaks_scans_reports_for_canary_pin():
    job = _load("ci.yml")["jobs"]["no-leaks"]
    canary = "p11ca-canary-4711"
    job_env = job.get("env") or {}
    with_vals = [str(v) for s in job["steps"] for v in (s.get("with") or {}).values()]
    assert canary in job_env.values() or canary in " ".join(with_vals)
    # Token init and both invocations authenticate with the canary PIN.
    pins = [
        s.get("with", {}).get("pin")
        for s in job["steps"]
        if s.get("uses") in ("./", "./.github/actions/softhsm-token")
    ]
    assert len(pins) == 3
    key = next((k for k, v in job_env.items() if v == canary), None)
    assert all(p == canary or (key and p == f"${{{{ env.{key} }}}}") for p in pins)
    # Some run body greps both calls' report dirs (passed in through env) for it.
    scans = [
        s for s in job["steps"] if "grep" in s.get("run", "") and canary in s.get("run", "")
    ]
    assert len(scans) == 1
    env = scans[0].get("env") or {}
    assert "${{ steps.a.outputs.report-dir }}" in env.values()
    assert "${{ steps.b.outputs.report-dir }}" in env.values()
    assert "::error::PIN found in report files" in scans[0]["run"]
    assert "exit 1" in scans[0]["run"]


def test_scheduled_reference_must_compare():
    # A scheduled run follows a push run of the same code, so the own-branch call must have
    # compared: a miss means the report identity drifted.
    job = _load("ci.yml")["jobs"]["reference"]
    step = next(s for s in job["steps"] if "OWN_REG" in (s.get("env") or {}))
    assert "${{ github.event_name }}" in step["env"].values()
    assert "schedule" in step["run"] and "OWN_REG" in step["run"]


def test_reference_output_compared_on_schedule_and_dispatch():
    # On schedule and on main-branch workflow_dispatch the own-branch call must resolve
    # its reference to a comparison, not merely to a non-gating result. A first dispatch
    # on a branch cannot have priors (push never triggers there; PR runs are untrusted),
    # so none-first-run is correct off-main and the assert skips there. Schedule always
    # runs on the default branch, so it asserts unconditionally.
    job = _load("ci.yml")["jobs"]["reference"]
    step = next(s for s in job["steps"] if "OWN_REF" in (s.get("env") or {}))
    assert step["env"]["OWN_REF"] == "${{ steps.own.outputs.reference }}"
    assert "schedule" in step["run"] and "workflow_dispatch" in step["run"]
    assert "OWN_REF" in step["run"] and "compared" in step["run"]
    assert step["env"]["OWN_REF_NAME"] == "${{ github.ref_name }}"
    assert re.search(r'\[ "\$OWN_REF_NAME" != main \]', step["run"])


def test_reference_find_step_retries():
    # Same-run artifact listing lags the upload: the find step tolerates a missing
    # artifact for about a minute before failing the step.
    job = _load("ci.yml")["jobs"]["reference"]
    step = next(
        s for s in job["steps"] if s.get("name") == "Find it by identity through the API"
    )
    run = step["run"]
    assert re.search(r"\b(for|while|until)\b", run), run
    assert "sleep" in run
    assert "reference.py find-in-run" in run


def test_reference_download_step_retries():
    # Same-run artifact download races the upload (the listing can name an
    # artifact whose blob is not downloadable yet): the download step retries
    # with the gh CLI instead of a single-shot download-artifact call.
    job = _load("ci.yml")["jobs"]["reference"]
    step = next(
        s for s in job["steps"] if s.get("name") == "Download it by the name the API returned"
    )
    run = step.get("run", "")
    assert re.search(r"^\s*for\s", run, re.M), run
    assert "sleep" in run
    assert "gh run download" in run
    # gh extracts a single artifact directly into -D (no name subdir), so the
    # step must download straight into DEST: any mv/subdir reshaping breaks
    # the found/results.json layout the compare step needs.
    assert '-D "$DEST"' in run
    assert "mv " not in run


def _pr_job_count(doc: dict) -> int:
    """Jobs (matrix legs expanded) that run on pull_request."""
    count = 0
    for job in doc["jobs"].values():
        cond = str(job.get("if", ""))
        if "pull_request" in cond and "!=" in cond:
            continue
        if "== 'schedule'" in cond or '== "schedule"' in cond:
            continue
        legs = 1
        matrix = (job.get("strategy") or {}).get("matrix") or {}
        for values in matrix.values():
            if isinstance(values, list):
                legs *= len(values)
        count += legs
    return count


def test_ci_pr_job_count_at_most_14():
    # RM.1: small jobs merged so a PR waits on about 14 jobs, not 16.
    count = _pr_job_count(_load("ci.yml"))
    assert count <= 14, f"{count} PR jobs"


@pytest.mark.parametrize(
    "job_id,marker",
    [
        ("matrix-names", "pkcs11-check-matrix-names-"),
        ("matrix-names-distinct", "distinct default artifact name per leg"),
        ("vectors-warm", "cctv visible to the run"),
        ("vectors-reuse", "want restored"),
        ("hostile-inputs", "no tests ran"),
        ("no-evidence", "elsewhere.json was written"),
    ],
)
def test_every_old_assertion_present(job_id, marker):
    # Merged jobs keep every assertion the former jobs made: one marker string
    # per former job must still appear in some run body.
    doc = _load("ci.yml")
    runs = " ".join(
        s.get("run", "") for job in doc["jobs"].values() for s in (job.get("steps") or [])
    )
    assert marker in runs, f"assertion from {job_id} lost: {marker!r}"


@pytest.mark.parametrize(
    "job_id,step",
    [
        ("usage-errors", "Init a second token with the default PIN"),
        ("usage-errors", "Run with the JSON report sent elsewhere (must fail)"),
        ("vectors", "Empty the default data dir"),
        ("vectors", "Call with the emptied data dir"),
    ],
)
def test_merged_second_halves_always_run(job_id, step):
    # Merged jobs keep half-independence: second-half setup/run steps run
    # even if the first half failed, so the second assert reports its own
    # verdict instead of failing on skipped prerequisites.
    steps = _load("ci.yml")["jobs"][job_id]["steps"]
    found = next(s for s in steps if s.get("name") == step)
    assert found.get("if") == "always()"


def test_matrix_names_two_legs_one_call_each():
    # The cross-leg assertion needs two legs with identical inputs and one
    # default-named call each: with n=1 on both legs, the names can only
    # differ through the per-leg id (P11CA_UNIQUE / P11CA_LEG). Two calls in
    # one job would differ through $n alone and prove nothing about legs.
    job = _load("ci.yml")["jobs"]["matrix-names"]
    assert job["strategy"]["matrix"]["leg"] == ["one", "two"]
    calls = [s for s in job["steps"] if s.get("uses") == "./"]
    assert len(calls) == 1
    assert "artifact-name" not in (calls[0].get("with") or {})


def test_matrix_names_assert_retries_listing():
    # Wait for both producers before polling the artifact API.
    # Same-run listing can still lag completed uploads. Keep the bounded retry.
    job = _load("ci.yml")["jobs"]["reference"]
    assert job["needs"] == "matrix-names"
    step = next(
        s
        for s in job["steps"]
        if s.get("name") == "Assert the default names are distinct across legs"
    )
    run = step["run"]
    assert re.search(r"\b(for|while|until)\b", run), run
    assert "sleep 30" in run
    assert re.search(r"seq 1 20", run), run
    assert "exit 0" in run  # early exit once both names are visible
    assert "gh api" in run and "artifacts" in run
    assert '"$distinct" -ge 2' in run  # waits for two distinct names, not one


def test_vectors_reuse_empties_default_dir():
    # The reuse half must empty the DEFAULT data dir in place and must not
    # repoint PKCS11_CHECK_DATA_DIR: actions/cache versions the entry by path,
    # so a fresh dir would miss and re-download (vectors=fetched) instead of
    # restoring on the same key+path (vectors=restored).
    steps = _load("ci.yml")["jobs"]["vectors"]["steps"]
    for step in steps:
        assert "PKCS11_CHECK_DATA_DIR" not in str(step), (
            f"vectors must not repoint the data dir: {step.get('name')}"
        )
    emptiers = [
        s
        for s in steps
        if "rm -rf" in (s.get("run") or "")
        and ".local/share/pkcs11-check/data" in (s.get("run") or "")
    ]
    assert len(emptiers) == 1, "vectors must empty the default data dir once"
    assert emptiers[0].get("if") == "always()"
    reuse = next(s for s in steps if s.get("id") == "reuse")
    assert reuse.get("if") == "always()"
    assert steps.index(emptiers[0]) < steps.index(reuse)
    runs = " ".join(s.get("run", "") for s in steps)
    assert "want restored" in runs


def test_context_probe_only_on_workflow_dispatch():
    # The context probe is a diagnostic: it runs only on manual dispatches.
    steps = [
        s
        for job in _load("ci.yml")["jobs"].values()
        for s in (job.get("steps") or [])
        if s.get("uses") == "./.github/actions/context-probe"
    ]
    assert len(steps) == 1
    assert steps[0].get("if") == "github.event_name == 'workflow_dispatch'"


@pytest.mark.parametrize("name", ["ci.yml", "provider-matrix.yml", "tool-canary.yml"])
def test_single_weekly_cron(name):
    # RM.2: CI, the provider matrix and the tool canary share one weekly window.
    schedules = _load(name)["on"].get("schedule") or []
    assert [entry["cron"] for entry in schedules] == ["17 5 * * 2"]


def test_provider_jobs_use_packages_and_run_on_pull_requests():
    job = _load("provider-matrix.yml")["jobs"]["provider"]
    legs = {leg["provider"]: leg for leg in job["strategy"]["matrix"]["include"]}
    assert legs["kryoptic-rpm"]["container"] == "fedora:45"
    assert job["container"] == "${{ matrix.container }}"
    steps = job["steps"]
    assert all("pull_request" not in step.get("if", "") for step in steps)
    check = next(s for s in steps if s.get("id") == "check")
    assert check["uses"] == "./" and "if" not in check
    evidence = next(s for s in steps if s.get("name") == "Assert evidence was produced")
    assert "if" not in evidence
    assert evidence["env"]["PASSED"] == "${{ steps.check.outputs.passed }}"
    assert evidence["env"]["INCOMPLETE"] == "${{ steps.check.outputs.incomplete }}"
    for provider in legs:
        assert any(s.get("if") == f"matrix.provider == '{provider}'" for s in steps)
    for workflow in ("ci.yml", "provider-matrix.yml"):
        for body in _all_run_bodies(_load(workflow)):
            assert not re.search(r"(?m)^\s*(?:cargo build|git clone|make |cmake )", body)
    assert not any(step.get("with", {}).get("repository") for step in steps)


def test_scheduled_failure_reports_to_issue():
    # A failing scheduled run opens or updates one tracking issue: stable
    # title, run URL in the body, no logs. Least privilege: issues: write
    # only in the reusable workflow's reporting job.
    doc = _load("scheduled-failure.yml")
    assert set(doc["on"]) == {"workflow_call"}
    inputs = doc["on"]["workflow_call"]["inputs"]
    assert inputs["run-url"]["required"] is True
    assert inputs["workflow-name"]["required"] is True
    assert set(doc["jobs"]) == {"report"}
    job = doc["jobs"]["report"]
    assert job["permissions"] == {"issues": "write"}
    assert "issues" not in (doc.get("permissions") or {})
    # One shared window fires all three reporters at once: serialize them so
    # concurrent runs cannot each miss the issue and create duplicates.
    assert job.get("concurrency") == {
        "group": "scheduled-failure-tracker",
        "cancel-in-progress": False,
    }
    runs = " ".join(s.get("run", "") for s in job["steps"])
    assert runs.count("Scheduled run failing") >= 2  # open path + update path, same title
    assert "gh issue list" in runs
    assert "--search" not in runs  # search index lags; list + jq exact match instead
    assert "gh issue create" in runs and "gh issue comment" in runs
    assert "RUN_URL" in runs  # the body carries the run URL...
    assert "gh run view" not in runs and "--log" not in runs  # ...and no logs
    for name in ("ci.yml", "provider-matrix.yml", "tool-canary.yml", "behavior-profile.yml"):
        caller = _load(name)
        reporters = [
            (job_id, job)
            for job_id, job in caller["jobs"].items()
            if job.get("uses") == "./.github/workflows/scheduled-failure.yml"
        ]
        assert len(reporters) == 1, f"{name}: one scheduled-failure caller"
        job_id, report = reporters[0]
        cond = report.get("if", "")
        assert "== 'schedule'" in cond and "failure()" in cond, f"{name}: {cond}"
        # The provider-matrix rollup is not scheduled drift (Ruling T6-shape):
        # a rollup-only failure stays a visible tooling bug, so the reporter
        # does not wait on it. (No-op for workflows without a rollup job.)
        assert set(report["needs"]) == set(caller["jobs"]) - {job_id} - {"rollup"}, (
            f"{name} needs"
        )
        assert "actions/runs" in report["with"]["run-url"]
        assert "github.run_id" in report["with"]["run-url"]
        assert report["with"]["workflow-name"] == "${{ github.workflow }}"
        assert "issues" not in str(caller.get("permissions") or {})
        # A reusable workflow can only keep or lower the caller's token
        # permissions, so the caller job must grant issues: write for the
        # nested report job's grant to be valid. Least privilege: only this
        # one job per workflow carries it.
        assert report.get("permissions") == {"issues": "write"}, f"{name}: {job_id}"
        for other_id, other in caller["jobs"].items():
            if other_id == job_id:
                continue
            assert "issues" not in (other.get("permissions") or {}), f"{name}: {other_id}"


EXAMPLES = ROOT / "examples"


def _load_example(name: str) -> dict:
    return yaml.safe_load((EXAMPLES / name).read_text(encoding="utf-8"))


def test_provider_upgrade_example_compares_two_reports():
    # R1.8: one job runs version A (artifact-name provider-old) and version B
    # (provider-new), then the compare sub-action diffs the two report dirs.
    doc = _load_example("provider-upgrade.yml")
    assert doc["permissions"] == {"contents": "read"}
    steps = [
        step
        for job in doc["jobs"].values()
        for step in (job.get("steps") or [])
        if isinstance(step, dict)
    ]
    calls = [
        step
        for step in steps
        if step.get("uses") == "mingulov/pkcs11-check-action@v1"
    ]
    assert [call["with"]["artifact-name"] for call in calls] == [
        "provider-old",
        "provider-new",
    ]
    assert {call.get("id") for call in calls} == {"old", "new"}
    (compare,) = [
        step
        for step in steps
        if step.get("uses") == "mingulov/pkcs11-check-action/compare@v1"
    ]
    assert compare["with"]["baseline"] == "${{ steps.old.outputs.report-dir }}"
    assert compare["with"]["current"] == "${{ steps.new.outputs.report-dir }}"
    assert steps.index(calls[1]) < steps.index(compare)


def test_provider_upgrade_uses_distinct_prebuilt_modules():
    steps = _load_example("provider-upgrade.yml")["jobs"]["upgrade"]["steps"]
    modules = [step["with"]["module"] for step in steps if step.get("id") in ("old", "new")]
    assert len(set(modules)) == 2
    assert all(module.startswith("/opt/") for module in modules)


def test_pqc_example_uses_pqc_marker():
    text = (EXAMPLES / "pqc.yml").read_text(encoding="utf-8")
    job = yaml.safe_load(text)["jobs"]["pqc"]
    assert job["runs-on"] == "ubuntu-26.04"
    calls = [
        step
        for step in job["steps"]
        if step.get("uses") == "mingulov/pkcs11-check-action@v1"
    ]
    assert len(calls) == 1
    assert calls[0]["with"]["marker"] == "pqc"
    assert "PKCS#11 3.2" in text  # the provider comment names the mechanism set


def test_readme_profiles_table_lists_smoke_and_pqc():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "## Profiles" in readme
    section = readme.split("## Profiles", 1)[1].split("\n## ", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("|")]
    assert rows[0].startswith("| Profile |")
    names = [row.split("|")[1].strip() for row in rows[2:]]
    assert {"`smoke`", "`pqc`", "`v32`", "`acvp`", "`destructive`"} <= set(names)
    smoke = next(row for row in rows[2:] if row.split("|")[1].strip() == "`smoke`")
    assert "135" in smoke


def test_validate_checks_readme_markers_select_tests():
    # Every marker named in the README Profiles table must select at least one
    # test in the installed tool (pytest collection; list-tests prints nothing
    # under pytest 9, so the check collects directly).
    steps = _load("ci.yml")["jobs"]["validate"]["steps"]
    (step,) = [
        step
        for step in steps
        if "marker" in str(step.get("name", "")).lower()
    ]
    run = step["run"]
    assert "README.md" in run and "Profiles" in run
    assert "collect-only" in run
    assert "${{" not in run


def test_the_fixed_version_is_made_once_and_kept_for_one_tool_version():
    doc = _load_example("compare-with-version.yml")
    steps = doc["jobs"]["check"]["steps"]
    cache = next(s for s in steps if s.get("id") == "old")
    assert "env.OLD" in cache["with"]["key"] and "env.TOOL" in cache["with"]["key"]
    versions = {(s.get("with") or {}).get("pkcs11-check-version") for s in steps} - {None}
    assert versions == {doc["env"]["TOOL"]}
    first = steps.index(cache) + 1
    keep = next(i for i, s in enumerate(steps) if s.get("name") == "Keep its report")
    assert all("cache-hit != 'true'" in s["if"] for s in steps[first : keep + 1])
    assert not any("if" in s for s in steps[keep + 1 :])
    last = steps[-1]["with"]
    assert last["since"] == cache["with"]["path"] and last["since-name"] == "${{ env.OLD }}"


def test_examples_have_no_pin_fallback():
    bad = sorted(
        p.name for p in EXAMPLES.glob("*.yml") if "|| '1234'" in p.read_text(encoding="utf-8")
    )
    assert bad == []


def test_examples_pin_the_version_of_the_quick_start():
    # An example takes the default or pins the version that the README pins, so a new
    # tool release needs one change and no example stays behind.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    quick_start = readme.split("## Quick start", 1)[1].split("\n## ", 1)[0]
    pinned = re.search(r'pkcs11-check-version: "([^"]+)"', quick_start).group(1)
    bad: dict[str, list[str]] = {}
    for path in sorted(EXAMPLES.glob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        for job in (doc.get("jobs") or {}).values():
            for step in (job.get("steps") or []):
                version = (step.get("with") or {}).get("pkcs11-check-version")
                if version is not None and str(version) != pinned:
                    bad.setdefault(path.name, []).append(str(version))
    assert bad == {}


def test_readme_has_no_hardware_marker_advice():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "`hardware` marker" not in readme
    assert "--p11-destructive" not in readme


def test_readme_has_no_list_tests_dash_m():
    # list-tests -m is --module (a path), not a marker selector; the marker
    # listing command does not exist in tool 0.3.2, so docs must not cite it.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "list-tests -m" not in readme


@pytest.mark.parametrize(
    "name,job_id,timeout,group",
    [
        ("self-hosted-hsm.yml", "hsm", 60, "hsm-${{ github.repository }}"),
        ("network-hsm.yml", "nethsm", 30, "nethsm-${{ github.repository }}"),
    ],
)
def test_hsm_examples_bound_time_and_concurrency(name, job_id, timeout, group):
    # R2.5: a composite action cannot time out its own steps, so each HSM
    # example bounds the job (timeout-minutes), serializes on the shared HSM
    # (concurrency, running run never cancelled), and passes a per-test --timeout.
    text = (EXAMPLES / name).read_text(encoding="utf-8")
    assert "so-pin" not in text
    # The tool's term is "per-test timeout" (tool --help), not "per-unit".
    assert "per-unit timeout" not in text
    # Honest concurrency semantics: at most one run waits per group.
    assert "replaces the waiting one" in text
    assert "wait their turn" not in text
    job = yaml.safe_load(text)["jobs"][job_id]
    assert job["timeout-minutes"] == timeout
    assert job["concurrency"] == {"group": group, "cancel-in-progress": False}
    assert job["environment"] == "hsm"
    calls = [
        step
        for step in job["steps"]
        if str(step.get("uses", "")).startswith("mingulov/pkcs11-check-action@")
    ]
    assert calls
    assert any(
        re.search(r"--timeout \d+", str(call.get("with", {}).get("args", "")))
        for call in calls
    )


def test_hsm_time_limits_note():
    # R2.5: the note states all three bounds: the job timeout, the per-test
    # timeout, and the per-HSM concurrency group.
    text = (ROOT / "docs" / "hsm.md").read_text(encoding="utf-8")
    assert "**Time limits:**" in text
    note = text.split("**Time limits:**", 1)[1].split("\n## ", 1)[0]
    assert "composite action cannot time out" in note
    assert "`timeout-minutes`" in note
    assert "`--timeout`" in note and "per-test" in note
    assert "`concurrency`" in note and "`cancel-in-progress`" in note
    # Honest concurrency semantics: GitHub keeps at most one pending run per
    # group; a newer run replaces the waiting one rather than queuing behind it.
    assert "replaces the waiting one" in note
    assert "wait their turn" not in note


def test_multi_os_example_pins_helper_by_sha():
    text = (EXAMPLES / "multi-os.yml").read_text(encoding="utf-8")
    urls = re.findall(r"https://raw\.githubusercontent\.com/\S+", text)
    assert urls
    for url in urls:
        assert re.search(r"/[0-9a-f]{40}/", url), url


def test_readme_quick_start_has_permissions():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    quick_start = readme.split("## Quick start", 1)[1].split("## ", 1)[0]
    assert "actions: read" in quick_start


def test_readme_quick_start_has_push_trigger():
    # baseline: branch needs trusted runs on the target branch; pull-request
    # runs alone never produce a reference, so the Quick start must also run
    # on push to main or nothing would ever gate.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    quick_start = readme.split("## Quick start", 1)[1].split("## ", 1)[0]
    assert "push:" in quick_start and "branches:" in quick_start


def test_user_facing_docs_claim_no_lost_coverage():
    # "Lost coverage" is no name that the tool or the action uses, so the texts for
    # users say what happened instead: a test that passed before is skipped now.
    files = [
        ROOT / "README.md",
        ROOT / "action.yml",
        ROOT / "attach" / "action.yml",
        ROOT / "compare" / "action.yml",
        ROOT / "rollup" / "action.yml",
        *sorted(EXAMPLES.glob("*.yml")),
        *sorted((ROOT / "docs").glob("*.md")),
    ]
    bad = sorted(
        str(p.relative_to(ROOT)) for p in files if "lost coverage" in p.read_text(encoding="utf-8")
    )
    assert bad == []


def test_security_and_contributing_exist():
    for name in ("SECURITY.md", "CONTRIBUTING.md"):
        assert (ROOT / name).read_text(encoding="utf-8").strip()


def test_changelog_single_unreleased_section():
    lines = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    headings = [
        line
        for line in lines
        if line.startswith("## ")
        and (line.strip() == "## Unreleased" or "(unreleased)" in line)
    ]
    assert len(headings) == 1


def test_release_evidence_example_least_privilege():
    doc = yaml.safe_load((ROOT / "examples" / "release-evidence.yml").read_text(encoding="utf-8"))
    top = doc.get("permissions") or {}
    jobs = doc["jobs"]

    def effective(job: dict) -> dict:
        perms = job.get("permissions", top)
        return perms if isinstance(perms, dict) else {}

    assert effective(jobs["check"]).get("contents") != "write"
    checkout = next(
        s for s in jobs["check"]["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")
    )
    assert checkout["with"].get("persist-credentials") is False
    assert jobs["evidence"]["needs"] == "check"
    assert effective(jobs["evidence"]).get("contents") == "write"
    runs = " ".join(s.get("run", "") for s in jobs["evidence"]["steps"])
    assert "--draft" in runs and "--prerelease" in runs
    assert "${{" not in runs
    evidence_steps = jobs["evidence"]["steps"]
    assert not any(
        str(s.get("uses", "")).startswith("actions/checkout@") for s in evidence_steps
    )
    for step in evidence_steps:
        if "gh " in step.get("run", ""):
            assert step.get("env", {}).get("GH_REPO") == "${{ github.repository }}", (
                "gh steps in a job without checkout need GH_REPO (gh cannot "
                "find the repo outside a git checkout)"
            )


def test_release_evidence_example_attests():
    # R3.5: the example demonstrates the required caller shape — attest: true plus
    # the two write permissions the attest step needs (composite actions cannot
    # grant them, so the calling job must).
    doc = yaml.safe_load((ROOT / "examples" / "release-evidence.yml").read_text(encoding="utf-8"))
    job = doc["jobs"]["evidence"]
    assert job["permissions"]["id-token"] == "write"
    assert job["permissions"]["attestations"] == "write"
    # The consumer (check) job reads attestations so `baseline: release`
    # verifies against private repos too (harmless for public ones).
    assert doc["jobs"]["check"]["permissions"]["attestations"] == "read"
    (attach,) = [
        s
        for s in job["steps"]
        if str(s.get("uses", "")).endswith("/attach@v1")
    ]
    assert attach["with"]["attest"] is True


def test_compare_over_time_example_reads_attestations():
    # Final-review fix (I1): the weekly run consumes `baseline: release`, so
    # the consumer needs `attestations: read` (private repos; harmless for
    # public ones) — without it, verifications report unverified.
    doc = _load_example("compare-over-time.yml")
    top = doc.get("permissions") or {}
    job = doc["jobs"]["check"]
    perms = job.get("permissions", top)
    assert perms.get("attestations") == "read"


def test_dependabot_groups_configured():
    # RM.7: weekly triage stays under 30 minutes because each ecosystem arrives
    # as one combined Dependabot PR, and CONTRIBUTING documents the routine
    # (weekly tracking-issue + Dependabot, monthly minor release, per-tool-
    # release canary) that relies on it.
    doc = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    assert doc["updates"], "dependabot must track at least one ecosystem"
    for entry in doc["updates"]:
        ecosystem = entry["package-ecosystem"]
        groups = entry.get("groups") or {}
        assert len(groups) == 1, f"{ecosystem}: one combined PR, so exactly one group"
        patterns = next(iter(groups.values())).get("patterns")
        assert patterns == ["*"], f"{ecosystem}: the group must catch every update"
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "## Maintenance routine" in contributing
    section = contributing.split("## Maintenance routine", 1)[1]
    assert "Tuesday" in section
    assert '"Scheduled run failing"' in section  # exact tracking-issue title
    assert "Dependabot" in section
    assert "v1.x.y" in section and "v1" in section
    assert "draft" in section  # draft-first attach; published releases are immutable
    assert "canary" in section and "MIN_TOOL_VERSION" in section


def test_ci_has_container_legs():
    # R2.6: the action runs in container: jobs (setup-python cannot run there,
    # so pick-python must fall to system 3.12+ or uv) and on a bare-runner
    # shape (empty tool cache, explicit python input). Both are schedule and
    # workflow_dispatch only: 4 new PR legs would break the at-most-14 PR cap.
    doc = _load("ci.yml")
    gated = "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"

    job = doc["jobs"]["containers"]
    assert job["runs-on"] == "ubuntu-26.04"
    assert job["if"] == gated
    assert job["strategy"]["fail-fast"] is False
    assert job["container"]["image"] == "${{ matrix.image }}"
    legs = job["strategy"]["matrix"]["include"]
    assert {leg["distro"]: leg["image"] for leg in legs} == {
        "fedora": "fedora:45",
        "debian": "debian:12",
        "almalinux": "almalinux:9",
        "alpine": "alpine:3.25",
    }
    # Per-distro install: SoftHSM+python3 always, curl only when missing
    # (EL/fedora minimal images ship curl-minimal, which conflicts with curl).
    install = next(s for s in job["steps"] if "Install SoftHSM" in (s.get("name") or ""))
    assert "apt-get install -y softhsm2 python3" in install["run"]
    assert "dnf install -y softhsm python3" in install["run"]
    assert "command -v curl >/dev/null ||" in install["run"]
    assert "python3 curl" not in install["run"]
    # One smoke action call: the default marker is smoke, so no override; the
    # module is the one the token step located on that distro.
    calls = [s for s in job["steps"] if s.get("uses") == "./"]
    assert len(calls) == 1
    assert "marker" not in (calls[0].get("with") or {})
    assert calls[0]["with"]["module"] == "${{ env.MODULE_UNDER_TEST }}"
    runs = " ".join(s.get("run", "") for s in job["steps"])
    assert "softhsm2-util --init-token" in runs
    (check,) = [s for s in job["steps"] if (s.get("name") or "").startswith("Assert ")]
    assert check.get("if") == "always()"
    # The strict value: a pass|findings weakening must fail the test.
    assert 'test "$RESULT" = pass' in check["run"]
    assert check["env"]["RESULT"] == "${{ steps.run.outputs.result }}"
    # pick-python.source is an internal step output; the assert rules out
    # setup-python through the venv's base interpreter instead.
    assert "pyvenv.cfg" in check["run"]
    assert "RUNNER_TOOL_CACHE" in check["run"]
    assert 'case "$home" in' in check["run"]
    assert '"$cache"/*' in check["run"]

    bare = doc["jobs"]["no-toolcache"]
    assert bare["name"] == "Explicit python input (self-hosted shape)"
    assert bare["runs-on"] == "ubuntu-26.04"
    assert bare["if"] == gated
    # Ruling no-toolcache-reframe: the runner forces the real
    # RUNNER_TOOL_CACHE, so no override can simulate a bare runner. The leg
    # keeps the explicit-python end-to-end proof instead: no precondition
    # step, no RUNNER_TOOL_CACHE anywhere in the job, and the venv-home
    # check proves the input was honored.
    names = [s.get("name") for s in bare["steps"]]
    assert "Create the empty tool cache (precondition)" not in names
    assert "RUNNER_TOOL_CACHE" not in str(bare)
    job_env = bare.get("env") or {}
    assert "RUNNER_TEMP" not in job_env
    calls = [s for s in bare["steps"] if s.get("uses") == "./"]
    assert len(calls) == 1
    assert calls[0].get("name") == "Run this action with an explicit python"
    assert calls[0]["with"]["python"] == "/usr/bin/python3"
    assert bare["steps"].index(calls[0]) < len(bare["steps"]) - 1
    (bare_check,) = [s for s in bare["steps"] if (s.get("name") or "").startswith("Assert ")]
    assert bare_check.get("name") == "Assert result and the explicit python"
    assert bare_check.get("if") == "always()"
    assert 'test "$RESULT" = pass' in bare_check["run"]
    assert 'test "${TOTAL:-0}" -gt 0' in bare_check["run"]
    assert bare_check["env"]["RESULT"] == "${{ steps.run.outputs.result }}"
    assert 'test "$home" = /usr/bin' in bare_check["run"]


def test_ci_has_tool_floor_job():
    # Task 4 (D3): one leg pins the tool to the oldest supported release and
    # asserts tool-version equals the pin. Schedule+dispatch only: a PR leg
    # would break the at-most-14 PR cap.
    floor = re.search(
        r"^MIN_TOOL_VERSION=(\S+)",
        (ROOT / "scripts" / "install.sh").read_text(encoding="utf-8"),
        re.MULTILINE,
    ).group(1)
    job = _load("ci.yml")["jobs"]["tool-floor"]
    assert job["if"] == (
        "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"
    )
    assert any(
        s.get("uses") == "./.github/actions/softhsm-token" for s in job["steps"]
    )
    (call,) = [s for s in job["steps"] if s.get("uses") == "./"]
    assert call["with"]["pkcs11-check-version"] == floor
    (check,) = [
        s for s in job["steps"] if (s.get("name") or "").startswith("Assert")
    ]
    assert check["env"]["TOOL_VERSION"] == "${{ steps.run.outputs.tool-version }}"
    assert floor in check["run"]


def test_vectors_job_asserts_tool_venv_reuse():
    # R2.3: the reuse call (third in the job) finds the tool venv from the
    # earlier calls and prints `install: reused`; CI pins that through the
    # tool-reused output, set on the same code path as the log line.
    steps = _load("ci.yml")["jobs"]["vectors"]["steps"]
    asserts = [
        s for s in steps
        if "steps.reuse.outputs.tool-reused" in str(s.get("env") or {})
    ]
    assert len(asserts) == 1
    run = asserts[0]["run"]
    assert "install: reused" in run
    assert asserts[0].get("if") == "always()"


def test_provider_matrix_rollup_job():
    # R3.7: a final job rolls the matrix legs' artifacts into one table. It
    # runs whenever the legs ran (even on failure — that is when the table
    # matters), downloads with the rollup sub-action, and matches the
    # matrix-<provider>[-again] artifacts the legs upload.
    job = _load("provider-matrix.yml")["jobs"]["rollup"]
    assert job["needs"] == ["provider"]
    assert job.get("if") == "${{ !cancelled() }}"
    # M3: same-run downloads need no token — contents: read only, for checkout.
    assert job["permissions"] == {"contents": "read"}
    steps = job["steps"]
    assert any(
        str(s.get("uses", "")).startswith("actions/checkout@") for s in steps
    ), "the rollup job checks out the repo for the local ./rollup action"
    (roll,) = [s for s in steps if s.get("uses") == "./rollup"]
    pattern = roll["with"]["pattern"]
    assert fnmatch.fnmatch("matrix-softhsm2-apt", pattern)
    assert fnmatch.fnmatch("matrix-softhsm2-windows-again", pattern)
    assert not fnmatch.fnmatch("pkcs11-check-build-linux-x64--123", pattern)


def test_rollup_mismatch_detector_fails_closed():
    # I3: legs run with fail-on-findings: false, so a failure outside the
    # action step (before it, uploading nothing, or a later assert) stays
    # invisible to the rollup. When the legs failed but the visible rollup
    # is pass, the evidence is incomplete → fail closed.
    job = _load("provider-matrix.yml")["jobs"]["rollup"]
    steps = job["steps"]
    (roll,) = [s for s in steps if s.get("uses") == "./rollup"]
    assert roll.get("id") == "rollup"
    (detector,) = [s for s in steps if "outputs.worst" in str(s.get("if", ""))]
    assert steps.index(detector) > steps.index(roll)
    assert detector["if"] == (
        "${{ needs.provider.result == 'failure' "
        "&& steps.rollup.outputs.worst == 'pass' }}"
    )
    assert "failed outside what the rollup table shows" in detector["run"]
    assert "::error::" in detector["run"]
    assert "exit 1" in detector["run"]
