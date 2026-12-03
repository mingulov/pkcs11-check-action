"""Finding the same check's report in an earlier trusted run (scripts/reference.py)."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import reference
from reference import GitHubApi, Matcher, parse_spec, target_branch

REPO = "o/r"
IDENT = "build-linux-x64-0123abcd"
PREFIX = f"pkcs11-check-{IDENT}--"


class FakeFetch:
    """Serves canned GitHub API responses by URL path; records every request."""

    def __init__(self, routes: dict[str, tuple[int, object]]):
        self.routes = routes
        self.calls: list[tuple[str, dict[str, str], dict[str, list[str]]]] = []

    def __call__(self, url: str, headers: dict[str, str]):
        parts = urlsplit(url)
        self.calls.append((parts.path, headers, parse_qs(parts.query)))
        status, body = self.routes.get(parts.path, (404, {"message": "Not Found"}))
        return status, {}, json.dumps(body).encode()


def run(run_id: int, event: str = "push", number: int = 1, head_repo: str = REPO) -> dict:
    return {
        "id": run_id,
        "event": event,
        "run_number": number,
        "created_at": "2026-12-01T10:00:00Z",
        "html_url": f"https://github.com/{REPO}/actions/runs/{run_id}",
        "head_repository": {"full_name": head_repo},
    }


def artifacts(*names: str, expired: bool = False) -> dict:
    return {
        "artifacts": [
            {"name": n, "expired": expired, "created_at": f"2026-12-01T10:0{i}:00Z"}
            for i, n in enumerate(names)
        ]
    }


def api_for(routes: dict[str, tuple[int, object]]) -> tuple[GitHubApi, FakeFetch]:
    fake = FakeFetch(routes)
    return GitHubApi("https://api.github.com", "tok", fetch=fake), fake


RUNS = f"/repos/{REPO}/actions/workflows/ci.yml/runs"


def arts_path(run_id: int) -> str:
    return f"/repos/{REPO}/actions/runs/{run_id}/artifacts"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("branch", ("branch", "")),
        ("branch:release/2.x", ("branch", "release/2.x")),
        ("release", ("release", "v*")),
        ("release:engines-*", ("release", "engines-*")),
        ("release:", ("release", "v*")),
        ("base/results.json", ("path", "base/results.json")),
        ("branchy.json", ("path", "branchy.json")),
        ("C:\\x\\results.json", ("path", "C:\\x\\results.json")),
    ],
)
def test_parse_spec(value, expected):
    assert parse_spec(value) == expected


def test_target_branch():
    assert target_branch("pull_request", "main", "", "trunk") == "main"
    assert target_branch("pull_request_target", "dev", "", "trunk") == "dev"
    assert target_branch("push", "", "", "trunk") == "trunk"
    assert target_branch("pull_request", "main", "release/2.x", "trunk") == "release/2.x"


def test_matcher():
    assert Matcher(prefix=PREFIX).matches(PREFIX + "123")
    assert not Matcher(prefix=PREFIX).matches(f"pkcs11-check-{IDENT}0--1")
    assert Matcher(exact="My-Results").matches("My-Results")
    assert not Matcher(exact="My-Results").matches("My-Results-2")


def test_workflow_file_from_ref():
    assert reference.workflow_file("o/r/.github/workflows/ci.yml@refs/heads/x") == "ci.yml"
    assert reference.workflow_file("o/r/.github/workflows/a.yaml@refs/pull/1/merge") == "a.yaml"


def test_branch_reference_picks_newest_trusted_run():
    api, fake = api_for(
        {
            RUNS: (
                200,
                {
                    "workflow_runs": [
                        run(9, number=9),  # the current run
                        run(8, event="pull_request", number=8),
                        run(7, head_repo="fork/r", number=7),  # not this repository
                        run(6, event="schedule", number=6),
                        run(5, number=5),
                    ]
                },
            ),
            arts_path(8): (200, artifacts(PREFIX + "8")),
            arts_path(7): (200, artifacts(PREFIX + "7")),
            arts_path(6): (200, artifacts(PREFIX + "6")),
            arts_path(5): (200, artifacts(PREFIX + "5")),
        }
    )
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
    assert ref is not None
    assert (ref.source, ref.run_id, ref.artifact_name) == ("artifact", 6, PREFIX + "6")
    assert "main" in ref.description and "#6" in ref.description
    query = fake.calls[0][2]
    assert query["branch"] == ["main"] and query["status"] == ["completed"]
    assert fake.calls[0][1]["Authorization"] == "Bearer tok"
    assert not any(path in (arts_path(8), arts_path(7), arts_path(9)) for path, _, _ in fake.calls)


def test_branch_reference_skips_expired_and_unmatched():
    api, _ = api_for(
        {
            RUNS: (200, {"workflow_runs": [run(3, number=3), run(2, number=2), run(1, number=1)]}),
            arts_path(3): (200, artifacts(PREFIX + "3", expired=True)),
            arts_path(2): (200, artifacts("pkcs11-check-other-linux-x64-ffffffff--2")),
            arts_path(1): (200, artifacts(PREFIX + "1a", PREFIX + "1b")),
        }
    )
    ref = reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 99)
    assert ref is not None and (ref.run_id, ref.artifact_name) == (1, PREFIX + "1b")


def test_branch_reference_none():
    api, _ = api_for({RUNS: (200, {"workflow_runs": [run(2)]}), arts_path(2): (200, artifacts())})
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 9)
        is None
    )


def test_branch_reference_looks_at_ten_runs_at_most():
    runs = [run(i, number=i) for i in range(30, 10, -1)]
    routes = {RUNS: (200, {"workflow_runs": runs})}
    routes |= {arts_path(i): (200, artifacts()) for i in range(30, 10, -1)}
    routes[arts_path(11)] = (200, artifacts(PREFIX + "11"))
    api, fake = api_for(routes)
    assert (
        reference.find_branch_reference(api, REPO, "ci.yml", "main", Matcher(prefix=PREFIX), 1)
        is None
    )
    assert sum(1 for path, _, _ in fake.calls if path.endswith("/artifacts")) == 10


def resolve_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    return {
        "P11CA_BASELINE_SPEC": "branch",
        "P11CA_IDENTITY": IDENT,
        "P11CA_ARTIFACT_EXACT": "",
        "P11CA_TOKEN": "tok",
        "P11CA_WORK_DIR": str(tmp_path / "work"),
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_WORKFLOW_REF": f"{REPO}/.github/workflows/ci.yml@refs/pull/4/merge",
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
        "GITHUB_REF_TYPE": "branch",
        "GITHUB_REF_NAME": "4/merge",
        "GITHUB_RUN_ID": "9",
        "GITHUB_API_URL": "https://api.github.com",
        "GITHUB_OUTPUT": str(out),
    } | extra


def outputs_of(env: dict[str, str]) -> dict[str, str]:
    text = Path(env["GITHUB_OUTPUT"]).read_text(encoding="utf-8")
    return dict(line.split("=", 1) for line in text.splitlines() if line)


def test_resolve_writes_outputs_on_hit(tmp_path, capsys):
    env = resolve_env(tmp_path)
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [run(5, number=5)]}),
            arts_path(5): (200, artifacts(PREFIX + "5")),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    out = outputs_of(env)
    assert out["found"] == "true" and out["source"] == "artifact"
    assert out["run-id"] == "5" and out["artifact-name"] == PREFIX + "5"
    assert out["path"] == str(tmp_path / "work" / "reference")
    assert "#5" in out["description"]
    assert "::warning" not in capsys.readouterr().out


def test_resolve_uses_exact_artifact_name(tmp_path):
    env = resolve_env(tmp_path, P11CA_ARTIFACT_EXACT="My-Results", P11CA_IDENTITY="My-Results")
    _, fake = api_for(
        {
            RUNS: (200, {"workflow_runs": [run(5)]}),
            arts_path(5): (200, artifacts("My-Results-old", "My-Results")),
        }
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["artifact-name"] == "My-Results"


def test_resolve_push_uses_default_branch(tmp_path):
    env = resolve_env(tmp_path, GITHUB_EVENT_NAME="push", GITHUB_BASE_REF="")
    _, fake = api_for(
        {f"/repos/{REPO}": (200, {"default_branch": "trunk"}), RUNS: (200, {"workflow_runs": []})}
    )
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    runs_query = next(q for path, _, q in fake.calls if path == RUNS)
    assert runs_query["branch"] == ["trunk"]


def test_resolve_not_found_warns_and_exits_0(tmp_path, capsys):
    env = resolve_env(tmp_path)
    _, fake = api_for({RUNS: (200, {"workflow_runs": []})})
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["found"] == "false"
    stdout = capsys.readouterr().out
    assert "::warning title=pkcs11-check reference::no reference report found" in stdout
    assert "main" in stdout


def test_resolve_403_warns_and_exits_0(tmp_path, capsys):
    env = resolve_env(tmp_path)
    _, fake = api_for({RUNS: (403, {"message": "Resource not accessible by integration"})})
    assert reference.main(["resolve"], env=env, fetch=fake) == 0
    assert outputs_of(env)["found"] == "false"
    assert "token lacks actions: read" in capsys.readouterr().out


def test_resolve_network_error_warns_and_exits_0(tmp_path, capsys):
    env = resolve_env(tmp_path)

    def broken(url, headers):
        raise OSError("connection refused")

    assert reference.main(["resolve"], env=env, fetch=broken) == 0
    assert outputs_of(env)["found"] == "false"
    assert "no reference report found" in capsys.readouterr().out


def test_find_in_run(tmp_path):
    out = tmp_path / "out.txt"
    out.write_text("", encoding="utf-8")
    env = {
        "P11CA_RUN_ID": "5",
        "P11CA_IDENTITY": IDENT,
        "P11CA_TOKEN": "tok",
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_API_URL": "https://api.github.com",
        "GITHUB_OUTPUT": str(out),
    }
    _, fake = api_for({arts_path(5): (200, artifacts("x", PREFIX + "5"))})
    assert reference.main(["find-in-run"], env=env, fetch=fake) == 0
    assert outputs_of(env)["artifact-name"] == PREFIX + "5"
