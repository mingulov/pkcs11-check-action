#!/usr/bin/env python3
"""Find the same check's report in an earlier, trusted run: `baseline: branch` / `release`.

Stdlib only. Talks to the GitHub REST API with the job token. Never fails the caller's job:
when no reference can be found (none exists, it expired, the token lacks `actions: read`,
the API is unreachable) it prints a warning annotation and reports `found=false`.

  reference.py resolve       env: P11CA_BASELINE_SPEC P11CA_IDENTITY P11CA_ARTIFACT_EXACT
                                  P11CA_TOKEN P11CA_WORK_DIR GITHUB_* (see resolve())
  reference.py find-in-run   env: P11CA_RUN_ID P11CA_IDENTITY P11CA_TOKEN GITHUB_* (CI tests)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

# Only these runs may serve as a reference: never pull requests (untrusted code wrote them).
TRUSTED_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})
# A tag's own runs: pushed by someone with write access, or a published release.
TAG_EVENTS = frozenset({"push", "release", "workflow_dispatch"})
MAX_RUNS = 3
MAX_ARTIFACT_PAGES = 5  # artifact-list pages per lookup, across all inspected runs
MAX_LOOKUP_CALLS = 6  # real GETs per lookup; pagination stops once these are spent
RATE_LIMIT_FLOOR = 100  # stop before the next call once Remaining drops below this
# What the comparison reads from a reference archive (R3.6): everything else
# stays packed. Matched by the whole path in the archive.
REFERENCE_KEEP = frozenset(
    {"results.json", "identity.txt", "report.jsonl", "profile/report.jsonl"}
)
MAX_REFERENCE_UNPACKED = 2 << 30  # kept entries larger than 2 GiB unpacked are refused

Fetch = Callable[[str, dict[str, str]], tuple[int, Mapping[str, str], bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None  # surface the redirect; callers decide whether to follow (without the token)


def urllib_fetch(url: str, headers: dict[str, str]) -> tuple[int, Mapping[str, str], bytes]:
    """GET without following redirects, so the token is never forwarded to another host."""
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(request, timeout=30) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read() or b""


class ApiError(Exception):
    def __init__(
        self, status: int, message: str, headers: Mapping[str, str] | None = None
    ):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message
        self.headers = dict(headers or {})


class RateLimited(Exception):
    """The previous response's `X-RateLimit-Remaining` fell below the floor: the
    lookup stops instead of spending the caller's last calls. Never retried."""


class GitHubApi:
    def __init__(self, base_url: str, token: str, fetch: Fetch = urllib_fetch):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.fetch = fetch
        self.calls = 0  # real GETs this lookup spent (memo hits do not count)
        self._memo: dict[str, tuple[Any, dict[str, str]]] = {}
        self._remaining: str | None = None  # previous real response's quota header
        self._artifact_pages = 0  # artifact-list pages spent (global per lookup)

    def headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "pkcs11-check-action",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _check_floor(self) -> None:
        if self._remaining is None:
            return  # first call, or the previous response carried no quota header
        try:
            remaining = int(self._remaining)
        except ValueError:
            return  # unparsable header: proceed; the 403 classify backstops
        if remaining < RATE_LIMIT_FLOOR:
            raise RateLimited(
                f"X-RateLimit-Remaining {remaining} is below the floor "
                f"of {RATE_LIMIT_FLOOR}"
            )

    def build_url(self, path: str, params: Mapping[str, str] | None = None) -> str:
        """The one builder for every API URL: path plus an optional query string."""
        return self.base_url + path + ("?" + urlencode(params) if params else "")

    def can_fetch(self, path: str, params: Mapping[str, str] | None = None) -> bool:
        """True when fetching (path, params) is free (memoized) or budget remains."""
        return self.build_url(path, params) in self._memo or self.calls < MAX_LOOKUP_CALLS

    def get_url(self, url: str) -> tuple[Any, dict[str, str]]:
        """GET a full URL, returning (document, headers). Successful GETs are
        memoized by URL for the life of this instance (one lookup)."""
        if url in self._memo:
            return self._memo[url]
        self._check_floor()
        status, headers, body = self.fetch(url, self.headers())
        self._remaining = _header(headers, "X-RateLimit-Remaining") or None
        self.calls += 1
        try:
            doc = json.loads(body.decode("utf-8")) if body else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            doc = None
        if status != 200:
            message = doc.get("message", "") if isinstance(doc, dict) else ""
            raise ApiError(status, message, headers)
        self._memo[url] = (doc, dict(headers))
        return doc, dict(headers)

    def get_json(self, path: str, params: Mapping[str, str] | None = None) -> Any:
        return self.get_url(self.build_url(path, params))[0]


@dataclass(frozen=True)
class Matcher:
    prefix: str = ""
    exact: str = ""

    def matches(self, name: str) -> bool:
        return (
            name == self.exact if self.exact else bool(self.prefix) and name.startswith(self.prefix)
        )


@dataclass(frozen=True)
class Reference:
    source: str  # "artifact" (download it from run_id) or "asset" (already unpacked)
    run_id: int | None
    artifact_name: str
    asset_url: str
    tag: str
    description: str


def parse_spec(value: str) -> tuple[str, str]:
    """Split a `baseline` or `since` value into (kind, argument). Not a keyword: a path."""
    if value == "branch":
        return "branch", ""
    if value.startswith("branch:"):
        return "branch", value[len("branch:") :]
    if value == "release":
        return "release", ""
    if value.startswith("release:"):
        return "release", value[len("release:") :]
    return "path", value


def target_branch(event_name: str, base_ref: str, explicit: str, default_branch: str) -> str:
    if explicit:
        return explicit
    if event_name.startswith("pull_request") and base_ref:
        return base_ref
    return default_branch


def workflow_file(workflow_ref: str) -> str:
    """`o/r/.github/workflows/ci.yml@refs/heads/x` -> `ci.yml`."""
    return workflow_ref.split("@", 1)[0].rsplit("/", 1)[-1]


class IdentityCollision(Exception):
    """Two different checks in one reference run share an identity: no safe pairing."""


def _latest_job_ids(api: GitHubApi, repo: str, run_id: int) -> set[str] | None:
    try:
        listing = api.get_json(
            f"/repos/{repo}/actions/runs/{run_id}/jobs", {"filter": "latest", "per_page": "100"}
        )
        return {str(job.get("id")) for job in listing.get("jobs", [])}
    except (ApiError, OSError, ValueError, AttributeError, TypeError):
        return None


def _next_link(headers: Mapping[str, str]) -> str:
    """The `rel="next"` URL of a GitHub `Link` header, or "" when there is none."""
    for part in _header(headers, "Link").split(","):
        found = re.match(r'\s*<([^>]+)>\s*;(.*)$', part)
        if found and re.search(r'rel\s*=\s*("next"|\'next\'|next)([;,]|\s*$)', found.group(2)):
            return found.group(1).strip()
    return ""


def _newest_match(api: GitHubApi, repo: str, run_id: int, match: Matcher) -> str | None:
    params: dict[str, str] = {"per_page": "100"}
    if match.exact:
        params["name"] = match.exact
    url = api.build_url(f"/repos/{repo}/actions/runs/{run_id}/artifacts", params)
    hits: list = []
    # The release/tags paths spend list calls before any run is inspected, so the
    # page cap alone cannot bound them: stop following `next` once the lookup's
    # call budget is spent (later runs then get zero pages, zero calls).
    while url and api._artifact_pages < MAX_ARTIFACT_PAGES and api.calls < MAX_LOOKUP_CALLS:
        api._artifact_pages += 1
        listing, headers = api.get_url(url)
        hits.extend(
            a
            for a in listing.get("artifacts", [])
            if not a.get("expired") and match.matches(str(a.get("name", "")))
        )
        url = "" if match.exact else _next_link(headers)
    if len(hits) > 1 and match.prefix:
        # Default names end in the uploading job's check run id. Several matches are either
        # re-run attempts (only the latest attempt's job counts) or different checks sharing
        # one identity, which must never be paired silently.
        suffixes = [str(a["name"])[len(match.prefix) :] for a in hits]
        if all(x.isdigit() for x in suffixes):
            if api.calls >= MAX_LOOKUP_CALLS:
                # The budget is spent: skip the probe and report ambiguous, not
                # paired (the same IdentityCollision as a real collision, fewer
                # calls) rather than silently picking the newest match.
                raise IdentityCollision(
                    f"cannot disambiguate {len(hits)} matches in run {run_id} "
                    f"within the {MAX_LOOKUP_CALLS}-call lookup budget"
                )
            jobs = _latest_job_ids(api, repo, run_id)
        else:
            jobs = None
        if jobs is not None:
            current = [a for a, x in zip(hits, suffixes, strict=True) if x in jobs]
            if len(current) > 1:
                raise IdentityCollision(
                    f"identity {match.prefix[len('pkcs11-check-') : -2]} is not unique in run "
                    f"{run_id} ({len(current)} reports): give each call a distinct artifact-name"
                )
            hits = current or hits
    if not hits:
        return None
    # A re-run attempt uploads a second artifact for the same check: take the newest.
    return str(max(hits, key=lambda a: str(a.get("created_at", "")))["name"])


def identity_changed(api: GitHubApi, repo: str, run_id: int, identity: str) -> bool:
    """True when another check or config of this job/OS/arch ran before (R1.5).

    A default identity is `<job>-<os>-<arch>-<cfg8>`; the run's artifacts with the same
    `pkcs11-check-<job>-<os>-<arch>-` prefix but another cfg8 come from a sibling
    matrix leg or call, or from this check with different inputs. An explicit
    artifact-name has no such scheme, so it never counts as changed, and explicitly
    named artifacts never match the prefix.
    """
    segments = identity.split("-")
    if len(segments) < 4 or re.fullmatch(r"[0-9a-f]{8}", segments[-1]) is None:
        return False
    prefix = f"pkcs11-check-{identity[: -len(segments[-1]) - 1]}-"
    listing = api.get_json(f"/repos/{repo}/actions/runs/{run_id}/artifacts", {"per_page": "100"})
    return any(
        str(item.get("name", "")).startswith(prefix)
        and not str(item.get("name", ""))[len(prefix) :].startswith(segments[-1])
        for item in listing.get("artifacts", [])
    )


def _describe(label: str, run: Mapping[str, Any]) -> str:
    when = str(run.get("created_at", ""))[:10]
    return (
        f"{label} run #{run.get('run_number')} ({when}, {run.get('event')}): {run.get('html_url')}"
    )


def trusted_runs(
    api: GitHubApi, repo: str, workflow: str, branch: str, current_run_id: int
) -> list:
    """Completed runs of this workflow on `branch` that may serve as a reference."""
    listing = api.get_json(
        f"/repos/{repo}/actions/workflows/{workflow}/runs",
        {"branch": branch, "status": "completed", "per_page": "30"},
    )
    return [
        r
        for r in listing.get("workflow_runs", [])
        if r.get("event") in TRUSTED_EVENTS
        and r.get("id") != current_run_id
        and (r.get("head_repository") or {}).get("full_name", repo) == repo
    ]


def _branch_head_sha(api: GitHubApi, repo: str, branch: str) -> str:
    """The HEAD commit SHA of `branch`, via the branch-only ref endpoint.

    `git/ref/heads/{branch}` can only name a branch, never a same-named tag,
    so the SHA it returns disambiguates by construction. The branch is
    percent-encoded (`quote` with `/` safe: slashes stay literal, `#`/`%`/
    non-ASCII/spaces are encoded) so every legal branch name fetches its own
    ref instead of a fragment-dropped or server-decoded neighbor.
    """
    doc = api.get_json(f"/repos/{repo}/git/ref/heads/{quote(branch, safe='/')}")
    return str(doc["object"]["sha"])


def _commit_on_branch(api: GitHubApi, repo: str, branch_sha: str, head_sha: str) -> bool:
    """True when `head_sha` is on the branch headed by `branch_sha` (R3.4).

    The runs API `branch` filter matches `head_branch` as a string, so a
    same-named tag's runs pollute branch lookups. With base=`branch_sha` and
    head=`head_sha`, `identical` (same commit) and `behind` (head is an
    ancestor of base) mean the commit is on the branch; `ahead`/`diverged`
    mean it is not. Both ends are SHAs, so the comparison is unambiguous by
    construction — no bare name for a same-named tag to win. A 404 (orphan
    history, unknown SHA) means "not provably on the branch" and skips; any
    other API error still propagates.
    """
    try:
        doc = api.get_json(f"/repos/{repo}/compare/{branch_sha}...{head_sha}")
    except ApiError as exc:
        if exc.status == 404:
            return False
        raise
    return isinstance(doc, dict) and doc.get("status") in ("identical", "behind")


def find_branch_reference(
    api: GitHubApi,
    repo: str,
    workflow: str,
    branch: str,
    match: Matcher,
    current_run_id: int,
    max_runs: int = MAX_RUNS,
) -> Reference | None:
    trusted = trusted_runs(api, repo, workflow, branch, current_run_id)
    branch_sha: str | None = None
    for run in trusted[:max_runs]:
        name = _newest_match(api, repo, int(run["id"]), match)
        if name:
            # Verification runs only after an identity match, never
            # speculatively per run: no-match misses cost zero verification
            # calls, and the branch head resolves once per lookup, on the
            # first match. A run without a head_sha cannot be proven on the
            # branch, so it is skipped, not accepted unchecked (fail closed).
            head_sha = run.get("head_sha")
            if not head_sha:
                print(f"run {run['id']} has no head_sha: cannot verify it is on branch {branch}")
                continue
            if branch_sha is None:
                branch_sha = _branch_head_sha(api, repo, branch)
            if not _commit_on_branch(api, repo, branch_sha, str(head_sha)):
                print(f"run is not on branch {branch}")
                continue
            return Reference("artifact", int(run["id"]), name, "", "", _describe(branch, run))
    return None


def asset_name(identity: str) -> str:
    """Name of a report stored on a GitHub Release (attach sub-action)."""
    return f"pkcs11-check-{identity}.zip"


def _natural(text: str) -> tuple[tuple[int, int, str], ...]:
    return tuple(
        (0, int(t), "") if t.isdigit() else (1, 0, t) for t in re.findall(r"\d+|\D+", text)
    )


def version_key(tag: str) -> tuple:
    """Sort key for version-like tags: v0.10.0 > v0.9.10 > v0.9.1; v1.0.0 > v1.0.0-rc1."""
    m = re.match(r"\D*(\d+(?:\.\d+)*)(.*)$", tag)
    if not m:
        return ((), 0, _natural(tag))
    numbers = tuple(int(x) for x in m.group(1).split("."))
    suffix = m.group(2)
    return (numbers, 0 if suffix else 1, _natural(suffix))


# `v1.2.3`, `1.2.3` or `2.7`. Not `v1`, which often moves, and not `v1.0-rc1`.
_VERSION_TAG = re.compile(r"[vV]?\d+(?:\.\d+)+")


# The branch of a version: `3.5.x`, `v3.5`, `release/3.5`, `maint-3.5.x`, `3.5-stable`. A number
# alone counts only with `.x`, because `release/3` can be anything.
_WORD = r"(?:releases?|rel|maint|maintenance|stable|support|branch|hotfix|lts)"
_VERSION_BRANCH = re.compile(
    rf"(?:{_WORD}[/_-])?[vV]?(\d+(?:[._]\d+)+(?=$|[._]x|[/_-])|\d+(?=[._]x))(?:[._]x)?(?:[/_-]{_WORD})?"
)


def branch_version(branch: str) -> tuple[int, ...]:
    """(3, 5) for the branch `3.5.x`, and nothing for `main`."""
    found = _VERSION_BRANCH.fullmatch(branch)
    return tuple(int(one) for one in re.split(r"[._]", found[1])) if found else ()


def pick_release(
    releases: list[dict], tags: list[str], pattern: str, current_tag: str, branch: str = ""
) -> dict | None:
    """The release or tag with the highest version, because the newest one can be a repair of an
    old version. Without a pattern only tags that are a plain version count. Drafts,
    prereleases and the tag being built are never the reference. An old line is compared with its
    own past: not the branch `3.5.x` with 3.6.0, and not the new tag 3.5.4."""

    def matches(tag: str) -> bool:
        return bool(fnmatchcase(tag, pattern) if pattern else _VERSION_TAG.fullmatch(tag))

    own = version_key(current_tag)
    has_own = len(own[0]) > 1 and matches(current_tag)
    line = () if pattern or current_tag else branch_version(branch)

    def wanted(tag: str) -> bool:
        key = version_key(tag)
        if has_own and key >= own or line and key[0][: len(line)] > line:
            return False
        return matches(tag) and tag != current_tag

    found: dict[str, dict] = {tag: {"tag_name": tag} for tag in tags}
    for release in releases:
        tag = str(release.get("tag_name", ""))
        if release.get("draft") or release.get("prerelease"):
            found.pop(tag, None)
        else:
            found[tag] = release
    names = [tag for tag in found if wanted(tag)]
    return found[max(names, key=version_key)] if names else None


def find_release_reference(
    api: GitHubApi,
    repo: str,
    workflow: str,
    pattern: str,
    current_tag: str,
    match: Matcher,
    asset: str,
    branch: str = "",
) -> Reference | None:
    releases = api.get_json(f"/repos/{repo}/releases", {"per_page": "100"}) or []
    listing = api.get_json(f"/repos/{repo}/tags", {"per_page": "100"}) or []
    tags = [str(one.get("name", "")) for one in listing]
    chosen = pick_release(releases, tags, pattern, current_tag, branch)
    if chosen is None:
        return None
    tag = str(chosen["tag_name"])
    for item in chosen.get("assets", []):
        if item.get("name") == asset:
            when = str(chosen.get("published_at", ""))[:10]
            return Reference(
                "asset",
                None,
                asset,
                str(item.get("url", "")),
                tag,
                f"release {tag} ({when}): {chosen.get('html_url', '')}",
            )
    listing = api.get_json(
        f"/repos/{repo}/actions/workflows/{workflow}/runs",
        {"branch": tag, "status": "completed", "per_page": "30"},
    )
    runs = [
        r
        for r in listing.get("workflow_runs", [])
        if r.get("event") in TAG_EVENTS
        and r.get("head_branch") == tag
        and (r.get("head_repository") or {}).get("full_name", repo) == repo
    ]
    for run in runs[:MAX_RUNS]:
        name = _newest_match(api, repo, int(run["id"]), match)
        if name:
            return Reference("artifact", int(run["id"]), name, "", tag, _describe(tag, run))
    return None


def _header(headers: Mapping[str, str], name: str) -> str:
    return next((v for k, v in headers.items() if k.lower() == name.lower()), "")


def download_asset(api: GitHubApi, url: str, dest: Path) -> None:
    """Fetch a release asset. The API answers with a redirect to signed storage, which is
    followed without the token."""
    status, headers, body = api.fetch(url, api.headers() | {"Accept": "application/octet-stream"})
    for _ in range(3):
        if status not in (301, 302, 303, 307, 308):
            break
        location = _header(headers, "Location")
        status, headers, body = api.fetch(
            location, {"Accept": "application/octet-stream", "User-Agent": "pkcs11-check-action"}
        )
    if status != 200:
        raise ApiError(status, "release asset download failed", headers)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(body)


def verify_attestation(zip_path: Path, repo: str, token: str) -> bool | None:
    """Check the downloaded asset against its build-provenance attestation (R3.5).

    True when `gh attestation verify` accepts it, False when it rejects the
    bytes (bad signature or anything unrecognized), None when there is nothing
    to verify: no gh to ask (not on PATH, cannot run, timed out), gh reports
    no attestation recorded for the digest (HTTP 404 on the attestations API),
    or the token cannot read attestations (HTTP 401/403 on the same API).
    The lookup reports None marked unverified instead of failing. The job token
    rides in GH_TOKEN (never argv, never logged). One more REST call on the
    same token — the attestations list call in the common case; trust-root
    fetches are off-quota — within the 8-call cap (the release path never
    overlaps the branch path's ref+compare), but not floor-gated: gh ignores
    the rate-limit floor. GH_HOST is derived from GITHUB_SERVER_URL for
    non-github.com hosts (data residency); github.com, missing or unparsable
    URLs leave the child env untouched.
    """
    if shutil.which("gh") is None:
        return None
    env = dict(os.environ)
    if token:
        env["GH_TOKEN"] = token
    try:
        host = urlsplit(env.get("GITHUB_SERVER_URL", "")).hostname
    except ValueError:
        host = None
    if host and host != "github.com":
        env["GH_HOST"] = host
    try:
        proc = subprocess.run(
            ["gh", "attestation", "verify", str(zip_path), "--repo", repo],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        # Log gh's stderr tail (last 10 lines) on every nonzero exit, before
        # the branch below, so both outcomes stay transparent. Stdout only —
        # GITHUB_OUTPUT stays clean.
        stderr = proc.stderr.decode("utf-8", "replace")
        for line in stderr.splitlines()[-10:]:
            print(f"gh attestation verify: {line}")
        # "Nothing to verify" (absent attestation) is mechanistic REST
        # semantics — `Error: HTTP 404: Not Found
        # (.../attestations/sha256:...)`, exit 1 — matched on the numeric code
        # plus the digest-endpoint fragment, so locale rewordings cannot fake
        # it, a 404 from any other URL (the trust root) cannot fake it, and
        # any future rewording falls back to fail-safe False. HTTP 401 and
        # 403 on the same endpoint are equally lenient: token-side errors
        # (missing attestations: read, ineligible plan) cannot be forced by
        # asset bytes, so they are "could not check", not checked-bad. Caveat:
        # a permission-404 renders identically and also lands lenient; in all
        # three cases the comparison stays marked unverified and warned, and
        # the README guides the permission.
        if (
            "HTTP 401" in stderr or "HTTP 403" in stderr or "HTTP 404" in stderr
        ) and "/attestations/sha256:" in stderr:
            return None
        return False
    return True


def _stream_capped(src: Any, dst: Any, cap: int, written: int) -> int:
    """Copy src to dst in chunks; refuse once past `cap` total bytes.

    Counts actual bytes, never header claims, so it holds however the
    central directory reads. (CPython's reader additionally truncates each
    entry to its claimed size, so through real zips the pre-sum already
    bounds the total; this backstops the copy itself.)
    """
    while True:
        chunk = src.read(65536)
        if not chunk:
            return written
        written += len(chunk)
        if written > cap:
            raise ValueError("report archive too large")
        dst.write(chunk)


def safe_extract(
    zip_path: Path,
    dest: Path,
    keep: Collection[str] = REFERENCE_KEEP,
    cap: int = MAX_REFERENCE_UNPACKED,
) -> None:
    """Unpack a report archive's keep-set; refuse unsafe paths and over-cap content.

    Every entry is checked for absolute paths, `..` and links (kept or not)
    before anything is written; only entries whose whole path is in
    `keep` are unpacked. `cap` bounds the total unpacked bytes: a pre-sum over the kept
    entries refuses honestly-large archives up front, and a byte count during
    streaming refuses anything past `cap` however the headers read.
    """
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        kept: list[tuple[zipfile.ZipInfo, Path]] = []
        total = 0
        for info in infos:
            name = info.filename
            parts = re.split(r"[\\/]", name)
            unsafe = (
                name.startswith(("/", "\\"))
                or re.match(r"^[A-Za-z]:", name)
                or ".." in parts
                or (info.external_attr >> 16) & 0o170000 == 0o120000
            )
            target = (root / name).resolve()
            if unsafe or (target != root and root not in target.parents):
                raise ValueError(f"unsafe entry in report archive: {name!r}")
            if "/".join(parts) in keep and not info.is_dir():
                kept.append((info, root / name))
                total += info.file_size
        if total > cap:
            raise ValueError("report archive too large")
        written = 0
        for info, target in kept:
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                with zf.open(info) as src, open(target, "wb") as dst:
                    written = _stream_capped(src, dst, cap, written)
            except ValueError:
                target.unlink(missing_ok=True)
                raise


def classify(exc_or_reason: Exception | str) -> str:
    """A lookup failure -> reference status (R1.4): none-no-permission, none-rate-limited
    or none-error.

    A 403 means the token lacks `actions: read`, unless the API says the rate limit is
    spent (X-RateLimit-Remaining: 0, matched case-insensitively) or the message names
    the rate limit. Accepts the exception or the human-readable reason from _reason().
    """
    if isinstance(exc_or_reason, RateLimited):
        return "none-rate-limited"
    if isinstance(exc_or_reason, str):
        text = exc_or_reason.lower()
        if "rate limit" in text:
            return "none-rate-limited"
        if "token lacks" in text:
            return "none-no-permission"
        return "none-error"
    if isinstance(exc_or_reason, ApiError):
        remaining = _header(exc_or_reason.headers, "X-RateLimit-Remaining")
        if exc_or_reason.status == 429 or (
            exc_or_reason.status == 403
            and (remaining == "0" or "rate limit" in exc_or_reason.message.lower())
        ):
            return "none-rate-limited"
        if exc_or_reason.status in (401, 403):
            return "none-no-permission"
    return "none-error"


def _reason(exc: Exception) -> str:
    if isinstance(exc, RateLimited):
        return "GitHub API rate limit reached"
    if isinstance(exc, ApiError):
        verdict = classify(exc)
        if verdict == "none-rate-limited":
            return "GitHub API rate limit reached"
        if verdict == "none-no-permission":
            return (
                f"token lacks actions: read (HTTP {exc.status}); grant `permissions: actions: read`"
            )
        return f"GitHub API error: HTTP {exc.status} {exc.message}".rstrip()
    return f"GitHub API unreachable: {exc}"


def _escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _write_outputs(env: Mapping[str, str], values: Mapping[str, str]) -> None:
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
        for key, value in values.items():
            fh.write(f"{key}={value.replace(chr(10), ' ').replace(chr(13), ' ')}\n")


def _matcher(env: Mapping[str, str]) -> Matcher:
    exact = env.get("P11CA_ARTIFACT_EXACT", "")
    if exact:
        return Matcher(exact=exact)
    return Matcher(prefix=f"pkcs11-check-{env['P11CA_IDENTITY']}--")


def resolve(env: Mapping[str, str], fetch: Fetch) -> int:
    kind, argument = parse_spec(env.get("P11CA_BASELINE_SPEC", ""))
    repo = env["GITHUB_REPOSITORY"]
    api = GitHubApi(
        env.get("GITHUB_API_URL", "https://api.github.com"), env.get("P11CA_TOKEN", ""), fetch
    )
    path = os.path.join(env["P11CA_WORK_DIR"], env.get("P11CA_REFERENCE_NAME") or "reference")
    where = ""
    reason = ""
    status = ""
    ref: Reference | None = None
    attestation_unverified = False
    try:
        if kind == "branch":
            default = ""
            if not argument and not (
                env.get("GITHUB_EVENT_NAME", "").startswith("pull_request")
                and env.get("GITHUB_BASE_REF")
            ):
                here = env.get("GITHUB_REF_NAME", "")
                if env.get("GITHUB_REF_TYPE") == "branch" and branch_version(here):
                    default = here  # An old version is compared with itself, not with `main`.
                else:
                    default = str(api.get_json(f"/repos/{repo}").get("default_branch", ""))
            branch = target_branch(
                env.get("GITHUB_EVENT_NAME", ""), env.get("GITHUB_BASE_REF", ""), argument, default
            )
            where = f"branch {branch}"
            workflow = workflow_file(env.get("GITHUB_WORKFLOW_REF", ""))
            current = int(env.get("GITHUB_RUN_ID") or 0)
            ref = find_branch_reference(api, repo, workflow, branch, _matcher(env), current)
            if ref is None:
                # No report with this identity: first run, or the check's config changed
                # since (same job/OS/arch, another cfg8). Explicit artifact-names have no
                # identity scheme, so a miss with one is always a first run.
                status = "none-first-run"
                if _matcher(env).prefix:
                    for run in trusted_runs(api, repo, workflow, branch, current)[:MAX_RUNS]:
                        if not api.can_fetch(
                            f"/repos/{repo}/actions/runs/{run['id']}/artifacts",
                            {"per_page": "100"},
                        ):
                            # Unmemoized run at spent budget; later runs are
                            # unmemoized too (pages fill in run order), so stop.
                            break
                        if identity_changed(api, repo, int(run["id"]), env["P11CA_IDENTITY"]):
                            status = "none-identity-changed"
                            break
            reason = f"none in the last {MAX_RUNS} trusted runs on {where}"
        elif kind == "release":
            current_tag = (
                env.get("GITHUB_REF_NAME", "") if env.get("GITHUB_REF_TYPE") == "tag" else ""
            )
            ref = find_release_reference(
                api,
                repo,
                workflow_file(env.get("GITHUB_WORKFLOW_REF", "")),
                argument,
                current_tag,
                _matcher(env),
                asset_name(env["P11CA_IDENTITY"]),
                target_branch(
                    env.get("GITHUB_EVENT_NAME", ""), env.get("GITHUB_BASE_REF", ""), "",
                    env.get("GITHUB_REF_NAME", ""),
                ),
            )
            named = f"matching {argument!r}" if argument else "with a version"
            reason = f"the highest release or tag {named} has no report of this check"
            if ref is None:
                status = "none-first-run"
            elif ref.source == "asset":
                archive = Path(f"{path}.zip")
                try:
                    download_asset(api, ref.asset_url, archive)
                    verified = verify_attestation(archive, repo, env.get("P11CA_TOKEN", ""))
                    if verified is False:
                        reason = (
                            f"{ref.artifact_name} on release {ref.tag} unusable: "
                            "attestation verification failed"
                        )
                        ref = None
                        status = "none-error"
                    else:
                        mark = "verified" if verified else "unverified"
                        attestation_unverified = verified is None
                        ref = replace(ref, description=f"{ref.description} (attestation {mark})")
                        safe_extract(archive, Path(path))
                except Exception as exc:  # any broken asset: no reference, never a failure
                    reason = f"{ref.artifact_name} on release {ref.tag} unusable: {exc!r}"
                    ref = None
                    status = "none-error"
        else:
            print(f"::error::reference.py: unsupported baseline kind {kind!r}")
            return 2
    except IdentityCollision as exc:
        reason = str(exc)
        status = "none-error"
    except (ApiError, RateLimited, OSError, ValueError, KeyError, TypeError) as exc:
        reason = _reason(exc)
        status = classify(exc)
    except Exception as exc:  # a lookup must never fail the caller's job
        reason = f"unexpected error during the lookup: {exc!r}"
        status = "none-error"
    if ref is None:
        message = _escape(f"no reference report found ({reason})")
        print(f"::warning title=pkcs11-check reference::{message}")
        _write_outputs(
            env,
            {
                "found": "false",
                "source": "",
                "run-id": "",
                "artifact-name": "",
                "path": path,
                "description": f"no reference ({reason})",
                "name": "",
                "status": status or "none-error",
            },
        )
        return 0
    print(f"Reference: {ref.artifact_name} from {ref.description}")
    if attestation_unverified:
        # A forged unverified reference can hide crash failures, so the
        # downgrade shouts: one loud line on top of the description's
        # parenthetical. Warnings never fail the run.
        message = _escape(
            f"reference {ref.artifact_name} is unverified "
            "(its attestation could not be verified); comparisons against it prove less"
        )
        print(f"::warning title=pkcs11-check reference::{message}")
    _write_outputs(
        env,
        {
            "found": "true",
            "source": ref.source,
            "run-id": str(ref.run_id or ""),
            "artifact-name": ref.artifact_name,
            "path": path,
            "description": ref.description,
            "name": ref.tag or where,
            # Found: the report step decides the final value (compared/unusable/mismatch),
            # once the reference is downloaded and paired with this run.
            "status": "",
        },
    )
    return 0


def find_in_run(env: Mapping[str, str], fetch: Fetch) -> int:
    api = GitHubApi(
        env.get("GITHUB_API_URL", "https://api.github.com"), env.get("P11CA_TOKEN", ""), fetch
    )
    name = _newest_match(api, env["GITHUB_REPOSITORY"], int(env["P11CA_RUN_ID"]), _matcher(env))
    if not name:
        print("::error::no matching artifact in that run")
        return 1
    _write_outputs(env, {"artifact-name": name})
    return 0


def main(argv: list[str], env: Mapping[str, str] | None = None, fetch: Fetch = urllib_fetch) -> int:
    env = os.environ if env is None else env
    commands = {"resolve": resolve, "find-in-run": find_in_run}
    if len(argv) != 1 or argv[0] not in commands:
        print("usage: reference.py resolve|find-in-run", file=sys.stderr)
        return 2
    return commands[argv[0]](env, fetch)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
