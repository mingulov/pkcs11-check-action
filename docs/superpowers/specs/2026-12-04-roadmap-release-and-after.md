# pkcs11-check-action: roadmap from first release onwards (2026-12-04)

Status: **draft for the owner's approval**. It replaces `2026-12-03-roadmap-after-v1.md`, whose
phases 1-4 shipped as v1.1 (PR #2, merged 2026-12-04). Nothing here has been built yet.

This roadmap comes from six parallel reviews of `main` at 51e85dc, each from a different point of
view:
- a first-time adopter;
- security and supply chain;
- maintainer health;
- the ecosystem and product;
- alignment with the upstream tool;
- running the action at scale.

Their full reports (about 180 KB) are kept outside git, in `.superpowers/reviews/2026-12-04/`.
Finding IDs below (ADO, SEC, MNT, ECO, UPS, OPS) point into those reports.

**Requirements:** `2026-12-04-requirements-all-phases.md`. **Plans**
(`docs/superpowers/plans/`):
- `2026-12-04-phase0-release-readiness.md`
- `2026-12-04-phase1-failures-explain-themselves.md`
- `2026-12-04-phase2-runs-where-providers-live.md`
- `2026-12-04-phase3-scale-and-supply-chain.md`
- `2026-12-04-track-u-upstream-contract.md`
- `2026-12-04-track-m-maintenance.md`

## 1. Where the project stands

**What works.**
- **Tests and checks:** 257 tests run in 5.5 s with 92% Python branch coverage. CI is green on
  `main`, and the dogfood repo is green on `@main`.
- **Interface:** the design is small: one action and two sub-actions, env-only values,
  SHA-pinned actions, a private Python and a trusted-run filter.
- **No competition yet:** the Marketplace has no PKCS#11, SoftHSM or HSM action at all.
  `pkcs11-check` is free as a name, and the first listing gets the keywords.
- **Effort:** one owner can sustain the project if the weekly toil stays low.

**What the reviews agree on.** The release is close, but a few things must happen before the
first tag:
- **Things that cannot change after release:** the report identity, the default gate, the
  minimum tool version, and how `attach` handles releases.
- **Docs that are simply wrong today:**
  - The README's advice for real HSMs says to start with the `hardware` marker, but no test
    carries that marker, so the run errors (OPS-1, SEC-7, UPS-1).
  - The README shows `--p11-destructive` in `args`, but that flag doesn't exist; the right one
    is `--destructive`. As written, it exits 2 (UPS-1).
  - The README promises a gate on "lost coverage", but 100 tests going from pass to skip
    still gives "no regressions" (UPS-5).
  - The README promises a warning when matrix legs share an explicit `artifact-name`, but none
    appears and the wrong leg is compared (ADO-5).
- **The repository isn't protected:**
  - no rulesets on `main` or tags;
  - immutable releases are off;
  - private vulnerability reporting is off;
  - there is no `SECURITY.md` (SEC-1, MNT-6).

**Already fixed on the `roadmap-2026-12-04` branch:** three public docs named a private
repository. The mentions are removed, but the name is still in older git history; rewriting
`main` to remove it is the owner's call.

## 2. Decisions for the owner

Each decision changes what gets built. My recommendation is first.

| # | Decision | Recommendation | Why | Raised by |
|---|---|---|---|---|
| D1 | Default gate for v1.0.0 | Fail on crashes, timeouts, incomplete runs and setup errors. Findings gate only against a baseline. `fail-on-findings: true` stays available for strict users | Every real provider has known findings, so today's default fails on day one. Changing a default after v1 is a breaking change | ADO-6, ECO-2 |
| D2 | Releases | Turn on immutable releases. Make `attach` work with draft releases before v1.0.0 | Without that, `attach` can't add assets once immutability is on | MNT-2, SEC-4 |
| D3 | Tool version | Publish tool 0.3.5 first, then make it the action's minimum. Re-pin the examples. Add a CI leg at the minimum version | 0.3.2 has crashes that look like provider failures (#113) | UPS-2, MNT-5 |
| D4 | What `latest` means | Newest tool release, capped below the next minor. Lifting the cap is part of each action release | 16 tool releases in 6.5 months; an unbounded `latest` moves counts and baselines | UPS-3 |
| D5 | Report identity in v1 | Freeze it with a golden test. Hash the module path relative to the workspace, not the absolute path. Sanitize explicit names | Once released, changing it costs every user their references | MNT-1, OPS-14 |
| D6 | Environments in v1.x | Containers and non-Ubuntu Linux: yes, in phase 2 (system Python 3.12+, else uv). GHES: documented as unsupported | Most provider projects (Kryoptic, pkcs11-provider, FreeHSM, Nitrokey, YubiHSM) test in containers | ECO-1, OPS-5, OPS-6 |
| D7 | Gate logic in the tool | Ask upstream for a gate and summary command. The action becomes the GitHub adapter | Three copies of that logic exist already, and other CI systems get it for free | ECO-6, UPS-10 |

Owner decision already given: the GitHub Actions cache may be used, including for the tool
install (OPS-9).

## 3. Phases

### Phase 0: release readiness, then v1.0.0 (about 1 week, all small)

| Item | Findings |
|---|---|
| Protect the repo: private vulnerability reporting, `SECURITY.md`, rulesets on `main` and `v*`, immutable releases, merged branches deleted | SEC-1, MNT-6 |
| Fix the wrong docs: `hardware` advice, `--destructive`, the `\|\| '1234'` fallback with a PIN-lockout warning, the "lost coverage" claim, the shared-`artifact-name` promise | OPS-1, UPS-1, SEC-7, UPS-5, ADO-5 |
| Freeze the identity (D5): golden test, a test that the action and the scripts compute the same name, relative module path, name sanitizing, warning on a shared explicit name, and CI on `main` must find a reference | MNT-1, ADO-5 |
| Make `attach` draft-aware (D2), with a clear 422 message. Release-evidence example: its own job with `contents: write`, `persist-credentials: false`, draft first, `--prerelease` for tags containing `-` | MNT-2, SEC-3, SEC-4 |
| Default gate (D1) and a README Quick start that is a complete PR job with its permissions | ADO-6, ECO-2, ADO-4 |
| Tool 0.3.5 as the minimum (D3) with a CI leg at the minimum version; cap `latest` (D4) | UPS-2, MNT-5, UPS-3 |
| Marketplace readiness:<br>• a description under 125 characters;<br>• repo topics and a screenshot;<br>• one CHANGELOG section for v1.0.0;<br>• a "not yet tagged" note until the tag exists;<br>• `examples/multi-os.yml` stops fetching a CI-only helper from `v1` | ADO-1, ADO-11, ADO-13, ECO-3 |
| A README Security section:<br>• PIN masking;<br>• findings are public in public repos;<br>• environment-scoped secrets;<br>• no `pull_request_target`.<br>Plus `no-leaks` also checks reports and the summary for the PIN | SEC-8 |
| A short versioning and deprecation policy and a `CONTRIBUTING.md` | MNT-14 |

**Done when:**
- `@v1` resolves;
- the Marketplace listing is live;
- the dogfood repo uses `@v1`;
- the release went through an immutable release with a draft-first `attach`.

The tags and the Marketplace listing stay the owner's actions.

### Phase 1: every red explains itself (v1.1.x)

- **Summary:** the verdict comes first, followed by the cause. The annotation names the failed
  phase (install, vectors, doctor, test selection). The test output's tail is captured
  (ADO-2, ADO-3, OPS-7).
- **Failing tests:** grouped by test function, so the real culprit isn't hidden (OPS-8).
- **Reference reasons:** a new `reference` output that says why there is no reference: first
  run, identity changed, 403, or rate limit. A missing `actions: read` is loud, not a quiet
  warning (ADO-4, OPS-4).
- **PIN-less runs:** a banner in the summary when no PIN was given (ADO-9).
- **Consumer example:** a provider-upgrade comparison, with distinct summary headers for two
  calls in one job (ADO-7).
- **PQC:** `examples/pqc.yml` on ubuntu-26.04, a README profiles table (`pqc`, `v32`, `acvp`)
  and a note for people coming from pkcs11test (ECO-4, ECO-5, ADO-10).
- **Done when:** each of the eight common first-day mistakes ADO lists names its cause in the
  annotation.

### Phase 2: runs where providers live (v1.2)

- **Portable Python** (D6): setup-python first, else a system `python3` 3.12 or newer, else uv.
  CI legs in containers (fedora, debian:12, almalinux:9). A supported-environments table. GHES
  documented as unsupported (ECO-1, OPS-5, OPS-6).
- **Install cost:** reuse the venv within a job, then cache it across jobs with actions/cache.
  Install is about half of a smoke call today (OPS-9).
- **Vectors cache:** a per-source cache with a stable path. Today the key includes the absolute
  path, so 11 copies of one entry exist. A lock on a shared data dir (OPS-10, OPS-11).
- **HSM examples:** `timeout-minutes`, `concurrency` and a "time limits" note. A hung module is
  bounded only by the 360-minute job default today (OPS-2).
- **Done when:** a container job and a self-hosted-style runner without a tool cache both pass
  in CI.

### Phase 3: scale and supply chain (v1.3)

- **Lookup budget:** a rate-limit floor, exact-name lookups with `name=`, bounded pagination,
  and a CI test with 50 identities that pins the API call count (OPS-3, OPS-12, plus a deferred
  minor).
- **Locked dependencies:** a hash-locked install for pinned tool versions, and `pip freeze`
  recorded in the report. This needs the tool to publish a lock (SEC-2, ECO-9, OPS-13).
- **Vector integrity:** vectors are re-checked on every restore, not only on download (SEC-6).
- **Tag and branch disambiguation:** references are checked by ref type and head SHA, so a tag
  named like the target branch can't choose the reference (SEC-5).
- **Release evidence:** build-provenance attestation for attached reports (SEC-4).
- **References:** extract only `results.json` from a reference. A full report is 543 MB
  unpacked, half of the 1 GiB cap (OPS-14).
- **Matrix rollup:** an optional sub-action that summarizes all legs of a matrix (OPS-8). This
  is not a trend dashboard.

### Track U: contract with the upstream tool (runs alongside, in the tool's repo)

Order by value to action users (UPS, ECO-7):
1. Publish 0.3.5.
2. A contract:
   - `schema_version` in `results.json`;
   - documented exit codes;
   - the tool's stability promise updated.
3. #139: JSON output from `compare-results`. The action then stops matching text.
4. The tool's release gate runs this action against each release candidate (UPS-4).
5. #140 (expected failures) and #134 (JUnit) before #138. Adopters build both by hand today.
6. A tool-owned `ci` profile: more than `smoke`, which is 133 tests and no crypto. The action
   could adopt it as its default in v2.
7. A gate and summary command (D7). `compare-results` should count lost passes and skips.

### Track M: maintenance (continuous)

- **CI size:** about 14 jobs per PR instead of 22-24: merge small jobs, and run the fork legs on
  the schedule only. The real cost is queueing on shared runner slots (MNT-4).
- **Schedules:** one schedule window a week instead of three days (MNT-12).
- **Test gaps:**
  - run the shell unit tests under macOS's Bash 3.2 (MNT-7);
  - add a test that every example's inputs exist in `action.yml` (MNT-10);
  - replace the tests that check exact YAML text (MNT-9).
- **Releases:** a monthly minor-release train; weekly toil under 30 minutes.
- **Refactor:** split `report.py`'s decision function into a rule table when #140 lands
  (MNT-8).

## 4. Not doing (confirmed by the ecosystem review)

- **PR-comment bots:** nearly all PRs at the providers sampled come from forks, where such a bot
  can't post.
- **Badges and trend dashboards.** A matrix rollup (phase 3) is not a dashboard.
- **Sharding before upstream #133.**
- **Other CI systems, container images and s390x inside the action.** Link to the tool's
  direct-use docs instead.
- **Provisioning providers in the action:** that stays p11lab's job.

## 5. Deferred from the v1.1 review

Phase 0 picks up the absolute module path and the asset-name rewrite (D5), and draft-aware
`attach` with RC prereleases. Phase 3 picks up pagination, the API budget and the 403 wording.
The rest stay minor:
- the download-artifact error annotation;
- the "question" issue template;
- the warning for `upload-artifacts: false` together with `baseline: branch`;
- Windows path separators.
