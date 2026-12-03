# pkcs11-check-action: direction after v1 (draft for discussion)

Status: **draft, not approved**. Nothing here is being built yet.

## 1. The family: who does what

| Project | Its job | State (2026-12-03) |
|---|---|---|
| **pkcs11-check** | Tests a PKCS#11 provider: test logic, KAT vectors, `compare-results` | 0.3.2 released; 0.3.5 in progress |
| **pkcs11-check-action** | Brings pkcs11-check into GitHub CI/CD, for any provider | v1 merged, not tagged |
| **p11lab** | Ready provider environments: 24 catalogued providers, images under `ghcr.io/p11lab/*`, its own `p11lab run` action | alpha; images not yet eligible for distribution |
| **pkcs11-check-ws** (private) | Broad provider matrix (39 Docker setups), findings, evidence | stays private for now |

Rules that keep the action small:

- The action **never builds or provisions providers**. The module comes from your build, your
  distro, your HSM, or p11lab.
- The action **never contains test logic**. That belongs in pkcs11-check.
- The action **owns the CI/CD wiring**: install, vectors cache, run, report, compare, evidence.

## 2. Who uses the action

1. **Provider developers** (SoftHSM, Kryoptic, wolfPKCS11, pqctoday, ...): test their own
   module on every change.
2. **Provider consumers** (applications, distro packagers, p11lab itself): test the provider
   version they ship or depend on, and what changes when it's upgraded.
3. **HSM vendors and operators**: test real hardware or firmware on self-hosted runners.

## 3. Organized by CI/CD moment

| Moment | Question | Profile | Compare with | Default outcome |
|---|---|---|---|---|
| Pull request | Did this change break it? | smoke (minutes) | PR target branch (usually `main`) | report; block once quiet |
| Scheduled | Is everything still fine, KATs included? | full + vectors | last release | report |
| Release | What exactly are we shipping? | full + vectors | previous release | report attached to the GitHub Release |
| Tool update | Did pkcs11-check change, not us? | smoke | same provider, previous tool | warning only |

Parity checks run in the same moment: any two runs that differ in exactly one thing.
Implementation (C vs Rust), architecture (x86 vs s390x), C library (glibc vs musl), OS,
package version (SoftHSM 2.6 vs 2.7), firmware.

## 4. Building blocks the action needs

1. **Stable report identity.** Job, matrix leg, call, OS/arch, profile, tool version, plus the
   provider: module file hash (the action can compute it) and manufacturer/library version
   (needs pkcs11-check, see 5). Today's default artifact names contain a per-run ID, so "the
   same check from another run" cannot be found by name.
2. **`baseline: branch`** (configurable `branch:<name>`): for a pull request, the PR's target
   branch; otherwise the default branch. Only trusted runs count as a reference: `push`,
   `schedule` or `workflow_dispatch` runs on that branch, never pull-request or fork runs.
   Off by default in v1 (no surprise comparisons); a candidate default for v2.
3. **`baseline: release`** (`release:<tag pattern>`, default `v*`): looks for the report
   attached to that GitHub Release first, then the tag's run (artifacts last 90 days). Missing:
   warn and skip, never fail. Not GitHub's "Latest" flag, which can point at something else
   (pqctoday's "Latest" is `engines-8`, WebAssembly bundles).
4. **Tool-version guard.** If the two sides used different pkcs11-check versions, say so loudly
   and never block on that comparison.
5. **Release evidence (opt-in).** Attach the report to the GitHub Release; optionally sign it
   with GitHub build attestations.
6. **Parity** stays the `compare` sub-action, usable for any one-thing-differs pair.

A path to a downloaded report keeps working for everything else (an old release never run
through the action, another repo, a package version). The action cannot build someone else's
provider at an old version.

## 5. Needs from pkcs11-check (upstream requests)

| Request | Why |
|---|---|
| [#138](https://github.com/mingulov/pkcs11-check/issues/138): what was tested, on what, with which data, when (C_GetInfo, module sha256, platform/arch/libc, timestamps, documented build-provenance file) | Report identity and "compare the same provider" (today: interface version, slot and mechanism counts only) |
| [#140](https://github.com/mingulov/pkcs11-check/issues/140): accepted findings file ("expected to fail; tell me when it starts passing") | Clearer than a baseline for providers with known gaps; generalizes the per-provider `disabled-tests.txt` the workspace keeps |
| [#139](https://github.com/mingulov/pkcs11-check/issues/139): `compare-results` JSON output | The action stops matching the text `RESULT: REGRESSIONS DETECTED` |
| #128 disabled-file paths, #132 fetch freshness/status, #133 sharding, #134 JUnit + JSON | Already filed; none required to use the action |

## 6. Keeping the action trustworthy (maintenance)

- **Release v1**: tags `v1.0.0` + `v1`, Release from the CHANGELOG, Marketplace (branding set).
  Your go-ahead.
- **Tool early warning**: a weekly CI job against pkcs11-check `main` (0.3.5 today: the action's
  152 tests pass against it). CI also tests the minimum supported version (0.3.2) and `latest`.
- **CI hygiene**: cancel superseded runs automatically (about a dozen manual cancellations during
  v1); one shared SoftHSM setup (eight jobs install it separately); weekly scheduled CI.
- **Triage docs**: "is it your provider, the tool, or the action?", common setup failures,
  issue templates asking for the report and the doctor output.
- **Coverage**: Windows/macOS legs that also run vectors, baseline and compare.

## 6b. Remote and network HSMs (docs + example, no new features)

- **Server runnable as a container** (NetHSM test image, Cosmian KMS, Google fakekms for kmsp11,
  SoftHSM behind p11lab's mTLS proxy): GitHub service container, one provisioning step, client
  config via env, then the action. Example workflow: NetHSM in a service container.
- **Real shared server** (team NetHSM/Luna, cloud KMS): README section covering network reach
  (self-hosted runner if not internet-facing), credentials as secret files, the tool's safety
  defaults (`destructive` needs `--p11-destructive`; `hardware` marker = safe on real HSMs), a
  workflow `concurrency` group per server, smaller profiles and longer timeouts, report-only
  comparisons.
- Upstream question ([#141](https://github.com/mingulov/pkcs11-check/issues/141)): does the tool label its objects per run and always clean them up (two CI
  runs sharing one server)? Server/firmware version in reports: covered by #138.

## 7. With p11lab, later

When p11lab images become eligible for distribution: an example workflow that tests a p11lab
provider with this action. No provider setups are duplicated in the action. The workspace's
setups stay private for now.

## 8. Not doing

- Provisioning providers in the action (p11lab's job).
- PR-comment bots, badges, trend dashboards.
- Sharding before upstream #133.
- Other CI systems.

## 9. Possible phases

| Phase | Content | Done when |
|---|---|---|
| 0 | Release v1 | `@v1` resolves |
| 1 | Protect users: tool early warning, min/latest versions in CI, CI hygiene | weekly run green against pkcs11-check `main` |
| 2 | Pull-request moment: report identity + `baseline: branch` | a PR shows "since its target branch" per check without workflow wiring |
| 3 | Release moment: release evidence + `baseline: release` | a release carries its report; the scheduled run compares against it |
| 4 | Docs, triage, remote-HSM section + NetHSM example, Windows/macOS coverage | triage section, templates and remote-HSM example live |
| 5 | p11lab example | when its images are eligible |

Upstream requests (section 5) are filed alongside phases 1-3.

## 10. Open questions

1. Is the split right: the action never provisions providers, p11lab does?
2. Order of phases 1-3.
3. Should the release-evidence attachment (4.5) be on by default for tag runs, or opt-in?
