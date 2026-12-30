"""Which release is "the last one"? The tags and branches are named as in real projects."""

import random

import pytest
import versions
from packaging.version import Version

LINES = ["3.4.9", "3.5.0", "3.5.3", "3.5.10", "3.6.0", "3.6.1"]
OPENSSL = ["rsaref", "openssl-4.1.1", "openssl-4.2.0-alpha1", "openssl-3.5.4", "openssl-3.5.11",
           "openssl-3.6.0-beta2", "openssl-3.5.12-dev"]
NSS = ["NSS_3_9_RTM", "NSS_3_135_RTM", "NSS_3_135_1_RTM", "NSS_3_136_BETA1", "NSS_3_136_RTM",
       "NSS_4_RTM"]


def pick(tags, pattern="", current="", branch="", releases=()):
    return (versions.pick(list(releases), tags, pattern, current, branch) or {}).get("tag_name")


def release(tag, **extra):
    return {"tag_name": tag, "draft": False, "prerelease": False, **extra}


@pytest.mark.parametrize(
    ("branch", "chosen"),
    [
        ("3.5.x", "3.5.10"), ("3.5", "3.5.10"), ("v3.5.x", "3.5.10"), ("3.5.X", "3.5.10"),
        ("3.5-stable", "3.5.10"), ("v3.5-lts", "3.5.10"), ("stable-3.5", "3.5.10"),
        ("release/3.5", "3.5.10"), ("releases/v3.5.x", "3.5.10"), ("Release_3_5", "3.5.10"),
        ("release-branch-3.5", "3.5.10"), ("RELENG_3_5", "3.5.10"), ("support/3.5.x", "3.5.10"),
        ("maint-3.5", "3.5.10"), ("maintenance/3.5.x", "3.5.10"), ("version/3.5", "3.5.10"),
        ("release/3.6.0", "3.6.0"), ("hotfix/3.5.4", "3.5.3"), ("3.x", "3.6.1"),
        ("3.7.x", "3.6.1"), ("4.0.x", "3.6.1"),  # no release of its own yet
        ("3.3.x", None), ("2.x", None),  # each release is newer
        # Not the branch of a version:
        ("main", "3.6.1"), ("master", "3.6.1"), ("fix-3.5-crash", "3.6.1"), ("release/3", "3.6.1"),
        ("release-notes", "3.6.1"), ("dependabot/pip/ruff-3.5", "3.6.1"), ("feature/3.5x", "3.6.1"),
        ("63-test-with-ejbca", "3.6.1"), ("3", "3.6.1"), ("", "3.6.1"),
    ],
)
def test_the_branch_of_a_version_is_compared_with_its_own_releases(branch, chosen):
    assert pick(LINES, branch=branch) == chosen


@pytest.mark.parametrize(
    ("current", "pattern", "chosen"),
    [
        ("3.5.11", "", "3.5.10"), ("v3.5.11", "", "3.5.10"), ("3.5.11-rc1", "", "3.5.10"),
        ("3.6.0", "", "3.5.10"), ("v3.6.0", "", "3.5.10"), ("3.6", "", "3.5.10"),
        ("3.6.2", "", "3.6.1"), ("4.0.0", "", "3.6.1"), ("3.4.9", "", None),
        ("3.5.11", "*", "3.5.10"), ("3.5.11", "3.*", "3.5.10"),
        ("3.5.11", "3.6.*", "3.6.1"), ("3.5.11", "3.4.9", "3.4.9"),  # as the user says
        ("v3", "", "3.6.1"), ("nightly", "", "3.6.1"),  # tags that move
    ],
)
def test_a_new_tag_is_compared_with_the_release_below_it(current, pattern, chosen):
    # The tag of the run does not say anything about a branch.
    assert pick(LINES, pattern, current, branch=current) == chosen


@pytest.mark.parametrize(
    ("tags", "pattern", "branch", "chosen"),
    [
        (OPENSSL, "", "openssl-3.5", None),  # no plain version: the user has to give the form
        (OPENSSL, "openssl-*", "master", "openssl-4.1.1"),
        (OPENSSL, "openssl-*", "openssl-3.5", "openssl-3.5.11"),
        (OPENSSL, "openssl-*", "3.5.x", "openssl-3.5.11"),
        (OPENSSL, "openssl-3.5.*", "master", "openssl-3.5.11"),
        (OPENSSL, "openssl-3.5.4", "master", "openssl-3.5.4"),
        (OPENSSL, "openssl-3.5.*", "openssl-4.1", "openssl-3.5.11"),
        (OPENSSL, "openssl-*-beta*", "master", "openssl-3.6.0-beta2"),
        (NSS, "NSS_*_RTM", "default", "NSS_4_RTM"),
        (NSS, "NSS_3_*_RTM", "default", "NSS_3_136_RTM"),
        (NSS, "NSS_*_RTM", "NSS_3_135_BRANCH", "NSS_3_135_1_RTM"),
        (["v2.2.0-stable", "v2.10.0-stable", "v2.11.0-rc1"], "v*", "master", "v2.10.0-stable"),
        (["cosmian-kms-5.9.0", "cosmian-kms-5.31.0"], "cosmian-kms-*", "develop",
         "cosmian-kms-5.31.0"),
        # A number in the name of the project is no version.
        (["pkcs11-mod-v2", "pkcs11-mod-v2.1.0", "pkcs11-mod-v2.1.0-rc1"], "pkcs11-mod-*", "main",
         "pkcs11-mod-v2.1.0"),
        (["engines-8", "engines-10", "v11.0"], "engines-*", "main", "engines-10"),
        (["build-2026-11-31", "build-2026-12-30"], "build-*", "main", "build-2026-12-30"),
        (["1.0.X", "2025.12.30", "2025.9.1"], "", "main", "2025.12.30"),
        (LINES, "3.6.*", "3.5.x", "3.6.1"),
        (LINES, "v9*", "main", None),
        ([], "", "main", None),
    ],
)
def test_a_pattern_gives_the_form_or_the_version(tags, pattern, branch, chosen):
    for _ in range(3):
        assert pick(tags, pattern, branch=branch) == chosen
        tags = random.sample(tags, len(tags))


def test_a_number_alone_is_a_version_when_the_project_counts_so():
    assert pick(["engines-8", "engines-9", "engines-10"], "engines-*", "engines-9") == "engines-8"


def test_the_tag_that_moves_is_not_taken_for_the_release():
    assert pick(["v2", "v2.0.0"], "v*") == "v2.0.0"
    assert pick(["v2.0.0", "v2"], "v*") == "v2.0.0"
    assert pick(["v2", "v2.0.0", "v1.9.0"], "v*", "v2.0.1") == "v2.0.0"
    assert pick(["v2", "v1.9.0"], "v*", "v2.0.0") == "v1.9.0"


def test_drafts_and_prereleases():
    marked = [release("3.6.2", prerelease=True), release("3.7.0", draft=True)]
    tags = [*LINES, "3.6.2", "3.7.0"]
    assert pick(tags, releases=marked) == "3.6.1"
    assert pick(tags, "3.*", releases=marked) == "3.6.1"
    assert pick(tags, "3.6.2", releases=marked) == "3.6.2"  # named exactly
    assert pick(tags, "3.7.0", releases=marked) is None
    early = [release("4.0.0-rc1", prerelease=True), release("4.0.0-rc2", prerelease=True)]
    assert pick([], "4.0.0-rc*", releases=early) == "4.0.0-rc2"


def test_the_release_is_returned_with_its_files():
    one = release("3.6.1", assets=[{"name": "a"}])
    assert versions.pick([one], LINES, "", "") is one


@pytest.mark.parametrize("word", ["alpha1", "beta2", "rc1", "pre3", "dev", "preview.1", "a1", "b2"])
def test_a_version_before_its_release(word):
    for sign in ("-", ".", "_", ""):
        early = f"v1.10.0{sign}{word}"
        assert pick(["v1.9.0", early, "v1.10.0"], "v*") == "v1.10.0"
        assert pick(["v1.9.0", early], "v*") == "v1.9.0", early


def test_a_word_that_only_ends_like_an_early_version_is_a_release():
    assert pick(["v1.9.0-march1", "v1.10.0-march1", "v1.8.0-stable"], "v*") == "v1.10.0-march1"


def test_the_order_is_that_of_the_library_packaging():
    chance = random.Random(7)
    names = {
        ".".join(
            str(chance.choice([0, 1, 2, 9, 10, 11, 100])) for _ in range(chance.choice([2, 3, 4]))
        )
        + chance.choice(["", "", "", "rc1", "rc2", "a1", "b1", "rc10"])
        for _ in range(500)
    }
    for one in names:
        for other in chance.sample(sorted(names), 40):
            ours = versions.key(one) < versions.key(other)
            assert ours == (Version(one) < Version(other)), (one, other)


def test_each_choice_is_the_highest_that_is_allowed():
    """Against a second and simple way to say the rule, with the library."""
    chance = random.Random(11)
    for _ in range(3000):
        tags = list({
            f"{chance.randint(1, 3)}.{chance.randint(0, 11)}.{chance.randint(0, 11)}"
            + chance.choice(["", "", "", "-rc1"])
            for _ in range(chance.randint(0, 12))
        })
        major, minor = chance.randint(1, 3), chance.randint(0, 11)
        final = [Version(t) for t in tags if "rc" not in t]
        in_line = [v for v in final if v.release[:2] <= (major, minor)]
        assert pick(tags, branch=f"{major}.{minor}.x") == (str(max(in_line)) if in_line else None)
        new = Version(f"{major}.{minor}.5")
        below = [v for v in final if v < new]
        assert pick(tags, current=f"v{new}") == (str(max(below)) if below else None)
        assert pick(tags, branch="main") == (str(max(final)) if final else None)


@pytest.mark.parametrize(
    "odd",
    ["", "v", "-", "...", "x" * 5000, "1." * 3000, "v1.2.\u0663", "\u0663.1", "1" * 6000 + ".0"],
)
def test_odd_names_do_no_harm(odd):
    assert pick([odd, "1.2.3"], "1.2.3", odd, odd) == "1.2.3"
    versions.pick([], [odd, "1.2.3"], "", odd, odd)
    versions.pick([], [odd, "1.2.3"], odd, "", odd)
