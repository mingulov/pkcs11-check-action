#!/usr/bin/env bash
# Create a "hidden fork" of pqctoday-hsm for dogfooding this action:
# a plain copy under your own account with NO GitHub fork relationship,
# so experiments (extra workflows, force-pushes) stay private and never
# pollute the upstream repo with fork noise. No PRs back are expected
# from it; delete it when the action is validated.
#
# Usage:
#   1. Create an EMPTY repo on GitHub (no README/license/gitignore),
#      e.g. mingulov/pqctoday-hsm-action-test (private recommended).
#   2. ./.github/scripts/create-test-mirror.sh git@github.com:mingulov/pqctoday-hsm-action-test.git
#
# The script clones pqctoday-hsm, adds .github/workflows/pkcs11-check.yml
# from examples/two-backends.yml on a branch, and pushes everything.
set -euo pipefail

TARGET_URL="${1:?usage: create-test-mirror.sh <git-url-of-empty-repo>}"
BRANCH="pkcs11-check-action-test"
WORK="$(mktemp -d)"

cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

ACTION_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EXAMPLE="$ACTION_REPO/examples/two-backends.yml"
test -f "$EXAMPLE" || { echo "example workflow not found: $EXAMPLE"; exit 1; }

echo "==> cloning pqctoday-hsm ..."
git clone --quiet git@github.com:pqctoday-org/pqctoday-hsm.git "$WORK/hsm"
cd "$WORK/hsm"
git checkout --quiet -b "$BRANCH"

echo "==> adding pkcs11-check workflow ..."
mkdir -p .github/workflows
cp "$EXAMPLE" .github/workflows/pkcs11-check.yml
# Dogfood the moving branch until the first tagged release; pin @v1 afterwards.
sed -i -e 's|mingulov/pkcs11-check-action@v1|mingulov/pkcs11-check-action@main|' \
  -e 's|mingulov/pkcs11-check-action/compare@v1|mingulov/pkcs11-check-action/compare@main|' \
  .github/workflows/pkcs11-check.yml
git add .github/workflows/pkcs11-check.yml
git -c user.name="${GIT_AUTHOR_NAME:-$(git config user.name)}" \
    -c user.email="${GIT_AUTHOR_EMAIL:-$(git config user.email)}" \
    commit --quiet -m "CI: dogfood mingulov/pkcs11-check-action (C++ vs Rust engines)"

echo "==> pushing to $TARGET_URL ..."
git remote remove origin
git remote add origin "$TARGET_URL"
git push --quiet -u origin "$BRANCH" main 2>/dev/null || git push --quiet -u origin "$BRANCH"

echo
echo "Done. Next steps:"
echo "  1. On GitHub, set the default branch to '$BRANCH' (or merge it to main)."
echo "  2. Check the Actions tab - the 'pkcs11-check' workflow should be running."
echo "  3. Point the example at your action ref while iterating"
echo "     (mingulov/pkcs11-check-action@main and .../compare@main), then pin @v1 for release."
