#!/usr/bin/env bash
# Applies EVERY patches/*.patch to the pinned upstream bundler (Dockerfile BUNDLER_REPO /
# BUNDLER_REF) and runs the upstream typecheck build (`yarn lerna-tsc`), the same steps the
# Dockerfile builder stage runs. CI job `upstream-build` (REVIEWER-C2 on #19): a patch that
# applies but does not compile can never pass green again.
# Usage: scripts/upstream-build-check.sh [workdir]   (needs git, node >= 22 with corepack, bash)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${1:-$(mktemp -d)}
REPO=$(sed -n 's/^ARG BUNDLER_REPO=//p' "$ROOT/Dockerfile")
REF=$(sed -n 's/^ARG BUNDLER_REF=//p' "$ROOT/Dockerfile")
[ -n "$REPO" ] && [ -n "$REF" ] || { echo "cannot read BUNDLER_REPO/BUNDLER_REF from the Dockerfile" >&2; exit 2; }
mkdir -p "$WORK" && cd "$WORK"
rm -rf bundler && git init -q bundler && cd bundler
git remote add origin "$REPO"
git fetch -q --depth 1 origin "$REF"
git checkout -q --detach FETCH_HEAD
git submodule update --init --recursive --depth 1
# Every patch the Dockerfile copies must be listed there and apply here.
for p in "$ROOT"/patches/*.patch; do
  grep -q "COPY patches/$(basename "$p")" "$ROOT/Dockerfile" || { echo "patch $(basename "$p") is not applied by the Dockerfile" >&2; exit 3; }
  git apply --check "$p" && git apply "$p"
  echo "applied $(basename "$p")"
done
# ext/ holds Citrate source added to the upstream tree (new files only), as the Dockerfile copies it.
if [ -d "$ROOT/ext" ]; then
  grep -q "^COPY ext/ " "$ROOT/Dockerfile" || { echo "ext/ is not copied by the Dockerfile" >&2; exit 3; }
  ( cd "$ROOT/ext" && find . -type f ) | while read -r f; do
    if [ -e "$f" ]; then echo "ext/$f already exists upstream" >&2; exit 4; fi
  done
  cp -R "$ROOT/ext/." .
  echo "copied ext/ ($(cd "$ROOT/ext" && find . -type f | wc -l | tr -d ' ') files)"
fi
corepack enable >/dev/null 2>&1 || true
corepack prepare yarn@stable --activate >/dev/null
yarn install --immutable >/dev/null
( cd submodules/account-abstraction && yarn install --immutable >/dev/null && yarn hardhat compile >/dev/null && bash scripts/prepack-contracts-package.sh >/dev/null )
yarn hardhat-compile >/dev/null 2>&1 || true
yarn lerna-tsc
echo "upstream build OK with $(ls "$ROOT"/patches/*.patch | wc -l) patches at $REF"
