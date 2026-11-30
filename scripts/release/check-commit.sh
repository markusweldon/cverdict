#!/usr/bin/env bash
# Usage: check-commit.sh <commit> <tag> <package dir>
# For a backfill (tagging a version that was published before it had a tag): checks that <commit>
# is on origin/main and that its <package dir>/package.json has the tag's version, then prints
# the full commit SHA. Needs the full history (actions/checkout with fetch-depth: 0).
set -euo pipefail
commit=$1
tag=$2
dir=$3
sha=$(git rev-parse --verify --quiet "$commit^{commit}") || { echo "::error::$commit is not a commit in this repository" >&2; exit 1; }
if ! git merge-base --is-ancestor "$sha" origin/main; then
  echo "::error::$sha is not on main" >&2
  exit 1
fi
version=$(git show "$sha:$dir/package.json" | jq -r .version)
if [ "${tag##*-v}" != "$version" ]; then
  echo "::error::$dir/package.json at $sha is version $version, not ${tag##*-v}" >&2
  exit 1
fi
echo "$sha"
