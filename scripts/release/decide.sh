#!/usr/bin/env bash
# Usage: decide.sh <tag prefix> <package dir>
# Names the release tag from <package dir>/package.json ("check" and cli/ give check-v0.1.2) and
# says whether it is new: release=true when no such tag exists on origin, false when it does.
# Writes tag= and release= to $GITHUB_OUTPUT (stdout when unset). Fails if the tags cannot be listed.
set -euo pipefail
prefix=$1
dir=$2
out=${GITHUB_OUTPUT:-/dev/stdout}
version=$(jq -r .version "$dir/package.json")
tag="$prefix-v$version"
echo "tag=$tag" >>"$out"
code=0
git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null || code=$?
case $code in
  0) echo "::notice::$tag already exists: nothing to release"; echo "release=false" >>"$out" ;;
  2) echo "$tag is new"; echo "release=true" >>"$out" ;;
  *) echo "::error::could not list the tags on origin (git exit $code)"; exit 1 ;;
esac
