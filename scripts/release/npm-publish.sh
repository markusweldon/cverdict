#!/usr/bin/env bash
# Usage: npm-publish.sh <tarball> [--dry-run]
# Publishes a packed tarball to npm unless that name@version is already there (a re-run, or a
# first version published by hand). With --dry-run, npm checks the package, uploads nothing, and
# the script says what a merge would do.
set -euo pipefail
tarball=$1
dry=${2:-}
spec=$(tar -xzOf "$tarball" package/package.json | jq -r '"\(.name)@\(.version)"')
there=$(npm view "$spec" version 2>/dev/null || true)
case $tarball in /* | ./*) ;; *) tarball="./$tarball" ;; esac # a bare "pkg/x.tgz" reads as a GitHub repo to npm
if [ "$dry" = --dry-run ]; then
  # npm refuses even a dry run over a published version, so that one is only reported.
  if [ -n "$there" ]; then
    echo "$spec is already on npm: on merge nothing is published"
  else
    npm publish "$tarball" --access public --dry-run
    echo "would publish $spec"
  fi
  exit 0
fi
if [ -n "$there" ]; then
  echo "::notice::$spec is already on npm: nothing to publish"
  exit 0
fi
npm publish "$tarball" --access public
