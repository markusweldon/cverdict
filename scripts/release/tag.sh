#!/usr/bin/env bash
# Usage: tag.sh <tag> <commit> [--dry-run]
# Tags <commit> as <tag> on GitHub. A tag already on that commit is fine (a re-run); a tag on
# another commit is an error. With --dry-run it only says what it would do.
set -euo pipefail
tag=$1
sha=$2
dry=${3:-}
here=$(dirname "$0")
code=0
at=$(bash "$here/tag-sha.sh" "$tag") || code=$?
case $code in
  0)
    if [ "$at" = "$sha" ]; then
      echo "::notice::$tag already marks $sha"
    elif [ "$dry" = --dry-run ]; then
      echo "$tag exists on $at: on merge the release is skipped"
    else
      echo "::error::$tag already exists on another commit ($at)"
      exit 1
    fi ;;
  3)
    if [ "$dry" = --dry-run ]; then
      echo "would tag $sha as $tag"
    else
      gh api "repos/$GITHUB_REPOSITORY/git/refs" -f ref="refs/tags/$tag" -f sha="$sha" >/dev/null
      echo "Tagged $sha as $tag"
    fi ;;
  *) exit 1 ;;
esac
