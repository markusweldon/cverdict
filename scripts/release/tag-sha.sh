#!/usr/bin/env bash
# Usage: tag-sha.sh <tag>
# Prints the commit a tag points at and exits 0, or exits 3 when there is no such tag. Any other
# failure (no token, network, rate limit) exits 1, so it is never taken for "no tag".
# gh api prints the error body on stdout for a missing ref, so the answer comes from its exit
# status and the HTTP status, never from what it printed.
set -euo pipefail
tag=$1
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}
if body=$(gh api "repos/$repo/git/ref/tags/$tag" 2>/dev/null); then
  jq -er .object.sha <<<"$body"
  exit 0
fi
if jq -e '.status == "404"' <<<"$body" >/dev/null 2>&1; then
  exit 3
fi
echo "::error::could not look up tag $tag: ${body:-no answer from gh}" >&2
exit 1
