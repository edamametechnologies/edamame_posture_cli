#!/usr/bin/env bash
# Whether a release workflow run moves the stable package channels (apt
# "stable", the Alpine repository, the Homebrew tap, Chocolatey) itself.
#
# Usage: stable_channels_gate.sh <owner/repo> <tag> <assemble_as_prerelease>
#
# Prints "stable=true" or "stable=false" for $GITHUB_OUTPUT on stdout, the
# reason on stderr (as a workflow annotation).
#
#   assemble_as_prerelease true (release_all.sh Phase 1, and a dispatch's
#   default since 2.4.0): false. The channels take the release once it is
#   verified and published: release_all.sh Phase 3a dispatches
#   publish_channels.yml, which installs the files of the published release
#   after checking them against the SHA256SUMS Phase 2 verified.
#
#   assemble_as_prerelease false (a manual run that publishes as it builds,
#   as before 2.4.0): true when the release is published, false when it is
#   still a prerelease or a draft (an earlier run assembled it, and it waits
#   for its verification).
#
# Exit 1 when the release cannot be read, or its state is none of these: the
# run fails rather than guess.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "Usage: $0 <owner/repo> <tag> <assemble_as_prerelease>" >&2
  exit 2
fi
REPO="$1"
TAG="$2"
ASSEMBLE="$3"

if [ "$ASSEMBLE" = "true" ]; then
  echo "::notice::${TAG} is assembled as a prerelease: this run moves no stable package channel. Once the release is verified and published, publish_channels.yml (release_all.sh Phase 3a) publishes its files to them." >&2
  echo "stable=false"
  exit 0
fi
if ! STATE=$(gh api "repos/${REPO}/releases/tags/${TAG}" \
     --jq 'if .draft then "draft" elif .prerelease then "prerelease" else "published" end'); then
  echo "::error::Cannot read release ${TAG} of ${REPO}: not deciding whether the stable package channels move." >&2
  exit 1
fi
# A Windows runner's gh may end the line with a carriage return.
STATE="${STATE//$'\r'/}"
case "$STATE" in
  published)
    echo "stable=true"
    exit 0
    ;;
  prerelease | draft) ;;
  *)
    echo "::error::Release ${TAG} of ${REPO} answers an unknown state (${STATE:-nothing}): not deciding whether the stable package channels move." >&2
    exit 1
    ;;
esac
echo "::warning::${REPO} ${TAG} is a ${STATE}: this run moves no stable package channel (a release reaches them once it is published, through publish_channels.yml)." >&2
echo "stable=false"
