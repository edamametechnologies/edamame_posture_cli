#!/usr/bin/env bash
# Download assets of a GitHub release and check each one against the
# release's SHA256SUMS and against the digest GitHub recorded at upload,
# failing closed. The package channels take only what this script checked.
#
# Usage:
#   verified_release_assets.sh [--prerelease-ok] [--sums-sha256 HEX]
#       <owner/repo> <tag> <dest-dir> <asset-name>...
#
#   --prerelease-ok    Accept a release that is still a prerelease (the
#                      installer tests of release_all.sh Phase 2 install the
#                      version by its tag before it is published). Without
#                      it the release must be published: neither a draft nor
#                      a prerelease (publish_channels.yml, Phase 3a).
#   --sums-sha256 HEX  The sha256 SHA256SUMS must have. release_all.sh
#                      passes the one of the release Phase 2 verified, so a
#                      SHA256SUMS replaced since is refused.
#
# Each asset is downloaded to <dest-dir>/<asset-name>; its sha256 must equal
# its line in the release's SHA256SUMS and the digest GitHub lists for it
# (a release asset without a digest is refused). SHA256SUMS itself must
# equal the digest GitHub lists for it. Prints one "<sha256>  <asset-name>"
# line per asset (sha256sum format) on stdout; everything else goes to
# stderr. Exit 1 on any mismatch, missing asset, unreadable release, or a
# release in the wrong state; 2 on usage.
#
# Requirements: bash, gh (GH_TOKEN with read access to the repository),
# sha256sum or shasum, awk.
set -euo pipefail

usage() {
  sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

PRERELEASE_OK=false
SUMS_SHA256=""
while [ $# -gt 0 ]; do
  case "$1" in
    --prerelease-ok) PRERELEASE_OK=true; shift ;;
    --sums-sha256)
      [ $# -ge 2 ] || usage
      SUMS_SHA256="$2"; shift 2 ;;
    --) shift; break ;;
    -*) usage ;;
    *) break ;;
  esac
done
[ $# -ge 4 ] || usage
REPO="$1"
TAG="$2"
DEST="$3"
shift 3

fail() { echo "verified_release_assets: $*" >&2; exit 1; }

if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
  fail "not an owner/repo: '${REPO}'"
fi
if ! printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
  fail "not a release tag vX.Y.Z: '${TAG}'"
fi
if [ -n "$SUMS_SHA256" ] && ! printf '%s' "$SUMS_SHA256" | grep -Eq '^[0-9a-f]{64}$'; then
  fail "--sums-sha256 is not a sha256: '${SUMS_SHA256}'"
fi
for name in "$@"; do
  case "$name" in
    ''|*/*|.*) fail "not an asset name: '${name}'" ;;
  esac
done

# From stdin, never by name: GNU sha256sum escapes a name that holds a
# backslash and starts its line with one ("\<hash>"), and on the Windows
# runners Git Bash's RUNNER_TEMP is a C:\ path (as edamame_app e3a04f98
# found for sentry-cli).
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum < "$1" | awk '{print $1}'
  else
    shasum -a 256 < "$1" | awk '{print $1}'
  fi
}

# The release's state and its assets' digests, in one read.
if ! LISTING=$(gh api "repos/${REPO}/releases/tags/${TAG}" \
     --jq '(if .draft then "draft" elif .prerelease then "prerelease" else "published" end),
           (.assets[] | [.name, (.digest // "")] | @tsv)'); then
  fail "release ${TAG} of ${REPO} could not be read"
fi
STATE=$(printf '%s\n' "$LISTING" | head -n 1)
case "$STATE" in
  published) ;;
  prerelease)
    [ "$PRERELEASE_OK" = true ] || fail "${REPO} ${TAG} is a prerelease: the package channels take a release only once it is published"
    ;;
  *) fail "${REPO} ${TAG} is ${STATE:-unreadable}" ;;
esac

# digest_of NAME: the hex sha256 GitHub lists for an asset, empty when none.
digest_of() {
  printf '%s\n' "$LISTING" | tail -n +2 | awk -F '\t' -v n="$1" '$1 == n { d = $2 } END { sub(/^sha256:/, "", d); print d }'
}

mkdir -p "$DEST"
download() {
  rm -f "${DEST}/$1"
  gh release download "$TAG" --repo "$REPO" --pattern "$1" --dir "$DEST" >&2 \
    || fail "${1}: not downloaded from ${REPO} ${TAG}"
  [ -s "${DEST}/$1" ] || fail "${1}: downloaded from ${REPO} ${TAG}, but empty"
}

# SHA256SUMS: GitHub's digest, the one release_all.sh verified (when given),
# and the downloaded bytes must all agree.
SUMS_DIGEST=$(digest_of SHA256SUMS)
[ -n "$SUMS_DIGEST" ] || fail "${REPO} ${TAG} lists no SHA256SUMS with a digest"
if [ -n "$SUMS_SHA256" ] && [ "$SUMS_DIGEST" != "$SUMS_SHA256" ]; then
  fail "SHA256SUMS of ${REPO} ${TAG} is ${SUMS_DIGEST}, not the ${SUMS_SHA256} Phase 2 verified: the release changed since"
fi
SUMS_DIR=$(mktemp -d)
trap 'rm -rf "$SUMS_DIR"' EXIT
rm -f "${SUMS_DIR}/SHA256SUMS"
gh release download "$TAG" --repo "$REPO" --pattern SHA256SUMS --dir "$SUMS_DIR" >&2 \
  || fail "SHA256SUMS: not downloaded from ${REPO} ${TAG}"
GOT=$(sha256_of "${SUMS_DIR}/SHA256SUMS")
[ "$GOT" = "$SUMS_DIGEST" ] || fail "SHA256SUMS downloaded from ${REPO} ${TAG} is ${GOT}, GitHub lists ${SUMS_DIGEST}"

for name in "$@"; do
  want=$(awk -v n="$name" '{ f = $2; sub(/^\*/, "", f) } f == n { print $1; exit }' "${SUMS_DIR}/SHA256SUMS" | tr 'A-F' 'a-f')
  [ -n "$want" ] || fail "${name}: not listed in the SHA256SUMS of ${REPO} ${TAG}"
  listed=$(digest_of "$name")
  [ -n "$listed" ] || fail "${name}: ${REPO} ${TAG} carries no such asset, or lists it without a digest"
  [ "$listed" = "$want" ] || fail "${name}: GitHub lists ${listed}, SHA256SUMS ${want}: the asset was replaced after SHA256SUMS was made"
  download "$name"
  got=$(sha256_of "${DEST}/${name}")
  [ "$got" = "$want" ] || fail "${name}: downloaded ${got}, SHA256SUMS ${want}"
  printf '%s  %s\n' "$got" "$name"
done
