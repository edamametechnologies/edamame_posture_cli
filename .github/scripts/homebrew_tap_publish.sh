#!/usr/bin/env bash
# Writes one Homebrew cask or formula of edamametechnologies/homebrew-tap for
# a published release, from a file already checked against its release
# (verified_release_assets.sh).
#
# Usage: homebrew_tap_publish.sh <template.rb> <path in the tap> <version>
#            <sha256> [<url>] [--remove <path in the tap>]...
#
#   <template.rb>  the repository's own cask or formula (homebrew/...); its
#                  version "...", sha256 "..." (and url "...", when <url> is
#                  given) lines are set.
#   --remove       a file of the tap to delete in the same commit (the
#                  posture formula a cask replaced).
#
# Environment: TAP_TOKEN, a token that can push to the tap; TAP_REPO
# (default edamametechnologies/homebrew-tap; the tests give a local path).
#
# The tap never moves backwards and is never rewritten in place: the same
# version with the same sha256 is unchanged (a re-run changes nothing), the
# same version with another sha256 or a newer version is refused. Prints
# "homebrew=<written|unchanged>". Keep this file identical in edamame_posture
# and edamame_cli.
set -euo pipefail

if [ $# -lt 4 ]; then
  echo "Usage: $0 <template.rb> <path in the tap> <version> <sha256> [<url>] [--remove <path>]..." >&2
  exit 2
fi
TEMPLATE="$1"
DEST="$2"
VERSION="$3"
SHA="$4"
shift 4
URL=""
if [ $# -gt 0 ] && [ "$1" != "--remove" ]; then
  URL="$1"
  shift
fi
REMOVE=()
while [ $# -gt 0 ]; do
  [ "$1" = "--remove" ] && [ $# -ge 2 ] || { echo "Unexpected argument: $1" >&2; exit 2; }
  REMOVE+=("$2")
  shift 2
done

fail() { echo "::error::$*" >&2; exit 1; }

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "not a version: ${VERSION}"
[[ "$SHA" =~ ^[0-9a-f]{64}$ ]] || fail "not a sha256: ${SHA}"
[ -f "$TEMPLATE" ] || fail "no template at ${TEMPLATE}"
TAP_REPO="${TAP_REPO:-edamametechnologies/homebrew-tap}"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export GIT_TERMINAL_PROMPT=0
# git reads the token through a credential helper, from this process's
# environment. The empty helper first drops the others (the keychain's
# included).
tap_git() {
  # shellcheck disable=SC2016  # the helper's shell expands $1 and $TAP_TOKEN
  git -c credential.helper= \
    -c 'credential.helper=!f() { test "$1" = get || exit 0; echo username=oauth2; echo "password=$TAP_TOKEN"; }; f' "$@"
}
if [ -d "$TAP_REPO" ]; then
  git clone -q "$TAP_REPO" "$WORK/tap"
else
  [ -n "${TAP_TOKEN:-}" ] || fail "TAP_TOKEN is not set: the Homebrew tap was not updated"
  export TAP_TOKEN
  tap_git clone -q "https://github.com/${TAP_REPO}.git" "$WORK/tap"
fi

# The value of a `key "value"` line of a Ruby cask or formula.
rb_value() { sed -n "s/^[[:space:]]*$1 \"\\([^\"]*\\)\".*/\\1/p" "$2" | head -n 1; }

if [ -f "$WORK/tap/$DEST" ]; then
  have_ver=$(rb_value version "$WORK/tap/$DEST")
  have_sha=$(rb_value sha256 "$WORK/tap/$DEST")
  if [ "$have_ver" = "$VERSION" ]; then
    [ "$have_sha" = "$SHA" ] || fail "the tap's ${DEST} is ${VERSION} with sha256 ${have_sha}, not the verified ${SHA}: not rewriting a published version"
    echo "homebrew=unchanged"
    exit 0
  fi
  if [[ "$have_ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
     && [ "$(printf '%s\n%s\n' "$have_ver" "$VERSION" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" = "$have_ver" ]; then
    fail "the tap's ${DEST} is ${have_ver}, newer than ${VERSION}: the tap never moves backwards"
  fi
fi

mkdir -p "$(dirname "$WORK/tap/$DEST")"
sed -e "s|^\\([[:space:]]*\\)version \".*\"|\\1version \"${VERSION}\"|" \
    -e "s|^\\([[:space:]]*\\)sha256 \".*\"|\\1sha256 \"${SHA}\"|" \
    "$TEMPLATE" > "$WORK/tap/$DEST"
if [ -n "$URL" ]; then
  sed -e "s|^\\([[:space:]]*\\)url \".*\"|\\1url \"${URL}\"|" "$WORK/tap/$DEST" > "$WORK/rb.tmp"
  mv "$WORK/rb.tmp" "$WORK/tap/$DEST"
fi
[ "$(rb_value version "$WORK/tap/$DEST")" = "$VERSION" ] || fail "${TEMPLATE} carries no version line"
[ "$(rb_value sha256 "$WORK/tap/$DEST")" = "$SHA" ] || fail "${TEMPLATE} carries no sha256 line"
for path in ${REMOVE[@]+"${REMOVE[@]}"}; do
  rm -f "$WORK/tap/$path"
done

cd "$WORK/tap"
git config user.name "EDAMAME Bot"
git config user.email "bot@edamame.tech"
git add -A
if git diff --cached --quiet; then
  echo "homebrew=unchanged"
  exit 0
fi
git commit -q -m "Update $(basename "$DEST" .rb) to ${VERSION}"
tap_git push -q origin HEAD
echo "homebrew=written"
