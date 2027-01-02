#!/usr/bin/env bash
# Writes one Homebrew cask or formula of edamametechnologies/homebrew-tap for
# a published release, from a file already checked against its release
# (verified_release_assets.sh).
#
# Usage: homebrew_tap_publish.sh <template.rb> <path in the tap> <version>
#            <sha256> [<url>] [--remove <path in the tap>]...
#            [--resource <name> <url> <sha256>]...
#
#   <template.rb>  the repository's own cask or formula (homebrew/...); its
#                  version "...", sha256 "..." (and url "...", when <url> is
#                  given) lines are set.
#   --remove       a file of the tap to delete in the same commit (the
#                  posture formula a cask replaced).
#   --resource     the url and the sha256 of a `resource "<name>" do` block of
#                  the formula: a second file of the release, checked the
#                  same way. The other lines keep the values above.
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
  echo "Usage: $0 <template.rb> <path in the tap> <version> <sha256> [<url>] [--remove <path>]... [--resource <name> <url> <sha256>]..." >&2
  exit 2
fi
TEMPLATE="$1"
DEST="$2"
VERSION="$3"
SHA="$4"
shift 4
URL=""
if [ $# -gt 0 ] && [ "$1" != "--remove" ] && [ "$1" != "--resource" ]; then
  URL="$1"
  shift
fi
REMOVE=()
# One "name url sha256" line per resource.
RESOURCES=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--remove" ] && [ $# -ge 2 ]; then
    REMOVE+=("$2")
    shift 2
  elif [ "$1" = "--resource" ] && [ $# -ge 4 ]; then
    RESOURCES+="$2 $3 $4"$'\n'
    shift 4
  else
    echo "Unexpected argument: $1" >&2
    exit 2
  fi
done

fail() { echo "::error::$*" >&2; exit 1; }

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "not a version: ${VERSION}"
[[ "$SHA" =~ ^[0-9a-f]{64}$ ]] || fail "not a sha256: ${SHA}"
[ -f "$TEMPLATE" ] || fail "no template at ${TEMPLATE}"
while read -r name url sha rest; do
  [ -n "$name" ] || continue
  [[ "$url" =~ ^https://[^[:space:]\"]+$ && "$sha" =~ ^[0-9a-f]{64}$ && -z "$rest" ]] || fail "not a url and a sha256 for resource ${name}: ${url} ${sha}"
  grep -Eq "^[[:space:]]*resource \"${name}\" do\$" "$TEMPLATE" || fail "${TEMPLATE} has no resource \"${name}\""
done <<< "$RESOURCES"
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
# Inside a `resource "x" do` block the url and sha256 are the resource's.
printf '%s' "$RESOURCES" > "$WORK/resources"
awk -v list="$WORK/resources" -v version="$VERSION" -v sha="$SHA" -v url="$URL" '
  function set(key, value) {
    match($0, /^[[:space:]]*/)
    rest = substr($0, RLENGTH + 1)
    if (value != "" && rest ~ ("^" key " \".*\"")) {
      indent = substr($0, 1, RLENGTH)
      sub(/^[^"]*".*"/, "", rest)
      $0 = indent key " \"" value "\"" rest
    }
  }
  FILENAME == list { urls[$1] = $2; shas[$1] = $3; next }
  /^[[:space:]]*resource ".*" do$/ { inside = $2; gsub(/"/, "", inside) }
  inside != "" { set("url", urls[inside]); set("sha256", shas[inside]) }
  inside == "" { set("version", version); set("sha256", sha); set("url", url) }
  inside != "" && /^[[:space:]]*end$/ { inside = "" }
  { print }
' "$WORK/resources" "$TEMPLATE" > "$WORK/tap/$DEST"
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
# Posture and the CLI publish within the same minutes, and a push is refused
# when another landed since the clone. Each writes its own files: the commit
# goes on top of the new tip and is sent again. A conflict means that these
# very files changed meanwhile: refused, never merged.
attempt=1
until tap_git push -q origin HEAD; do
  [ "$attempt" -lt 5 ] || fail "the Homebrew tap refused the push ${attempt} times: ${DEST} was not updated"
  sleep $((attempt * 2))
  attempt=$((attempt + 1))
  tap_git fetch -q origin || continue
  if ! git rebase -q "@{upstream}" >&2; then
    git rebase --abort >/dev/null 2>&1 || true
    fail "the tap's ${DEST} was changed while this run wrote it: run the publication again"
  fi
done
echo "homebrew=written"
