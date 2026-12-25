#!/usr/bin/env bash
# Offline tests of .github/scripts/verified_release_assets.sh: a fake gh
# answers from a release fixture built here; jq applies the script's --jq.
#
#   bash tests/release/verified_release_assets_test.sh
#
# Needs bash, jq, and sha256sum or shasum. The same file is in edamame_cli,
# edamame_helper and edamame_app (keep them identical).
set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$REPO_ROOT/.github/scripts/verified_release_assets.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
not_ok() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; }

if ! command -v jq >/dev/null 2>&1; then
    echo "jq is required" >&2
    exit 2
fi
sha() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# The fake gh: `gh api <path> --jq <filter>` answers $FAKE/release.json
# (status 1 when it is missing), `gh release download <tag> --repo <r>
# --pattern <name> --dir <d>` copies $FAKE/assets/<name>.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/gh" <<'GH'
#!/usr/bin/env bash
set -u
case "$1 ${2:-}" in
  "api "*)
    filter=""
    while [ $# -gt 0 ]; do
      [ "$1" = --jq ] && { filter="$2"; shift; }
      shift
    done
    [ -f "$FAKE/release.json" ] || { echo "HTTP 404" >&2; exit 1; }
    jq -r "$filter" "$FAKE/release.json"
    ;;
  "release download")
    name="" dir=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --pattern) name="$2"; shift ;;
        --dir) dir="$2"; shift ;;
      esac
      shift
    done
    [ -f "$FAKE/assets/$name" ] || { echo "no asset $name" >&2; exit 1; }
    mkdir -p "$dir"
    cp "$FAKE/assets/$name" "$dir/$name"
    ;;
  *) echo "fake gh: unexpected $*" >&2; exit 3 ;;
esac
GH
chmod +x "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH"
export FAKE="$WORK/fake"

# A release with two packages and its SHA256SUMS. Options:
#   --prerelease / --draft, --no-digest NAME, --replace NAME (the asset is
#   replaced after SHA256SUMS was made: GitHub lists the new digest).
make_release() {
    local pre=false draft=false no_digest="" replace=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --prerelease) pre=true ;;
            --draft) draft=true ;;
            --no-digest) no_digest="$2"; shift ;;
            --replace) replace="$2"; shift ;;
        esac
        shift
    done
    rm -rf "$FAKE"
    mkdir -p "$FAKE/assets"
    printf 'deb bytes\n' > "$FAKE/assets/pkg_1.2.3-1_amd64.deb"
    printf 'apk bytes\n' > "$FAKE/assets/pkg-1.2.3-r1-x86_64.apk"
    (cd "$FAKE/assets" && for f in pkg_1.2.3-1_amd64.deb pkg-1.2.3-r1-x86_64.apk; do printf '%s  %s\n' "$(sha "$f")" "$f"; done) > "$FAKE/assets/SHA256SUMS"
    if [ -n "$replace" ]; then
        printf 'rebuilt bytes\n' > "$FAKE/assets/$replace"
    fi
    local assets="" f d
    for f in SHA256SUMS pkg_1.2.3-1_amd64.deb pkg-1.2.3-r1-x86_64.apk; do
        d="\"sha256:$(sha "$FAKE/assets/$f")\""
        [ "$f" = "$no_digest" ] && d=null
        assets="${assets:+$assets,}{\"name\":\"$f\",\"digest\":$d}"
    done
    printf '{"tag_name":"v1.2.3","draft":%s,"prerelease":%s,"assets":[%s]}\n' "$draft" "$pre" "$assets" > "$FAKE/release.json"
}

run() {
    OUT="$WORK/out"; ERR="$WORK/err"
    rm -rf "$WORK/dest"
    RC=0
    bash "$SCRIPT" "$@" > "$OUT" 2> "$ERR" || RC=$?
}
expect() {
    local label="$1" want_rc="$2" pattern="$3"
    if [ "$RC" -eq "$want_rc" ] && grep -q -- "$pattern" "$OUT" "$ERR"; then
        ok "$label"
    else
        not_ok "$label (status $RC, wanted $want_rc and '$pattern'): $(cat "$ERR")"
    fi
}

DEB=pkg_1.2.3-1_amd64.deb
APK=pkg-1.2.3-r1-x86_64.apk

make_release
SUMS_SHA=$(sha "$FAKE/assets/SHA256SUMS")
run edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB" "$APK"
expect "a published release: both assets verified" 0 "$(sha "$FAKE/assets/$DEB")  $DEB"
if [ -s "$WORK/dest/$DEB" ] && [ -s "$WORK/dest/$APK" ]; then ok "the assets are in the destination"; else not_ok "the assets are in the destination"; fi
if [ "$(wc -l < "$OUT" | tr -d ' ')" = 2 ]; then ok "one sha256sum line per asset"; else not_ok "one sha256sum line per asset ($(cat "$OUT"))"; fi

run --sums-sha256 "$SUMS_SHA" edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB"
expect "the SHA256SUMS Phase 2 verified" 0 "$DEB"

run --sums-sha256 "$(printf '%064d' 0)" edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB"
expect "another SHA256SUMS than the verified one is refused" 1 "the release changed since"
if [ ! -e "$WORK/dest/$DEB" ]; then ok "nothing downloaded when SHA256SUMS changed"; else not_ok "nothing downloaded when SHA256SUMS changed"; fi

make_release --prerelease
run edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB"
expect "a prerelease is refused for the package channels" 1 "is a prerelease"
run --prerelease-ok edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB"
expect "--prerelease-ok takes a prerelease" 0 "$DEB"

make_release --draft
run --prerelease-ok edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB"
expect "a draft is refused" 1 "is draft"

make_release --replace "$DEB"
run edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB"
expect "an asset replaced after SHA256SUMS is refused" 1 "replaced after SHA256SUMS"

make_release --no-digest "$APK"
run edamametechnologies/x v1.2.3 "$WORK/dest" "$APK"
expect "an asset without a GitHub digest is refused" 1 "without a digest"

make_release --no-digest SHA256SUMS
run edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB"
expect "a SHA256SUMS without a digest is refused" 1 "no SHA256SUMS with a digest"

make_release
run edamametechnologies/x v1.2.3 "$WORK/dest" pkg-9.9.9.deb
expect "an asset SHA256SUMS does not list is refused" 1 "not listed in the SHA256SUMS"

make_release
printf 'tampered\n' > "$FAKE/assets/$DEB.tmp"
# GitHub and SHA256SUMS agree, the bytes served differ.
mv "$FAKE/assets/$DEB.tmp" "$FAKE/assets/$DEB"
run edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB"
expect "a download that matches neither is refused" 1 "downloaded"

# The Windows runners: Git Bash's RUNNER_TEMP is a C:\ path, and GNU
# sha256sum starts its line with "\" for a name holding a backslash.
# The fake below behaves as GNU's does, whatever this host's
# sha256sum is; the script must hash from stdin.
mkdir -p "$WORK/gnubin"
REAL_SHA256SUM=$(command -v sha256sum || true)
export REAL_SHA256SUM
cat > "$WORK/gnubin/sha256sum" <<'GNU'
#!/usr/bin/env bash
hash_stdin() {
    if [ -n "$REAL_SHA256SUM" ]; then "$REAL_SHA256SUM" | awk '{print $1}'; else shasum -a 256 | awk '{print $1}'; fi
}
if [ $# -eq 0 ]; then printf '%s  -\n' "$(hash_stdin)"; exit 0; fi
h=$(hash_stdin < "$1") || exit 1
case "$1" in
    *\\*) printf '\\%s  %s\n' "$h" "$1" ;;
    *) printf '%s  %s\n' "$h" "$1" ;;
esac
GNU
chmod +x "$WORK/gnubin/sha256sum"
make_release
WINDEST="$WORK/C:\\a\\_temp\\choco"
OUT="$WORK/out"; ERR="$WORK/err"
RC=0
PATH="$WORK/gnubin:$PATH" bash "$SCRIPT" edamametechnologies/x v1.2.3 "$WINDEST" "$DEB" > "$OUT" 2> "$ERR" || RC=$?
expect "a destination holding a backslash (the Windows runners)" 0 "$(sha "$FAKE/assets/$DEB")  $DEB"
if PATH="$WORK/gnubin:$PATH" sha256sum "$WINDEST/$DEB" | grep -q '^\\'; then
    ok "the fake sha256sum escapes as GNU's does"
else
    not_ok "the fake sha256sum escapes as GNU's does"
fi

rm -rf "$FAKE"
run edamametechnologies/x v1.2.3 "$WORK/dest" "$DEB"
expect "a release that cannot be read is refused" 1 "could not be read"

make_release
run edamametechnologies/x 1.2.3 "$WORK/dest" "$DEB"
expect "a tag without its v is refused" 1 "not a release tag"
run edamametechnologies/x v1.2.3 "$WORK/dest" "../$DEB"
expect "an asset name with a path is refused" 1 "not an asset name"
run edamametechnologies/x v1.2.3 "$WORK/dest"
expect "no asset is a usage error" 2 "Usage"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
