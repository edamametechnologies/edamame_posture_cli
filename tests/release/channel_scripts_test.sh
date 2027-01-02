#!/usr/bin/env bash
# Offline tests of the stable-channel writers publish_channels.yml runs:
# .github/scripts/apt_stable_publish.sh (deb-s3, dpkg-deb and dpkg are
# stand-ins; the suite's index is a local file), homebrew_tap_publish.sh
# (a local tap repository) and stable_channels_gate.sh (a fake gh).
#
#   bash tests/release/channel_scripts_test.sh
#
# The same file is in edamame_cli (keep them identical).
set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPTS="$REPO_ROOT/.github/scripts"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
not_ok() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; }
sha() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | awk '{print $1}'; else shasum -a 256 < "$1" | awk '{print $1}'; fi
}
run() {
    RC=0
    "$@" > "$WORK/out" 2> "$WORK/err" || RC=$?
}
expect() {
    local label="$1" want_rc="$2" pattern="$3"
    if [ "$RC" -eq "$want_rc" ] && grep -q -- "$pattern" "$WORK/out" "$WORK/err"; then
        ok "$label"
    else
        not_ok "$label (status $RC, wanted $want_rc and '$pattern'): $(cat "$WORK/out" "$WORK/err")"
    fi
}

# --- apt_stable_publish.sh ---------------------------------------------------
# A .deb is a text file "Package Version Architecture"; dpkg-deb -f reads it.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/dpkg-deb" <<'S'
#!/usr/bin/env bash
read -r p v a < "$2"
case "$3" in Package) echo "$p" ;; Version) echo "$v" ;; Architecture) echo "$a" ;; esac
S
cat > "$WORK/bin/dpkg" <<'S'
#!/usr/bin/env bash
# dpkg --compare-versions A gt B
[ "$1" = --compare-versions ] && [ "$3" = gt ] || exit 2
[ "$2" != "$4" ] && [ "$(printf '%s\n%s\n' "$2" "$4" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" = "$2" ]
S
# deb-s3 logs its arguments and writes the local suite as the real one
# does: the pool file, the architecture's Packages and Packages.gz (other
# packages' entries kept), then Release, InRelease and Release.gpg.
# FAKE_DEBS3_BREAK=packages leaves a Release whose hash does not match
# Packages (two unlocked writers), =inrelease an InRelease of another
# Release, =pool a pool file of the deb's size that is not the deb.
cat > "$WORK/bin/apt-fake-release" <<'S'
#!/usr/bin/env bash
# Writes Release, InRelease and Release.gpg over the suite's Packages files.
set -eu
dist="$APT_REPO_URL/dists/stable"
hash() { if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | awk '{print $1}'; else shasum -a 256 < "$1" | awk '{print $1}'; fi; }
if [ "${1:-}" = --recompress ]; then
  for f in "$dist"/main/binary-*/Packages; do gzip -nc "$f" > "$f.gz"; done
fi
{
  printf 'Origin: edamame.tech\nSuite: stable\nCodename: stable\nSHA256:\n'
  for f in "$dist"/main/binary-*/Packages "$dist"/main/binary-*/Packages.gz; do
    [ -f "$f" ] || continue
    printf ' %s %s %s\n' "$(hash "$f")" "$(wc -c < "$f" | tr -d ' ')" "${f#"$dist"/}"
  done
} > "$dist/Release"
# An InRelease of an older Release: its first line differs.
skip=0
[ "${FAKE_DEBS3_BREAK:-}" = inrelease ] && skip=1
{
  printf -- '-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n'
  sed 's/^-/- -/' "$dist/Release" | awk -v s="$skip" 'NR > s' 
  printf -- '-----BEGIN PGP SIGNATURE-----\n\nfake\n-----END PGP SIGNATURE-----\n'
} > "$dist/InRelease"
printf 'fake signature\n' > "$dist/Release.gpg"
S
cat > "$WORK/bin/deb-s3" <<'S'
#!/usr/bin/env bash
set -eu
printf 'deb-s3 %s\n' "$*" >> "$UPLOAD_LOG"
[ "$1" = upload ] || exit 0
for a in "$@"; do case "$a" in *.deb) deb="$a" ;; esac; done
read -r p v a < "$deb"
hash() { if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | awk '{print $1}'; else shasum -a 256 < "$1" | awk '{print $1}'; fi; }
md5h() { if command -v md5sum >/dev/null 2>&1; then md5sum < "$1" | awk '{print $1}'; else md5 -q < "$1"; fi; }
fn="pool/main/$(printf %s "$p" | cut -c1)/${p}/${p}_${v}_${a}.deb"
dir="$APT_REPO_URL/dists/stable/main/binary-$a"
mkdir -p "$APT_REPO_URL/${fn%/*}" "$dir"
cp "$deb" "$APT_REPO_URL/$fn"
[ "${FAKE_DEBS3_BREAK:-}" = pool ] && tr 'a-z' 'A-Z' < "$deb" > "$APT_REPO_URL/$fn"
touch "$dir/Packages"
awk -v p="$p" 'BEGIN { RS = ""; ORS = "\n\n" } { keep = 1; n = split($0, l, "\n"); for (i = 1; i <= n; i++) if (l[i] == "Package: " p) keep = 0; if (keep) print }' \
  "$dir/Packages" > "$dir/Packages.new"
printf 'Package: %s\nVersion: %s\nArchitecture: %s\nFilename: %s\nSize: %s\nMD5sum: %s\nSHA256: %s\n\n' \
  "$p" "$v" "$a" "$fn" "$(wc -c < "$deb" | tr -d ' ')" "$(md5h "$deb")" "$(hash "$deb")" >> "$dir/Packages.new"
mv "$dir/Packages.new" "$dir/Packages"
gzip -nc "$dir/Packages" > "$dir/Packages.gz"
apt-fake-release
[ "${FAKE_DEBS3_BREAK:-}" = packages ] && printf '\n' >> "$dir/Packages"
exit 0
S
# gpg verifies what it is given unless FAKE_GPG_RC says otherwise.
cat > "$WORK/bin/gpg" <<'S'
#!/usr/bin/env bash
exit "${FAKE_GPG_RC:-0}"
S
# sleep repairs the suite when FAKE_SLEEP_REPAIRS is set (a writer that
# finished while the read-back waited).
cat > "$WORK/bin/sleep" <<'S'
#!/usr/bin/env bash
printf 'slept %s\n' "$*" >> "$UPLOAD_LOG"
[ -n "${FAKE_SLEEP_REPAIRS:-}" ] && FAKE_DEBS3_BREAK= apt-fake-release --recompress
exit 0
S
chmod +x "$WORK/bin/dpkg-deb" "$WORK/bin/dpkg" "$WORK/bin/deb-s3" "$WORK/bin/apt-fake-release" "$WORK/bin/gpg" "$WORK/bin/sleep"
export UPLOAD_LOG="$WORK/uploads"
export APT_REPO_URL="$WORK/repo"
export GPG_KEY_ID=ABCDEF GPG_PASSPHRASE=secret
export APT_READBACK_DELAY=0
APT_PATH="$WORK/bin:$PATH"

printf 'edamame-posture 1.2.3-1 amd64\n' > "$WORK/amd64.deb"
printf 'edamame-posture 1.2.3-1 arm64\n' > "$WORK/arm64.deb"
suite() {  # suite <arch> <version> <sha>
    mkdir -p "$APT_REPO_URL/dists/stable/main/binary-$1"
    printf 'Package: edamame-cli\nVersion: 9.9.9-1\nSHA256: x\n\nPackage: edamame-posture\nVersion: %s\nSHA256: %s\n' "$2" "$3" \
        > "$APT_REPO_URL/dists/stable/main/binary-$1/Packages"
}
apt_run() { : > "$UPLOAD_LOG"; run env PATH="$APT_PATH" bash "$SCRIPTS/apt_stable_publish.sh" edamame-posture 1.2.3 "$@"; }

rm -rf "$APT_REPO_URL"; suite amd64 1.2.2-1 old
apt_run "$WORK/amd64.deb" "$WORK/arm64.deb"
expect "apt: an older version and an architecture not there yet are uploaded" 0 "amd64=uploaded"
expect "apt: the suite is read back whole after the upload" 0 "apt-stable=whole"
if [ "$(grep -c 'deb-s3 upload' "$UPLOAD_LOG")" = 2 ] && grep -q -- '--suite stable' "$UPLOAD_LOG"; then ok "apt: two uploads to the stable suite"; else not_ok "apt: two uploads to the stable suite ($(cat "$UPLOAD_LOG"))"; fi
if [ "$(grep -c -- '--lock' "$UPLOAD_LOG")" = 2 ]; then ok "apt: every upload takes deb-s3's lock on the suite"; else not_ok "apt: every upload takes deb-s3's lock on the suite ($(cat "$UPLOAD_LOG"))"; fi
if [ "$(grep -c -- '--s3-region eu-west-1' "$UPLOAD_LOG")" = 2 ]; then ok "apt: every upload names the bucket's region (the lock's first request needs it)"; else not_ok "apt: every upload names the bucket's region ($(cat "$UPLOAD_LOG"))"; fi
if grep -q '^Package: edamame-cli$' "$APT_REPO_URL/dists/stable/main/binary-amd64/Packages"; then ok "apt: the other package's entry stays"; else not_ok "apt: the other package's entry stays"; fi

rm -rf "$APT_REPO_URL"; suite amd64 1.2.2-1 old
GPG_KEY_ID="ABCDEF
123456"
apt_run "$WORK/amd64.deb"
if grep -q -- ' --sign=ABCDEF --sign=123456 ' "$UPLOAD_LOG"; then ok "apt: signed with both keys the secret holds"; else not_ok "apt: signed with both keys the secret holds ($(cat "$UPLOAD_LOG"))"; fi
GPG_KEY_ID=ABCDEF

apt_run "$WORK/amd64.deb"
expect "apt: the same version and bytes are unchanged" 0 "amd64=unchanged"
expect "apt: an unchanged suite is read back whole too" 0 "apt-stable=whole"
if grep -q 'deb-s3' "$UPLOAD_LOG"; then not_ok "apt: nothing uploaded when unchanged"; else ok "apt: nothing uploaded when unchanged"; fi

rb_case() {  # rb_case <label> <FAKE_DEBS3_BREAK> <pattern> [env...]
    local label="$1" brk="$2" pattern="$3"
    shift 3
    rm -rf "$APT_REPO_URL"; suite amd64 1.2.2-1 old
    : > "$UPLOAD_LOG"
    run env PATH="$APT_PATH" FAKE_DEBS3_BREAK="$brk" APT_READBACK_ATTEMPTS=2 "$@" \
        bash "$SCRIPTS/apt_stable_publish.sh" edamame-posture 1.2.3 "$WORK/amd64.deb"
    expect "$label" 1 "$pattern"
}
rb_case "apt read-back: a Release whose hash is not Packages' fails the publish" packages "Release lists .* for main/binary-amd64/Packages"
if grep -q '^slept 0' "$UPLOAD_LOG"; then ok "apt read-back: a suite that is not whole is read again before failing"; else not_ok "apt read-back: a suite that is not whole is read again before failing ($(cat "$UPLOAD_LOG"))"; fi
rb_case "apt read-back: an InRelease that does not carry Release fails" inrelease "InRelease does not carry Release's text"
rb_case "apt read-back: a pool file that is not the deb fails" pool "is not the deb the amd64 manifest describes"
rb_case "apt read-back: a signature that does not verify fails" "" "does not verify" FAKE_GPG_RC=1
rm -rf "$APT_REPO_URL"; suite amd64 1.2.2-1 old
: > "$UPLOAD_LOG"
run env PATH="$APT_PATH" FAKE_DEBS3_BREAK=packages FAKE_SLEEP_REPAIRS=1 \
    bash "$SCRIPTS/apt_stable_publish.sh" edamame-posture 1.2.3 "$WORK/amd64.deb"
expect "apt read-back: a suite whole at the second read passes" 0 "apt-stable=whole"

suite amd64 1.2.3-1 "$(printf '%064d' 1)"
apt_run "$WORK/amd64.deb"
expect "apt: the same version with other bytes is refused" 1 "not rewriting a published version"

suite amd64 1.2.4-1 x
apt_run "$WORK/arm64.deb" "$WORK/amd64.deb"
expect "apt: a newer version in the suite is refused" 1 "never moves backwards"
if [ -s "$UPLOAD_LOG" ]; then not_ok "apt: a refusal uploads nothing, not even the other architecture"; else ok "apt: a refusal uploads nothing, not even the other architecture"; fi

rm -rf "$APT_REPO_URL"
printf 'edamame-posture 1.2.4-1 amd64\n' > "$WORK/wrong.deb"
apt_run "$WORK/wrong.deb"
expect "apt: a .deb of another version is refused" 1 "not 1.2.3-1"
printf 'edamame-cli 1.2.3-1 amd64\n' > "$WORK/wrong.deb"
apt_run "$WORK/wrong.deb"
expect "apt: a .deb of another package is refused" 1 "not edamame-posture"

# --- homebrew_tap_publish.sh -------------------------------------------------
TAP="$WORK/tap.git"
git init -q --bare "$TAP"
git clone -q "$TAP" "$WORK/tapsrc" 2>/dev/null
mkdir -p "$WORK/tapsrc/Casks" "$WORK/tapsrc/Formula"
printf 'cask "x" do\n  version "1.2.2"\n  sha256 "%064d"\nend\n' 0 > "$WORK/tapsrc/Casks/x.rb"
printf 'old formula\n' > "$WORK/tapsrc/Formula/x.rb"
(cd "$WORK/tapsrc" && git add -A && git -c user.name=t -c user.email=t@t commit -q -m init && git push -q origin HEAD 2>/dev/null)
printf 'cask "x" do\n  version "0.0.0"\n  sha256 "%064d"\n  url "https://example/x-#{version}.pkg"\nend\n' 0 > "$WORK/template.rb"
SHA1=$(printf '%064d' 1)
SHA2=$(printf '%064d' 2)
tap_file() { git --git-dir="$TAP" show HEAD:"$1" 2>/dev/null; }
export TAP_REPO="$TAP"

run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template.rb" Casks/x.rb 1.2.3 "$SHA1" --remove Formula/x.rb
expect "homebrew: a newer version is written" 0 "homebrew=written"
case "$(tap_file Casks/x.rb)" in *'version "1.2.3"'*"sha256 \"$SHA1\""*) ok "homebrew: the tap holds the version and sha256" ;; *) not_ok "homebrew: the tap holds the version and sha256 ($(tap_file Casks/x.rb))" ;; esac
if tap_file Formula/x.rb >/dev/null; then not_ok "homebrew: --remove deletes the old file"; else ok "homebrew: --remove deletes the old file"; fi

run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template.rb" Casks/x.rb 1.2.3 "$SHA1"
expect "homebrew: a re-run is unchanged" 0 "homebrew=unchanged"
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template.rb" Casks/x.rb 1.2.3 "$SHA2"
expect "homebrew: the same version with another sha256 is refused" 1 "not rewriting a published version"
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template.rb" Casks/x.rb 1.2.0 "$SHA2"
expect "homebrew: an older version is refused" 1 "never moves backwards"
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template.rb" Formula/y.rb 1.2.10 "$SHA2" "https://example/y-1.2.10"
expect "homebrew: a new file with its url" 0 "homebrew=written"
case "$(tap_file Formula/y.rb)" in *'url "https://example/y-1.2.10"'*) ok "homebrew: the url is set" ;; *) not_ok "homebrew: the url is set" ;; esac
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template.rb" Formula/y.rb 1.2.9 "$SHA2"
expect "homebrew: 1.2.9 after 1.2.10 is refused (numeric order)" 1 "never moves backwards"
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template.rb" Casks/x.rb 1.2.4 nothex
expect "homebrew: a sha256 that is not one is refused" 1 "not a sha256"
# A second file of the release: its url and sha256 are its own.
printf 'class Z < Formula\n  url "x"\n  sha256 "%064d"\n  version "0.0.0"\n\n  resource "notices" do\n    url "x"\n    sha256 "%064d"\n  end\n\n  resource "other" do\n    url "kept"\n    sha256 "kept"\n  end\nend\n' 0 0 > "$WORK/template-z.rb"
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template-z.rb" Formula/z.rb 1.2.3 "$SHA1" "https://example/z-1.2.3" --resource notices "https://example/n-1.2.3.txt" "$SHA2"
expect "homebrew: a formula with a resource" 0 "homebrew=written"
want=$(printf 'class Z < Formula\n  url "https://example/z-1.2.3"\n  sha256 "%s"\n  version "1.2.3"\n\n  resource "notices" do\n    url "https://example/n-1.2.3.txt"\n    sha256 "%s"\n  end\n\n  resource "other" do\n    url "kept"\n    sha256 "kept"\n  end\nend' "$SHA1" "$SHA2")
if [ "$(tap_file Formula/z.rb)" = "$want" ]; then ok "homebrew: the resource keeps its own url and sha256"; else not_ok "homebrew: the resource keeps its own url and sha256 ($(tap_file Formula/z.rb))"; fi
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template-z.rb" Formula/z.rb 1.2.4 "$SHA1" "https://example/z-1.2.4" --resource absent "https://example/n-1.2.4.txt" "$SHA2"
expect "homebrew: a resource the formula lacks is refused" 1 "has no resource"
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template-z.rb" Formula/z.rb 1.2.4 "$SHA1" "https://example/z-1.2.4" --resource notices "https://example/n-1.2.4.txt" nothex
expect "homebrew: a resource without a sha256 is refused" 1 "not a url and a sha256"
# Another repository's push lands between the clone and the push: the hook
# moves the branch once, as the push arrives.
git -C "$WORK/tapsrc" pull -q
race() { # $1: the file the other push changes
    mkdir -p "$(dirname "$WORK/tapsrc/$1")"
    printf 'cask "other" do\n  version "7.7.7"\nend\n' > "$WORK/tapsrc/$1"
    git -C "$WORK/tapsrc" add -A
    git -C "$WORK/tapsrc" -c user.name=t -c user.email=t@example.com commit -q -m "another push"
    git -C "$WORK/tapsrc" push -q origin HEAD:refs/other/race
    git -C "$WORK/tapsrc" rev-parse HEAD > "$TAP/race"
}
cat > "$TAP/hooks/pre-receive" <<'S'
#!/usr/bin/env bash
[ -f race ] || exit 0
tip=$(cat race)
rm -f race
env -u GIT_QUARANTINE_PATH git update-ref "$(git symbolic-ref HEAD)" "$tip"
S
chmod +x "$TAP/hooks/pre-receive"
race Casks/other.rb
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template.rb" Casks/x.rb 8.0.0 "$SHA1"
expect "homebrew: a push another one overtook is sent again" 0 "homebrew=written"
if [[ "$(tap_file Casks/x.rb)" == *'version "8.0.0"'* && "$(tap_file Casks/other.rb)" == *7.7.7* ]]; then
    ok "homebrew: both files are in the tap"
else
    not_ok "homebrew: both files are in the tap"
fi
git -C "$WORK/tapsrc" pull -q
race Casks/x.rb
run bash "$SCRIPTS/homebrew_tap_publish.sh" "$WORK/template.rb" Casks/x.rb 8.0.1 "$SHA1"
expect "homebrew: the same file changed meanwhile is refused" 1 "changed while this run wrote it"
case "$(tap_file Casks/x.rb)" in *7.7.7*) ok "homebrew: what the other push wrote stays" ;; *) not_ok "homebrew: what the other push wrote stays" ;; esac
unset TAP_REPO

# --- stable_channels_gate.sh -------------------------------------------------
cat > "$WORK/bin/gh" <<'S'
#!/usr/bin/env bash
[ -n "${FAKE_STATE:-}" ] || exit 1
echo "$FAKE_STATE"
S
chmod +x "$WORK/bin/gh"
gate() { run env PATH="$WORK/bin:$PATH" FAKE_STATE="$1" bash "$SCRIPTS/stable_channels_gate.sh" o/r v1.2.3 "$2"; }
gate published true
expect "gate: a prerelease assembly moves no stable channel" 0 "stable=false"
gate published false
expect "gate: a published release built without prerelease assembly moves them" 0 "stable=true"
gate prerelease false
expect "gate: a release still a prerelease moves none" 0 "stable=false"
gate draft false
expect "gate: a draft moves none" 0 "stable=false"
gate "" false
expect "gate: an unreadable release fails the run" 1 "Cannot read release"
gate $'published\r' false
expect "gate: a carriage return after the state changes nothing" 0 "stable=true"
gate something false
expect "gate: a state it does not know fails the run" 1 "unknown state"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
