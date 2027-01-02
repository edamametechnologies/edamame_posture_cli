#!/usr/bin/env bash
# Tests of .github/scripts/repository_keys_file.sh and of the packages that
# carry the file it makes: how a host that has the product learns a new
# signing key of the package repositories. The file runs with the paths of
# the host pointed at a scratch root: no root, no network, no package
# manager. The file is the same in the edamame_posture and edamame_cli
# repositories.
#
#   bash tests/installer/repository_keys_file_test.sh
#   dash tests/installer/repository_keys_file_test.sh

set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
not_ok() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; }
assert_eq() {
    if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1 (expected [$3], got [$2])"; fi
}
sum_of() { sha256sum < "$1" 2>/dev/null | cut -d' ' -f1; }

for _tool in base64 sha256sum; do
    if ! command -v "$_tool" >/dev/null 2>&1; then
        if [ "$(uname -s)" = "Linux" ]; then
            printf 'FAIL - this suite needs %s\n' "$_tool"
            exit 1
        fi
        printf 'skip - this host has no %s: the suite runs on Linux\n' "$_tool"
        exit 0
    fi
done

if [ -n "${BASH_VERSION:-}" ]; then
    RUN_SH="bash"
elif command -v dash >/dev/null 2>&1; then
    RUN_SH="dash"
else
    RUN_SH="sh"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
START_MARK='# >>> EDAMAME package repositories (APT, APK) >>>'
END_MARK='# <<< EDAMAME package repositories (APT, APK) <<<'
block_of() { sed -n "/^$START_MARK\$/,/^$END_MARK\$/p" "$1"; }

bash "$REPO_ROOT/.github/scripts/repository_keys_file.sh" "$WORK/new/repository_keys.sh"
assert_eq "the file is made, in a folder of its own" "$?:$([ -s "$WORK/new/repository_keys.sh" ] && echo made)" "0:made"
KEYS_SH="$WORK/new/repository_keys.sh"
block_of "$INSTALL_SH" > "$WORK/block"
block_of "$KEYS_SH" > "$WORK/block_in_file"
if cmp -s "$WORK/block" "$WORK/block_in_file"; then ok "it carries the repository block of install.sh, byte for byte"; else not_ok "it carries the repository block of install.sh, byte for byte"; fi
assert_eq "the shell takes it" "$(sh -n "$KEYS_SH" 2>&1)" ""

# The copy under test: the paths under the scratch root, and the digest of a
# keyring an earlier installer is supposed to have written.
ROOT="$WORK/root"
KEYRING="$ROOT/usr/share/keyrings/edamame.gpg"
LIST="$ROOT/etc/apt/sources.list.d/edamame.list"
APK_KEY="$ROOT/etc/apk/keys/edamame.rsa.pub"
APK_REPOSITORIES="$ROOT/etc/apk/repositories"
printf 'the keyring of an earlier installer\n' > "$WORK/earlier"
sed -e "s|^EDAMAME_APT_KEYRING=.*|EDAMAME_APT_KEYRING=\"$KEYRING\"|" \
    -e "s|^EDAMAME_APT_LIST=.*|EDAMAME_APT_LIST=\"$LIST\"|" \
    -e "s|^EDAMAME_APK_KEY=.*|EDAMAME_APK_KEY=\"$APK_KEY\"|" \
    -e "s|^EDAMAME_APK_REPOSITORIES=.*|EDAMAME_APK_REPOSITORIES=\"$APK_REPOSITORIES\"|" \
    -e "s|^EDAMAME_APT_KEYRING_PREVIOUS_SHA256=.*|EDAMAME_APT_KEYRING_PREVIOUS_SHA256=\"$(sum_of "$WORK/earlier")\"|" \
    "$KEYS_SH" > "$WORK/copy.sh"
APT_PIN="$(sed -n 's/^EDAMAME_APT_KEYRING_SHA256="\(.*\)"$/\1/p' "$KEYS_SH")"
APK_PIN="$(sed -n 's/^EDAMAME_APK_KEY_SHA256="\(.*\)"$/\1/p' "$KEYS_SH")"
OUR_ENTRY="deb [arch=amd64 signed-by=$KEYRING] https://edamame.s3.eu-west-1.amazonaws.com/repo stable main"
APK_URL="https://edamame.s3.eu-west-1.amazonaws.com/repo/alpine/v3.15/main"

# A package manager that is called is noted: it holds its own lock while the
# package's script runs.
MOCK_BIN="$WORK/bin"
CALL_LOG="$WORK/calls"
mkdir -p "$MOCK_BIN"
export CALL_LOG
for _tool in apt-get apt dpkg apk sudo curl wget gpg; do
    # shellcheck disable=SC2016 # expanded by the stand-in, not here
    printf '#!/bin/sh\necho "%s $*" >> "$CALL_LOG"\nexit 1\n' "$_tool" > "$MOCK_BIN/$_tool"
    chmod +x "$MOCK_BIN/$_tool"
done
: > "$CALL_LOG"
reset_case() {
    rm -rf "$ROOT"
    mkdir -p "$ROOT/usr/share/keyrings" "$ROOT/etc/apt/sources.list.d" "$ROOT/etc/apk/keys"
}
run_file() {
    OUT="$(PATH="$MOCK_BIN:$PATH" "$RUN_SH" "$WORK/copy.sh" 2>&1)"
    RC=$?
}
files_in_root() { find "$ROOT" -type f | wc -l | tr -d ' '; }

reset_case
run_file
assert_eq "a host without the repository: nothing is written, nothing is said" "$RC:$(files_in_root):$OUT" "0:0:"
reset_case
printf '%s\n' "$OUR_ENTRY" > "$LIST"
cp "$WORK/earlier" "$KEYRING"
run_file
assert_eq "apt, the keyring of an earlier installer: replaced, the source stays" "$RC:$(sum_of "$KEYRING"):$(cat "$LIST")" "0:$APT_PIN:$OUR_ENTRY"
run_file
assert_eq "apt, a second time: nothing is said" "$RC:$OUT" "0:"
reset_case
printf '%s\n' "$OUR_ENTRY" > "$LIST"
run_file
assert_eq "apt, no keyring under a source of ours: written" "$RC:$(sum_of "$KEYRING")" "0:$APT_PIN"
reset_case
printf '%s\n' "$OUR_ENTRY" > "$LIST"
printf 'a keyring of the administrator\n' > "$KEYRING"
run_file
assert_eq "apt, a keyring that is not one of ours: left as it is" "$RC:$(cat "$KEYRING"):$OUT" "0:a keyring of the administrator:"
reset_case
printf 'deb https://example.com/repo stable main\n' > "$LIST"
cp "$WORK/earlier" "$KEYRING"
run_file
assert_eq "apt, a source of the administrator's: left as it is, with its keyring" "$RC:$(cat "$KEYRING")" "0:$(cat "$WORK/earlier")"
reset_case
printf 'https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n%s\n' "$APK_URL" > "$APK_REPOSITORIES"
run_file
assert_eq "apk, no key under an entry of ours: written" "$RC:$(sum_of "$APK_KEY")" "0:$APK_PIN"
if [ "$(id -u)" -ne 0 ]; then
    reset_case
    printf '%s\n' "$OUR_ENTRY" > "$LIST"
    chmod 555 "$ROOT/usr/share/keyrings"
    run_file
    chmod 755 "$ROOT/usr/share/keyrings"
    assert_eq "a keyring that cannot be written: status 0, so that the package installs" "$RC:$(files_in_root)" "0:1"
fi
assert_eq "no package manager, no sudo and no download was called" "$(cat "$CALL_LOG")" ""

# The packages carry the file and run it.
SHARE="$(sed -n 's|.*{ source = "target/repository/repository_keys.sh", dest = "\(usr/share/[a-z_]*/repository_keys.sh\)", mode = "0644" }.*|\1|p' "$REPO_ROOT/Cargo.toml")"
assert_eq "the Debian package carries it" "$(printf '%s\n' "$SHARE" | grep -c '^usr/share/edamame_[a-z]*/repository_keys.sh$')" "1"
assert_eq "its postinst runs it, and does not fail with it" "$(grep -c -x " *sh /$SHARE || true" "$REPO_ROOT/debian/postinst")" "1"
assert_eq "the Debian workflow makes it before the package" \
    "$(awk '/repository_keys_file.sh target\/repository\/repository_keys.sh/ { made = NR } /cargo deb --no-build/ { print (made > 0 && made < NR) }' "$REPO_ROOT/.github/workflows/release_debs.yml")" "1"
assert_eq "make linux_publish makes it before the package" \
    "$(awk '/^linux_publish:/ { on = 1 } on && /repository_keys_file.sh target\/repository\/repository_keys.sh/ { made = NR } on && /^\tcargo deb/ { print (made > 0 && made < NR); exit }' "$REPO_ROOT/Makefile")" "1"
APKS="$REPO_ROOT/.github/workflows/release_apks.yml"
# shellcheck disable=SC2016 # the text of the workflow, not an expansion
assert_eq "the APK package carries it and runs it at the installation and at an upgrade" \
    "$(grep -c "\"\$pkgdir/$SHARE\"" "$APKS"):$(grep -c 'install="$pkgname.post-install $pkgname.post-upgrade' "$APKS"):$(grep -c "^ *sh /$SHARE || true\$" "$APKS")" \
    "1:1:$(grep -c -E "cat > edamame-(posture|cli)\.post-(install|upgrade)" "$APKS")"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
