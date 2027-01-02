#!/usr/bin/env bash
# Tests of the places where install.sh uses the package repository block.
#
# The installer's functions are loaded (EDAMAME_INSTALL_SH_LIB=1) with the
# repository paths pointed at a scratch root and stand-ins first on PATH for
# the package managers: no root, no network. install_repo_test.sh covers the
# block itself; the cases here cover what the installer does around it. The
# repair at the start of the main flow is checked in the script's text: the
# main flow does not run here.
#
#   bash tests/installer/install_callsite_test.sh
#   dash tests/installer/install_callsite_test.sh
#
# The assignments below are read by the sourced install.sh functions.
# shellcheck disable=SC2034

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
assert_absent() {
    if [ -e "$2" ] || [ -L "$2" ]; then not_ok "$1 ($2 exists)"; else ok "$1"; fi
}
sum_of() { sha256sum < "$1" 2>/dev/null | cut -d' ' -f1; }

# The block is for Linux hosts and needs their base64 and sha256sum. On
# another system the suite runs when both are there and says so when they are
# not.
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

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# shellcheck disable=SC1090
EDAMAME_INSTALL_SH_LIB=1 . "$INSTALL_SH"
# check_existing_installation is defined after the point where the hook
# stops: it is loaded from the script's text.
awk '/^check_existing_installation\(\) \{$/ { on = 1 } on { print } on && /^}$/ { exit }' "$INSTALL_SH" > "$WORK/check_existing_installation.sh"
# shellcheck disable=SC1091
. "$WORK/check_existing_installation.sh"
set +e
SUDO=""
PLATFORM="linux"
LINUX_LIBC_FLAVOR="gnu"

# Stand-ins. dpkg says whether the package is installed (DPKG_INSTALLED),
# apt lists it as upgradable or not (APT_UPGRADABLE), apt-get and apk log
# their calls and succeed, with two exceptions a case can set: the answer to
# `apt-get update` restricted to one list, the question the installer asks
# apt about a list it wrote (APT_CHECK_RC), and the answer to the refresh of
# every list (APT_UPDATE_RC). The refresh of the EDAMAME source alone also
# logs, in REFRESH_LOG, the digest of the keyring apt would find at that
# moment. apk says the architecture is x86_64, or APK_ARCH.
MOCK_BIN="$WORK/mock_bin"
CALL_LOG="$WORK/calls"
REFRESH_LOG="$WORK/refreshes"
mkdir -p "$MOCK_BIN"
export CALL_LOG REFRESH_LOG
for _tool in apt-get apk; do
    {
        printf '#!/bin/sh\nTOOL=%s\n' "$_tool"
        cat <<'STAND_IN'
if [ "$*" = "--print-arch" ]; then
    printf '%s\n' "${APK_ARCH-x86_64}"
    exit 0
fi
printf '%s %s\n' "$TOOL" "$*" >> "$CALL_LOG"
case "$*" in
    "update -o Dir::Etc::sourcelist="*) exit "${APT_CHECK_RC:-0}" ;;
    "update -qq") exit "${APT_UPDATE_RC:-0}" ;;
    "info -e "*) exit "${APK_INFO_RC:-0}" ;;
    "update -qq -o Dir::Etc::sourcelist=sources.list.d/edamame.list "*)
        printf 'keyring %s\n' "$(sha256sum < "$REFRESH_KEYRING" 2>/dev/null | cut -d' ' -f1)" >> "$REFRESH_LOG"
        ;;
esac
exit 0
STAND_IN
    } > "$MOCK_BIN/$_tool"
done
# shellcheck disable=SC2016
printf '#!/bin/sh\ncase "$1" in\n    --print-architecture) echo amd64 ;;\n    *) if [ -n "${DPKG_INSTALLED:-}" ]; then echo "ii  edamame-posture 1.0.0-1 amd64 EDAMAME Posture"; else exit 1; fi ;;\nesac\n' > "$MOCK_BIN/dpkg"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ -n "${APT_UPGRADABLE:-}" ]; then echo "edamame-posture/stable 2.0.0-1 amd64 [upgradable from: 1.0.0-1]"; fi\n' > "$MOCK_BIN/apt"
printf '#!/bin/sh\necho "edamame_posture 1.0.0"\n' > "$MOCK_BIN/edamame_posture"
chmod +x "$MOCK_BIN"/*
PATH="$MOCK_BIN:$PATH"

# What the functions under test call besides the repository block.
systemd_available() { return 0; }
fix_broken_package_state() { return 0; }
ensure_linux_packet_capture_support() { return 0; }
sleep() { :; }
credentials_provided() { return 1; }
service_agentic_update_pending() { return 1; }
agentic_requested() { return 1; }
# The package's program is the stand-in, and root's: binary_fit_for_root has
# cases of its own in install_conf_test.sh.
PACKAGED_BIN="$MOCK_BIN/edamame_posture"
binary_fit_for_root() { [ "$1" = "$PACKAGED_BIN" ]; }

ROOT="$WORK/root"
OUT="$WORK/out"
RC=0
# Run a function of the installer as its main flow does, in a condition. The
# functions switch `set -e` back on: it is switched off again for the asserts.
call() {
    if "$@" > "$OUT" 2>&1; then RC=0; else RC=$?; fi
    set +e
}
reset_case() {
    rm -rf "$ROOT"
    mkdir -p "$ROOT/usr/share/keyrings" "$ROOT/etc/apt/sources.list.d" "$ROOT/etc/apt/keyrings" "$ROOT/etc/apk/keys"
    EDAMAME_APT_KEYRING="$ROOT/usr/share/keyrings/edamame.gpg"
    EDAMAME_APT_LIST="$ROOT/etc/apt/sources.list.d/edamame.list"
    EDAMAME_APK_KEY="$ROOT/etc/apk/keys/edamame.rsa.pub"
    EDAMAME_APK_REPOSITORIES="$ROOT/etc/apk/repositories"
    EDAMAME_APT_WARNED="false"
    EDAMAME_APK_WARNED="false"
    printf 'https://dl-cdn.alpinelinux.org/alpine/v3.20/main\n' > "$EDAMAME_APK_REPOSITORIES"
    : > "$CALL_LOG"
    : > "$REFRESH_LOG"
    REFRESH_KEYRING="$EDAMAME_APT_KEYRING"
    export REFRESH_KEYRING
    unset DPKG_INSTALLED APT_UPGRADABLE APT_CHECK_RC APT_UPDATE_RC APK_ARCH APK_INFO_RC
}
reset_case
OUR_ENTRY="deb [arch=amd64 signed-by=$EDAMAME_APT_KEYRING] $EDAMAME_APT_REPO_URL stable main"
# The calls of the package managers, two words each; the question about a
# list this run wrote reads "apt-get check".
pkg_calls() { sed -e 's/^apt-get update -o Dir::Etc::sourcelist=.*/apt-get check/' "$CALL_LOG" | cut -d' ' -f1-2 | tr '\n' ';'; }
warn_count() { grep -c 'WARN' "$OUT"; }
valid_configuration() {
    printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
    edamame_apt_keyring_bytes > "$EDAMAME_APT_KEYRING"
    chmod 644 "$EDAMAME_APT_KEYRING" "$EDAMAME_APT_LIST"
}

# --- install_linux_via_apt ---------------------------------------------------
reset_case
call install_linux_via_apt
assert_eq "apt, fresh host: status" "$RC" "0"
assert_eq "apt, fresh host: apt is asked about the new list, the package lists are refreshed, then the package is installed" "$(pkg_calls)" "apt-get check;apt-get update;apt-get -o;"
assert_eq "apt, fresh host: the list" "$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" "$OUR_ENTRY"
assert_eq "apt, fresh host: the question names the list alone" "$(grep -c -x -F "apt-get update -o Dir::Etc::sourcelist=$EDAMAME_APT_LIST -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0" "$CALL_LOG")" "1"

# apt refuses the list this run wrote: it is taken back with the keyring of
# this run, and the caller is told to install the binary.
reset_case
APT_CHECK_RC=100
export APT_CHECK_RC
call install_linux_via_apt
assert_eq "apt refuses the new list: the caller is told to install the binary" "$RC" "1"
assert_eq "apt refuses the new list: nothing else is asked of the package manager" "$(pkg_calls)" "apt-get check;"
assert_absent "apt refuses the new list: no list is left" "$EDAMAME_APT_LIST"
assert_absent "apt refuses the new list: no keyring is left" "$EDAMAME_APT_KEYRING"
# A refresh of the package lists that fails does not stop the route: the
# package is tried all the same.
reset_case
APT_UPDATE_RC=100
export APT_UPDATE_RC
call install_linux_via_apt
assert_eq "apt, the refresh fails: the package is tried all the same" "$RC:$(pkg_calls)" "0:apt-get check;apt-get update;apt-get -o;"

# A setup that fails: APT is not used.
reset_case
printf 'a keyring this installer did not write\n' > "$EDAMAME_APT_KEYRING"
call install_linux_via_apt
assert_eq "apt, setup refused: the caller is told to install the binary" "$RC" "1"
assert_eq "apt, setup refused: the package manager is not used" "$(pkg_calls)" ""
assert_absent "apt, setup refused: no list" "$EDAMAME_APT_LIST"

# The package is installed and no upgrade is listed: the package lists are
# refreshed only when this run changed the repository.
reset_case
valid_configuration
DPKG_INSTALLED=1
export DPKG_INSTALLED
call install_linux_via_apt
assert_eq "apt, package installed, repository untouched: no refresh of the package lists" "$(pkg_calls)" "apt-get -o;"
reset_case
valid_configuration
rm -f "$EDAMAME_APT_KEYRING"
DPKG_INSTALLED=1
export DPKG_INSTALLED
call install_linux_via_apt
assert_eq "apt, package installed, keyring restored by this run: the package lists are refreshed" "$(pkg_calls)" "apt-get update;apt-get -o;"
reset_case
edamame_apt_keyring_bytes > "$EDAMAME_APT_KEYRING"
chmod 644 "$EDAMAME_APT_KEYRING"
DPKG_INSTALLED=1
export DPKG_INSTALLED
call install_linux_via_apt
assert_eq "apt, package installed, list added by this run: the package lists are refreshed" "$(pkg_calls)" "apt-get check;apt-get update;apt-get -o;"

# --- install_linux_via_apk ---------------------------------------------------
reset_case
call install_linux_via_apk
assert_eq "apk, fresh host: the index is refreshed, then the package is installed" "$RC:$(pkg_calls)" "0:apk update;apk add;"
assert_eq "apk, fresh host: the entry is the last line" "$(tail -n 1 "$EDAMAME_APK_REPOSITORIES")" "$EDAMAME_APK_REPO_URL"
reset_case
printf 'a key file this installer did not write\n' > "$EDAMAME_APK_KEY"
call install_linux_via_apk
assert_eq "apk, setup refused: the caller is told to install the binary, apk is not used" "$RC:$(pkg_calls)" "1:"
# An architecture the repository has no packages for: nothing is added.
reset_case
APK_ARCH="armv7"
export APK_ARCH
call install_linux_via_apk
assert_eq "apk, armv7: the caller is told to install the binary, apk is not used" "$RC:$(pkg_calls)" "1:"
assert_eq "apk, armv7: the repositories file is as it was, no key" "$(cat "$EDAMAME_APK_REPOSITORIES"):$(find "$ROOT/etc/apk/keys" -mindepth 1 | wc -l | tr -d ' ')" "https://dl-cdn.alpinelinux.org/alpine/v3.20/main:0"

# --- check_existing_installation ---------------------------------------------
# The check installs nothing and adds nothing. The package is installed and
# the repository is configured nowhere (a package installed by hand, a list
# an administrator removed): nothing is written, and the check goes on.
reset_case
DPKG_INSTALLED=1
export DPKG_INSTALLED
BEFORE="$(find "$ROOT" | sort)"
call check_existing_installation
assert_eq "existing APT package, no repository: status, no warning, the check goes on" "$RC:$(warn_count):$(grep -c 'APT package is up to date' "$OUT")" "0:0:1"
assert_eq "existing APT package, no repository: nothing is added" "$(find "$ROOT" | sort)" "$BEFORE"
assert_eq "existing APT package, no repository: apt is asked nothing about a list" "$(grep -c 'Dir::Etc::sourcelist' "$CALL_LOG")" "0"
# The list is there with its entry commented out, as a release upgrade or an
# administrator leaves a source that is switched off: left as it is.
reset_case
DPKG_INSTALLED=1
export DPKG_INSTALLED
edamame_apt_keyring_bytes > "$EDAMAME_APT_KEYRING"
printf '# %s # disabled on upgrade\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
_before="$(ls -li "$EDAMAME_APT_LIST"; cat "$EDAMAME_APT_LIST")"
call check_existing_installation
assert_eq "existing APT package, list switched off: status, no warning" "$RC:$(warn_count)" "0:0"
assert_eq "existing APT package, list switched off: the list is as it was" "$(ls -li "$EDAMAME_APT_LIST"; cat "$EDAMAME_APT_LIST")" "$_before"
# Our list in use and no keyring: the keyring is restored, and the source is
# refreshed for the upgrade check.
reset_case
DPKG_INSTALLED=1
export DPKG_INSTALLED
printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
call check_existing_installation
assert_eq "existing APT package, our list and no keyring: status" "$RC" "0"
assert_eq "existing APT package, our list and no keyring: the keyring is restored" "$(sum_of "$EDAMAME_APT_KEYRING")" "$EDAMAME_APT_KEYRING_SHA256"
assert_eq "existing APT package, our list and no keyring: the list is as it was" "$(cat "$EDAMAME_APT_LIST")" "$OUR_ENTRY"
assert_eq "existing APT package, our list and no keyring: its source is then refreshed" "$(grep -c '^apt-get update -qq -o Dir::Etc::sourcelist=sources.list.d/edamame.list' "$CALL_LOG")" "1"
assert_eq "existing APT package, our list and no keyring: the keyring is in place when the source is refreshed" "$(cat "$REFRESH_LOG")" "keyring $EDAMAME_APT_KEYRING_SHA256"
# The repository in another file: nothing is written.
reset_case
DPKG_INSTALLED=1
export DPKG_INSTALLED
printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By: %s\n' "$EDAMAME_APT_REPO_URL" "$ROOT/etc/apt/keyrings/edamame.gpg" > "$ROOT/etc/apt/sources.list.d/edamame.sources"
call check_existing_installation
assert_eq "existing APT package, repository in another file: status, no warning" "$RC:$(warn_count)" "0:0"
assert_absent "existing APT package, repository in another file: no second entry" "$EDAMAME_APT_LIST"
assert_absent "existing APT package, repository in another file: no keyring written" "$EDAMAME_APT_KEYRING"
# A valid configuration is left as it is.
reset_case
DPKG_INSTALLED=1
export DPKG_INSTALLED
valid_configuration
_before="$(ls -li "$EDAMAME_APT_LIST" "$EDAMAME_APT_KEYRING")"
call check_existing_installation
assert_eq "existing APT package, valid configuration: untouched" "$(ls -li "$EDAMAME_APT_LIST" "$EDAMAME_APT_KEYRING")" "$_before"
# A keyring that is not ours and no list: nothing to restore, nothing said.
reset_case
DPKG_INSTALLED=1
export DPKG_INSTALLED
printf 'a keyring this installer did not write\n' > "$EDAMAME_APT_KEYRING"
call check_existing_installation
assert_eq "existing APT package, a keyring that is not ours, no list: the check goes on, silent about the repository" "$RC:$(warn_count):$(grep -c 'APT package is up to date' "$OUT")" "0:0:1"
assert_absent "existing APT package, a keyring that is not ours, no list: no list is added" "$EDAMAME_APT_LIST"
# The repository in a stanza that is switched off: the APT route says so and
# hands over to the binary; the check of an installed package says nothing.
reset_case
printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By: %s\nEnabled: no\n' "$EDAMAME_APT_REPO_URL" "$ROOT/etc/apt/keyrings/edamame.gpg" > "$ROOT/etc/apt/sources.list.d/edamame.sources"
call install_linux_via_apt
assert_eq "apt, repository switched off in another file: the caller is told to install the binary, apt is not used" "$RC:$(pkg_calls)" "1:"
assert_eq "apt, repository switched off in another file: the warning names the file" "$(grep -c -F "it is configured in $ROOT/etc/apt/sources.list.d/edamame.sources and disabled there" "$OUT")" "1"
assert_absent "apt, repository switched off in another file: no list is added" "$EDAMAME_APT_LIST"
DPKG_INSTALLED=1
export DPKG_INSTALLED
call check_existing_installation
assert_eq "existing APT package, repository switched off in another file: silent about the repository" "$RC:$(warn_count)" "0:0"

# Which program is taken for the installed one, and when it is kept. The
# functions that ask the network are stand-ins: prepare_binary_artifact gives
# the checksum of DIGEST, or no answer when it is empty.
prepare_binary_artifact() { ARTIFACT_DIGEST="$DIGEST"; ASSET_DIGEST_DETAIL="no detail"; }
latest_release_lookup_failure() { echo "no answer"; }
existing_case() {
    reset_case
    APK_INFO_RC=1
    export APK_INFO_RC
    SKIP_INSTALLATION="false"
    BINARY_PATH=""
    DIGEST="$1"
    CONFIG_VERSION="$2"
    call check_existing_installation
    CONFIG_VERSION=""
}
MOCK_SUM="$(sum_of "$MOCK_BIN/edamame_posture")"
OTHER_COPY="$WORK/first_on_path"
mkdir -p "$OTHER_COPY"
printf '#!/bin/sh\necho "edamame_posture 9.9.9"\n' > "$OTHER_COPY/edamame_posture"
chmod +x "$OTHER_COPY/edamame_posture"
PATH_WAS="$PATH"
PATH="$OTHER_COPY:$PATH"
hash -r 2>/dev/null
reset_case
DPKG_INSTALLED=1
export DPKG_INSTALLED
SKIP_INSTALLATION="false"
call check_existing_installation
assert_eq "the package is installed, another copy comes first on PATH: the package's program is the one" "$RC:$SKIP_INSTALLATION:$BINARY_PATH" "0:true:$MOCK_BIN/edamame_posture"
PATH="$PATH_WAS"
hash -r 2>/dev/null
# No package: a program from a download. binary_fit_for_root says yes to
# PACKAGED_BIN, and to a program whose checksum is given.
binary_fit_for_root() { [ "$1" = "$PACKAGED_BIN" ] || [ "$(sum_of "$1")" = "$2" ]; }
existing_case "$MOCK_SUM" ""
assert_eq "a binary of the latest release: kept" "$RC:$SKIP_INSTALLATION" "0:true"
existing_case "" ""
assert_eq "no checksum, a binary only root can change: kept" "$RC:$SKIP_INSTALLATION" "0:true"
existing_case "0000" ""
assert_eq "a binary that is not the latest release's: installed again" "$RC:$SKIP_INSTALLATION" "1:false"
PACKAGED_BIN="$WORK/no_package/edamame_posture"
existing_case "" ""
assert_eq "no checksum, a binary others can change: installed again, two warnings" "$RC:$SKIP_INSTALLATION:$(warn_count)" "1:false:2"
assert_eq "no checksum, a binary others can change: the warning says why" "$(grep -c 'could not be checked, and accounts other than root can change it' "$OUT")" "1"
# --version: the same, and the version the binary answers is asked only then.
existing_case "" "1.0.0"
assert_eq "--version, no checksum, a binary others can change: installed again" "$RC:$SKIP_INSTALLATION" "1:false"
existing_case "$MOCK_SUM" "1.0.0"
assert_eq "--version, the binary is that release's: kept" "$RC:$SKIP_INSTALLATION" "0:true"
PACKAGED_BIN="$MOCK_BIN/edamame_posture"
existing_case "" "1.0.0"
assert_eq "--version, no checksum, root's alone, the version asked for: kept" "$RC:$SKIP_INSTALLATION" "0:true"
existing_case "" "1.0.1"
assert_eq "--version, no checksum, root's alone, another version: installed again" "$RC:$SKIP_INSTALLATION" "1:false"
binary_fit_for_root() { [ "$1" = "$PACKAGED_BIN" ]; }

# --- the main flow, in the script's text -------------------------------------
# The repair of both repositories runs on Linux (glibc and musl) before the
# installer prints its banner, and nothing it returns can stop the installer.
main_flow() { awk '/^ensure_privileged_runner$/ { on = 1 } on { print }' "$INSTALL_SH"; }
assert_eq "main flow: the APT repair runs before the banner and cannot stop the installer" \
    "$(main_flow | awk '/^    repair_edamame_apt_repository \|\| true$/ { r = NR } /^info "EDAMAME Posture Installer"$/ { b = NR } END { print (r > 0 && b > r) }')" "1"
assert_eq "main flow: the APK repair runs before the banner and cannot stop the installer" \
    "$(main_flow | awk '/^    repair_edamame_apk_repository \|\| true$/ { r = NR } /^info "EDAMAME Posture Installer"$/ { b = NR } END { print (r > 0 && b > r) }')" "1"
# shellcheck disable=SC2016 # the text of the script, not an expansion
assert_eq "main flow: the repair is under the Linux platforms" \
    "$(main_flow | grep -c -x -F 'if [ "$PLATFORM" = "linux" ] || [ "$PLATFORM" = "linux-musl" ]; then')" "1"
# --- the main flow's calls, with `set -e` on ----------------------------------
# install.sh runs under `set -e`, and the cases above call its functions with
# `set -e` off. Here each call is a line of the main flow, taken as the script
# has it and run under `set -e` in a subshell of its own, around a repair or
# a setup that fails. A call that ended the installer there would end the
# subshell before its last line.
NEXT_LINE="the next line of the main flow"
as_main() {
    : > "$OUT"
    if [ "$(main_flow | sed -e 's/^ *//' -e 's/  *# .*$//' | grep -c -x -F -- "$1")" -eq 0 ]; then
        RC="not a line of the main flow"
        return 0
    fi
    (
        set -e
        eval "$1 $2"
        printf '%s\n' "$NEXT_LINE"
    ) > "$OUT" 2>&1
    RC=$?
}
went_on() { tail -n 1 "$OUT" | grep -c -x -F "$NEXT_LINE"; }
# A keyring that is missing under our list and cannot be written, by root
# either: its directory is a file.
unrepairable_keyring() {
    reset_case
    printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
    rmdir "$ROOT/usr/share/keyrings"
    : > "$ROOT/usr/share/keyrings"
}
unrepairable_apk_key() {
    reset_case
    printf '%s\n' "$EDAMAME_APK_REPO_URL" >> "$EDAMAME_APK_REPOSITORIES"
    rmdir "$ROOT/etc/apk/keys"
    : > "$ROOT/etc/apk/keys"
}
unrepairable_keyring
as_main 'repair_edamame_apt_repository || true' ''
assert_eq "set -e, the APT repair at the start fails: one warning, the installer goes on" "$RC:$(warn_count):$(went_on)" "0:1:1"
unrepairable_apk_key
as_main 'repair_edamame_apk_repository || true' ''
assert_eq "set -e, the APK repair at the start fails: one warning, the installer goes on" "$RC:$(warn_count):$(went_on)" "0:1:1"
unrepairable_keyring
DPKG_INSTALLED=1
export DPKG_INSTALLED
as_main 'check_existing_installation || true' ''
assert_eq "set -e, the repair in the check of an installed package fails: one warning, the check and the installer go on" \
    "$RC:$(warn_count):$(grep -c 'APT package is up to date' "$OUT"):$(went_on)" "0:1:1:1"
# The package routes are conditions of the main flow: a route that hands over
# to the binary does not end the installer.
reset_case
APT_CHECK_RC=100
export APT_CHECK_RC
as_main 'if install_linux_via_apt; then' 'printf "route: package\n"; else printf "route: binary\n"; fi'
assert_eq "set -e, apt refuses the new list: the binary route, the installer goes on" "$RC:$(grep -c -x 'route: binary' "$OUT"):$(went_on)" "0:1:1"
assert_absent "set -e, apt refuses the new list: no list is left" "$EDAMAME_APT_LIST"
reset_case
APT_UPDATE_RC=100
export APT_UPDATE_RC
as_main 'if install_linux_via_apt; then' 'printf "route: package\n"; else printf "route: binary\n"; fi'
assert_eq "set -e, the refresh of the package lists fails: the package route, the installer goes on" "$RC:$(grep -c -x 'route: package' "$OUT"):$(went_on)" "0:1:1"
unrepairable_keyring
rm -f "$EDAMAME_APT_LIST"
as_main 'if install_linux_via_apt; then' 'printf "route: package\n"; else printf "route: binary\n"; fi'
assert_eq "set -e, the keyring cannot be written: the binary route, the installer goes on" "$RC:$(grep -c -x 'route: binary' "$OUT"):$(went_on)" "0:1:1"
reset_case
APK_ARCH="armv7"
export APK_ARCH
as_main 'if install_linux_via_apk; then' 'printf "route: package\n"; else printf "route: binary\n"; fi'
assert_eq "set -e, apk on armv7: the binary route, the installer goes on" "$RC:$(grep -c -x 'route: binary' "$OUT"):$(went_on)" "0:1:1"
# The repairs hold without the main flow's `|| true` as well: called bare
# under `set -e`, a repair that fails returns 0.
bare() {
    (
        set -e
        "$@"
        printf '%s\n' "$NEXT_LINE"
    ) > "$OUT" 2>&1
    RC=$?
}
unrepairable_keyring
bare repair_edamame_apt_repository
assert_eq "set -e, the APT repair called bare fails: one warning, the next line runs" "$RC:$(warn_count):$(went_on)" "0:1:1"
unrepairable_apk_key
bare repair_edamame_apk_repository
assert_eq "set -e, the APK repair called bare fails: one warning, the next line runs" "$RC:$(warn_count):$(went_on)" "0:1:1"
# A line that is not in the main flow is not run: the cases above test the
# script's own lines.
as_main 'check_existing_installation' ''
assert_eq "set -e: a call the main flow does not make is refused by the helper" "$RC" "not a line of the main flow"
# --- a daemon that does not answer `status` -----------------------------------
# configure_service asks a service that is already up which account it runs
# with. One that is still starting answers with an error, and the installer
# goes on to restart it. The lines are the script's own, run under `set -e`.
{
    printf 'ask_running_service() {\n'
    awk '/^configure_service\(\) \{$/ { f = 1 } f && /^}$/ { exit }
         f && /verifying credentials\.\.\."$/ { on = 1 }
         on && /^ *if \[ \$status_exit_code -eq 0 \]/ { exit }
         on { print }' "$INSTALL_SH"
    printf 'printf "status exit code %%s, said %%s\\n" "$status_exit_code" "$STATUS_OUTPUT"\n}\n'
} > "$WORK/ask_running_service.sh"
# shellcheck disable=SC1091
. "$WORK/ask_running_service.sh"
printf '#!/bin/sh\necho "$STATUS_ANSWER"\nexit "$STATUS_RC"\n' > "$MOCK_BIN/edamame_posture"
export STATUS_ANSWER STATUS_RC
RESOLVED_BINARY_PATH="$MOCK_BIN/edamame_posture"
STATUS_ANSWER="not ready"
STATUS_RC=2
bare ask_running_service
assert_eq "set -e, the running service does not answer yet: its error is read, the installer goes on" \
    "$RC:$(grep -c -x 'status exit code 2, said not ready' "$OUT"):$(went_on)" "0:1:1"
STATUS_ANSWER="Is connected: true"
STATUS_RC=0
bare ask_running_service
assert_eq "set -e, the running service answers: its answer is read" \
    "$RC:$(grep -c -x 'status exit code 0, said Is connected: true' "$OUT"):$(went_on)" "0:1:1"
# --- a daemon that answers root and the administrators only -------------------
# The account of GitHub's Linux machines may use sudo and is neither: asked
# without sudo, a daemon that runs reads as one that does not answer.
cat > "$MOCK_BIN/edamame_posture" <<'EOF'
#!/bin/sh
[ -n "${AS_ROOT:-}" ] || { echo "$1 was refused. Run the command with sudo." >&2; exit 2; }
echo "Is connected: true"
EOF
cat > "$MOCK_BIN/as-root" <<'EOF'
#!/bin/sh
AS_ROOT=1 exec "$@"
EOF
chmod +x "$MOCK_BIN/edamame_posture" "$MOCK_BIN/as-root"
# In a subshell: both functions put `set -e` back.
ask_as() {
    (
        sleep() { :; }
        SUDO="$1"
        if wait_for_daemon_ready "$MOCK_BIN/edamame_posture" 4; then echo ready; fi
        show_daemon_status "$MOCK_BIN/edamame_posture"
    ) > "$OUT" 2>&1
    printf '%s:%s' "$(grep -c -x 'ready' "$OUT")" "$(grep -c 'Is connected: true' "$OUT")"
}
assert_eq "a daemon that answers administrators only, asked through sudo: ready, its status shown" \
    "$(ask_as "$MOCK_BIN/as-root")" "1:1"
assert_eq "the same daemon asked without sudo does not read as ready" "$(ask_as "")" "0:0"
assert_eq "the exit trap writes the state file only" "$(grep -c -x -F "trap 'write_state_file' EXIT" "$INSTALL_SH"):$(grep -c '^trap ' "$INSTALL_SH")" "1:1"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
