#!/usr/bin/env bash
# Fault cases for the package repository block of install.sh: a write that
# stops half way, a path the block writes that is not a regular file, a
# download of the installer that stops inside the block, a failure between
# two writes of the block.
#
# The block is loaded from between its two marker lines, as
# install_repo_test.sh does, with its paths pointed at a scratch root: no
# root, no network, no package manager. The file is the same in the
# edamame_posture and edamame_cli repositories; the last section runs only
# where install.sh has check_existing_installation.
#
# The cases are numbered. Those named R assert what the block must do in a
# fault; those named G pin a state install_repo_test.sh does not assert. R6
# is a known limitation: it is reported and not counted as a failure.
#
# The cases that run the block (R4, R5, G1, G2, G4) run twice: once with
# $SUDO empty, as the installer runs as root, once through a stand-in for
# sudo that lets one privileged command run at a time (ONE_AT_A_TIME_SUDO,
# as in install_repo_test.sh), as it runs for another account. A case in
# which two privileged commands were alive at once fails.
#
#   bash tests/installer/install_repo_faults_test.sh
#   dash tests/installer/install_repo_faults_test.sh
#   PIPE_SH=dash bash tests/installer/install_repo_faults_test.sh
#
# PIPE_SH is the shell a cut copy of the installer is piped into (default
# sh), as `curl ... | sh` does.
#
# The EDAMAME_* / SUDO assignments are read by the sourced block.
# shellcheck disable=SC2034,SC2030,SC2031

set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
START_MARK='# >>> EDAMAME package repositories (APT, APK) >>>'
END_MARK='# <<< EDAMAME package repositories (APT, APK) <<<'
PIPE_SH="${PIPE_SH:-sh}"

PASS=0
FAIL=0
LIMITS=0
# PASS_LABEL names the second run of the cases. An assertion that comes after
# two privileged commands were alive at once fails, and names them
# (ONE_AT_A_TIME_SUDO).
PASS_LABEL=""
ok() {
    if [ -n "${SUDO_OVERLAPS:-}" ] && [ -s "$SUDO_OVERLAPS" ]; then
        not_ok "$1"
        return
    fi
    PASS=$((PASS + 1))
    printf 'ok   - %s%s\n' "$PASS_LABEL" "$1"
}
not_ok() {
    FAIL=$((FAIL + 1))
    if [ -n "${SUDO_OVERLAPS:-}" ] && [ -s "$SUDO_OVERLAPS" ]; then
        printf 'FAIL - %s%s (two privileged commands were alive at once: %s)\n' "$PASS_LABEL" "$1" "$(tr '\n' ';' < "$SUDO_OVERLAPS")"
        : > "$SUDO_OVERLAPS"
        return
    fi
    printf 'FAIL - %s%s\n' "$PASS_LABEL" "$1"
}
known_limit() { LIMITS=$((LIMITS + 1)); printf 'limit - %s%s (a known limitation, not counted as a failure)\n' "$PASS_LABEL" "$1"; }
assert_eq() {
    if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1 (expected [$3], got [$2])"; fi
}
assert_ne() {
    if [ "$2" != "$3" ]; then ok "$1"; else not_ok "$1 (got [$2])"; fi
}
assert_absent() {
    if [ -e "$2" ] || [ -L "$2" ]; then not_ok "$1 ($2 exists)"; else ok "$1"; fi
}
file_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}
sum_of() { sha256sum < "$1" 2>/dev/null | cut -d' ' -f1; }

for _tool in base64 sha256sum; do
    if ! command -v "$_tool" >/dev/null 2>&1; then
        printf 'skip - this host has no %s: the cases run on Linux\n' "$_tool"
        exit 0
    fi
done

WORK="$(mktemp -d)"
trap 'chmod -R u+rwx "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT

BLOCK="$WORK/block.sh"
sed -n "/^$START_MARK\$/,/^$END_MARK\$/p" "$INSTALL_SH" > "$BLOCK"
info() { printf '[INFO] %s\n' "$1"; }
warn() { printf '[WARN] %s\n' "$1"; }
SUDO=""
# shellcheck disable=SC1090
. "$BLOCK"
APT_PIN="$EDAMAME_APT_KEYRING_SHA256"

# Stand-ins, first on PATH: no case may reach a package manager or a
# download tool.
MOCK_BIN="$WORK/mock_bin"
CALL_LOG="$WORK/calls"
mkdir -p "$MOCK_BIN"
for _tool in apt-get apk curl wget gpg gpgv; do
    # shellcheck disable=SC2016 # expanded by the stand-in, not here
    printf '#!/bin/sh\nprintf "%s %%s\\n" "$*" >> "$CALL_LOG"\nexit 1\n' "$_tool" > "$MOCK_BIN/$_tool"
    chmod +x "$MOCK_BIN/$_tool"
done
printf '#!/bin/sh\necho amd64\n' > "$MOCK_BIN/dpkg"
chmod +x "$MOCK_BIN/dpkg"
# The one thing the block asks apk: the architecture of the host.
# shellcheck disable=SC2016 # expanded by the stand-in, not here
printf '#!/bin/sh\nif [ "$*" = "--print-arch" ]; then echo x86_64; exit 0; fi\nprintf "apk %%s\\n" "$*" >> "$CALL_LOG"\nexit 1\n' > "$MOCK_BIN/apk"
: > "$CALL_LOG"
export CALL_LOG
PATH="$MOCK_BIN:$PATH"

# A stand-in for $SUDO whose append stops after 40 bytes and fails, as a
# write does when the filesystem fills up under it.
TORN_SUDO="$WORK/torn_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "tee" ] && [ "$2" = "-a" ]; then head -c 40 >> "$3"; cat > /dev/null; exit 1; fi\nexec "$@"\n' > "$TORN_SUDO"
chmod +x "$TORN_SUDO"

# One privileged command at a time. A terminal answers one password prompt at
# a time: two sudo processes that ask at once share it, and the run can stop
# there or show the password typed. ONE_AT_A_TIME_SUDO, a stand-in for $SUDO,
# holds the directory $SUDO_HELD while its command runs. A call that finds it
# held runs all the same and logs its command, and the one it found, in
# $SUDO_OVERLAPS: the next assertion fails (ok, not_ok). It takes its own
# tools from the system directories and runs the command with the search path
# of the case. With $SUDO_WAIT set it waits that many seconds before the
# command, as sudo does while it asks for a password: a command started beside
# it is then caught, whatever the order the system runs the two in. Every call
# is counted in $SUDO_CALLS.
ONE_AT_A_TIME_SUDO="$WORK/one_at_a_time_sudo"
SUDO_HELD="$WORK/sudo_held"
SUDO_OVERLAPS="$WORK/sudo_overlaps"
SUDO_CALLS="$WORK/sudo_calls_counted"
SUDO_WAIT=""
export SUDO_HELD SUDO_OVERLAPS SUDO_CALLS SUDO_WAIT
cat > "$ONE_AT_A_TIME_SUDO" <<'STAND_IN'
#!/bin/sh
_case_path="$PATH"
PATH="/usr/bin:/bin:$PATH"
printf '%s\n' "$1" >> "$SUDO_CALLS"
if ! mkdir "$SUDO_HELD" 2>/dev/null; then
    printf '%s (beside %s)\n' "$*" "$(cat "$SUDO_HELD/command" 2>/dev/null)" >> "$SUDO_OVERLAPS"
    PATH="$_case_path"
    exec "$@"
fi
printf '%s\n' "$*" > "$SUDO_HELD/command"
if [ -n "$SUDO_WAIT" ]; then
    sleep "$SUDO_WAIT"
fi
PATH="$_case_path"
"$@"
_status=$?
PATH="/usr/bin:/bin:$PATH"
rm -r -f "$SUDO_HELD"
exit "$_status"
STAND_IN
chmod +x "$ONE_AT_A_TIME_SUDO"
: > "$SUDO_OVERLAPS"
# The stand-in itself: a command started while another one runs is logged, a
# command that runs alone is not, and the directory is released. The first
# command runs until the file $WORK/sudo_release exists: the second one starts
# beside it however slow the host is.
cat > "$WORK/hold_until_released" <<'HOLD'
#!/bin/sh
_n=0
while [ ! -e "$1" ] && [ "$_n" -lt 600 ]; do
    sleep 0.1
    _n=$((_n + 1))
done
HOLD
chmod +x "$WORK/hold_until_released"
"$ONE_AT_A_TIME_SUDO" "$WORK/hold_until_released" "$WORK/sudo_release" &
_holder=$!
_n=0
while [ ! -s "$SUDO_HELD/command" ] && [ "$_n" -lt 600 ]; do
    sleep 0.1
    _n=$((_n + 1))
done
"$ONE_AT_A_TIME_SUDO" true
: > "$WORK/sudo_release"
wait "$_holder"
_beside="$(cat "$SUDO_OVERLAPS")"
: > "$SUDO_OVERLAPS"
"$ONE_AT_A_TIME_SUDO" true
_alone="$(cat "$SUDO_OVERLAPS")"
: > "$SUDO_OVERLAPS"
assert_eq "the stand-in for sudo logs a command started while another one runs, and not one that runs alone" \
    "$_beside|$_alone|$(ls -d "$SUDO_HELD" 2>/dev/null)" "true (beside $WORK/hold_until_released $WORK/sudo_release)||"
: > "$SUDO_CALLS"
# The stand-in for the torn append runs its command through this one.
TORN_SUDO="$ONE_AT_A_TIME_SUDO $TORN_SUDO"
# The $SUDO of a case: empty in the first run of the cases, ONE_AT_A_TIME_SUDO
# in the second (run_cases).
SUITE_SUDO=""

GOOD_RING="$WORK/good.gpg"
edamame_apt_keyring_bytes > "$GOOD_RING"

OUT="$WORK/out"
RC=0
N=0
new_root() {
    N=$((N + 1))
    ROOT="$WORK/root$N"
    KEYRING_DIR="$ROOT/usr/share/keyrings"
    SRC_DIR="$ROOT/etc/apt/sources.list.d"
    mkdir -p "$KEYRING_DIR" "$SRC_DIR" "$ROOT/etc/apt/keyrings" "$ROOT/etc/apk/keys"
    EDAMAME_APT_KEYRING="$KEYRING_DIR/edamame.gpg"
    EDAMAME_APT_LIST="$SRC_DIR/edamame.list"
    EDAMAME_APK_KEY="$ROOT/etc/apk/keys/edamame.rsa.pub"
    EDAMAME_APK_REPOSITORIES="$ROOT/etc/apk/repositories"
    EDAMAME_APT_WARNED="false"
    EDAMAME_APK_WARNED="false"
    SUDO="$SUITE_SUDO"
    OUR_ENTRY="deb [arch=amd64 signed-by=$EDAMAME_APT_KEYRING] $EDAMAME_APT_REPO_URL stable main"
    printf 'https://dl-cdn.alpinelinux.org/alpine/v3.20/main\nhttps://dl-cdn.alpinelinux.org/alpine/v3.20/community\n' > "$EDAMAME_APK_REPOSITORIES"
}
run() {
    if "$@" > "$OUT" 2>&1; then RC=0; else RC=$?; fi
}
# run_bounded <seconds> <command...>: RC is "blocked" when the command did
# not return in time.
run_bounded() {
    _limit=$(($1 * 10))
    shift
    ( "$@" ) > "$OUT" 2>&1 &
    _pid=$!
    _n=0
    while kill -0 "$_pid" 2>/dev/null && [ "$_n" -lt "$_limit" ]; do
        sleep 0.1
        _n=$((_n + 1))
    done
    if kill -0 "$_pid" 2>/dev/null; then
        kill "$_pid" 2>/dev/null
        RC="blocked"
    else
        wait "$_pid"
        RC=$?
    fi
}
# After a case that blocked on <fifo>: let what still waits on it end, reader
# or writer, so that a red case leaves no process behind. The FIFO is held
# open for reading and writing for a moment.
release_fifo() {
    if [ "$RC" = "blocked" ] && [ -p "$1" ]; then
        (sleep 0.3 <> "$1") > /dev/null 2>&1
    fi
}
warn_count() { grep -c 'WARN' "$OUT"; }
# Temporary files the block makes beside its targets (mktemp "<target>.XXXXXX").
leftovers() {
    find "$ROOT" \( -name 'edamame.gpg.*' -o -name 'edamame.list.*' -o -name 'edamame.rsa.pub.*' -o -name 'repositories.*' \) | wc -l | tr -d ' '
}

# The cases that run the block, twice: first with $SUDO empty, as the
# installer runs as root, then with ONE_AT_A_TIME_SUDO as $SUDO, as it runs
# for another account (the calls after G4). A case that gives $SUDO a
# stand-in of its own sets it back to SUITE_SUDO.
run_cases() {

# =============================================================================
# R4. An append that stops half way (the filesystem fills up) must leave the
#     file as it was: a partial line in a sources list makes apt refuse every
#     source, and a partial line in apk's repositories is a repository apk
#     cannot fetch.
# =============================================================================
new_root
printf '# deb [arch=amd64 signed-by=%s] %s stable main # disabled on upgrade\n' "$EDAMAME_APT_KEYRING" "$EDAMAME_APT_REPO_URL" > "$EDAMAME_APT_LIST"
_before="$(cat "$EDAMAME_APT_LIST")"
SUDO="$TORN_SUDO"
run ensure_edamame_apt_repository
SUDO="$SUITE_SUDO"
assert_eq "R4 apt, commented list, the append is cut short: status and one warning" "$RC:$(warn_count)" "1:1"
assert_eq "R4 apt, commented list, the append is cut short: the list is as it was" "$(cat "$EDAMAME_APT_LIST")" "$_before"
new_root
_before="$(cat "$EDAMAME_APK_REPOSITORIES")"
SUDO="$TORN_SUDO"
run ensure_edamame_apk_repository
SUDO="$SUITE_SUDO"
assert_eq "R4 apk, the append is cut short: status and one warning" "$RC:$(warn_count)" "1:1"
assert_eq "R4 apk, the append is cut short: the repositories file is as it was" "$(cat "$EDAMAME_APK_REPOSITORIES")" "$_before"

# =============================================================================
# R5. A FIFO at the list path. The key path is checked for a regular file
#     (G1); the list path is not, and an append to a FIFO nobody reads never
#     returns: the installer hangs. The setup must return.
# =============================================================================
for _family in apt apk; do
    new_root
    if [ "$_family" = "apt" ]; then
        _fifo="$EDAMAME_APT_LIST"
        mkfifo "$_fifo"
        run_bounded 5 ensure_edamame_apt_repository
    else
        _fifo="$EDAMAME_APK_REPOSITORIES"
        rm -f "$_fifo"
        mkfifo "$_fifo"
        run_bounded 5 ensure_edamame_apk_repository
    fi
    assert_ne "R5 a FIFO at the $_family list path: the setup returns" "$RC" "blocked"
    release_fifo "$_fifo"
done

# =============================================================================
# G1. A FIFO, a link to a FIFO and a link to a directory at the key path are
#     "other": nothing reads them (a read of a FIFO would never return),
#     nothing is written, and under our list the status stays APT.
# =============================================================================
for _kind in fifo link-to-fifo link-to-directory; do
    new_root
    printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
    case "$_kind" in
        fifo) mkfifo "$EDAMAME_APT_KEYRING" ;;
        link-to-fifo) mkfifo "$KEYRING_DIR/pipe"; ln -s "$KEYRING_DIR/pipe" "$EDAMAME_APT_KEYRING" ;;
        link-to-directory) mkdir "$KEYRING_DIR/dir"; ln -s "$KEYRING_DIR/dir" "$EDAMAME_APT_KEYRING" ;;
    esac
    _before="$(ls -l "$KEYRING_DIR")"
    run_bounded 10 edamame_repo_key_state "$EDAMAME_APT_KEYRING" "$APT_PIN" ""
    assert_eq "G1 keyring path is a $_kind: state" "$RC:$(cat "$OUT")" "0:other"
    release_fifo "$EDAMAME_APT_KEYRING"
    run_bounded 10 repair_edamame_apt_repository
    assert_eq "G1 keyring path is a $_kind, our list: the repair returns, silent" "$RC:$(cat "$OUT")" "0:"
    release_fifo "$EDAMAME_APT_KEYRING"
    run_bounded 10 ensure_edamame_apt_repository
    assert_eq "G1 keyring path is a $_kind, our list: APT status, silent" "$RC:$(cat "$OUT")" "0:"
    release_fifo "$EDAMAME_APT_KEYRING"
    assert_eq "G1 keyring path is a $_kind: the directory is as it was" "$(ls -l "$KEYRING_DIR")" "$_before"
    rm -f "$EDAMAME_APT_LIST"
    run_bounded 10 ensure_edamame_apt_repository
    assert_eq "G1 keyring path is a $_kind, no list: binary status, one warning" "$RC:$(warn_count)" "1:1"
    release_fifo "$EDAMAME_APT_KEYRING"
    assert_absent "G1 keyring path is a $_kind, no list: no list is added" "$EDAMAME_APT_LIST"
done

# =============================================================================
# G2. The one chmod (state "mode") changes only the regular file at the key
#     path. A link whose target holds the right bytes in a closed mode is
#     "other" and its target keeps its mode; a hard link shares the file, so
#     both names get 0644, and the file holds only the public key.
# =============================================================================
new_root
printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
cp "$GOOD_RING" "$KEYRING_DIR/real.gpg"
chmod 600 "$KEYRING_DIR/real.gpg"
ln -s "$KEYRING_DIR/real.gpg" "$EDAMAME_APT_KEYRING"
run ensure_edamame_apt_repository
assert_eq "G2 link to the right bytes at 0600: APT status, silent, target mode kept" "$RC:$(cat "$OUT"):$(file_mode "$KEYRING_DIR/real.gpg")" "0::600"
new_root
printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
cp "$GOOD_RING" "$KEYRING_DIR/real.gpg"
chmod 640 "$KEYRING_DIR/real.gpg"
ln "$KEYRING_DIR/real.gpg" "$EDAMAME_APT_KEYRING"
run ensure_edamame_apt_repository
assert_eq "G2 hard link to the right bytes at 0640: mode set on the shared file" "$RC:$(file_mode "$EDAMAME_APT_KEYRING"):$(file_mode "$KEYRING_DIR/real.gpg"):$(sum_of "$KEYRING_DIR/real.gpg")" "0:644:644:$APT_PIN"

# =============================================================================
# G4. A failure between the write of the key and the write of the list. The
#     key file was there, empty: it now holds the key and stays (the run did
#     not create the file), no list, one warning, no temporary file.
# =============================================================================
if [ "$(id -u)" -ne 0 ]; then
    new_root
    : > "$EDAMAME_APT_KEYRING"
    chmod 555 "$SRC_DIR"
    run ensure_edamame_apt_repository
    chmod 755 "$SRC_DIR"
    assert_eq "G4 empty keyring, list directory not writable: binary status, one warning" "$RC:$(warn_count)" "1:1"
    assert_eq "G4 empty keyring, list directory not writable: the keyring holds the key" "$(sum_of "$EDAMAME_APT_KEYRING"):$(file_mode "$EDAMAME_APT_KEYRING")" "$APT_PIN:644"
    assert_absent "G4 empty keyring, list directory not writable: no list" "$EDAMAME_APT_LIST"
    assert_eq "G4 empty keyring, list directory not writable: no temporary file" "$(leftovers)" "0"
    # The key file was not there: the run created it, and removes it again.
    new_root
    chmod 555 "$SRC_DIR"
    run ensure_edamame_apt_repository
    chmod 755 "$SRC_DIR"
    assert_absent "G4 no keyring, list directory not writable: the keyring this run created is removed" "$EDAMAME_APT_KEYRING"
    assert_eq "G4 no keyring, list directory not writable: no temporary file" "$(leftovers)" "0"
else
    printf 'skip - %sG4 (runs as root: every directory is writable)\n' "$PASS_LABEL"
fi

}
run_cases
PASS_LABEL="through sudo: "
SUITE_SUDO="$ONE_AT_A_TIME_SUDO"
: > "$SUDO_CALLS"
run_cases
CALLS_THROUGH_SUDO="$(grep -c . "$SUDO_CALLS")"
PASS_LABEL=""
SUITE_SUDO=""
SUDO=""

# =============================================================================
# R6. `curl ... | sh` with a download that stops inside the block. A cut
#     inside a function is a syntax error and nothing runs. A cut between two
#     functions is a complete script that does nothing: it must not end with
#     status 0, or the caller believes the product is installed.
#     R6 is a known limitation, until the whole script is one function
#     called on its last line, which is not a change of the block.
# =============================================================================
_doc_start=$(grep -n "base64 -d <<'EDAMAME_EMBEDDED_KEY'" "$INSTALL_SH" | cut -d: -f1)
_fn_end=$(awk -v s="$_doc_start" 'NR > s && /^}$/ { print NR; exit }' "$INSTALL_SH")
CUT="$WORK/cut.sh"
# In the middle of a line of the base64 text.
_bytes=$(head -n $((_doc_start + 10)) "$INSTALL_SH" | wc -c | tr -d ' ')
head -c $((_bytes + 30)) "$INSTALL_SH" > "$CUT"
(cd "$WORK" && "$PIPE_SH" < "$CUT" > "$OUT" 2>&1)
RC=$?
assert_ne "G6 cut inside the embedded keyring ($PIPE_SH): the shell refuses the script" "$RC" "0"
# At the end of the line that closes the here-document, before the closing brace.
head -n $((_fn_end - 1)) "$INSTALL_SH" > "$CUT"
(cd "$WORK" && "$PIPE_SH" < "$CUT" > "$OUT" 2>&1)
RC=$?
assert_ne "G6 cut after the here-document's last line ($PIPE_SH): the shell refuses the script" "$RC" "0"
# After the function is complete: a script that defines functions and ends.
head -n "$_fn_end" "$INSTALL_SH" > "$CUT"
(cd "$WORK" && "$PIPE_SH" < "$CUT" > "$OUT" 2>&1)
RC=$?
if [ "$RC" -ne 0 ]; then
    ok "R6 cut between two functions of the block ($PIPE_SH): the run does not end with status 0"
else
    known_limit "R6 cut between two functions of the block ($PIPE_SH): the run ends with status 0"
fi
if [ -s "$OUT" ]; then
    ok "R6 cut between two functions of the block ($PIPE_SH): and it says so"
else
    known_limit "R6 cut between two functions of the block ($PIPE_SH): and nothing is said"
fi

# =============================================================================
# G5. The embedded text and its delimiter: the delimiter is not a line of
#     either body, the base64 body holds only its alphabet in lines of at most
#     76 characters, and the installer has no carriage return.
# =============================================================================
_body="$WORK/body"
sed -n "$((_doc_start + 1)),$((_fn_end - 2))p" "$INSTALL_SH" > "$_body"
assert_eq "G5 the base64 body: 31 lines, none longer than 76, only the alphabet" \
    "$(wc -l < "$_body" | tr -d ' '):$(awk 'length($0) > 76' "$_body" | wc -l | tr -d ' '):$(tr -d 'A-Za-z0-9+/=\n' < "$_body" | wc -c | tr -d ' ')" "31:0:0"
assert_eq "G5 the delimiter closes each here-document once" "$(grep -c -x 'EDAMAME_EMBEDDED_KEY' "$BLOCK")" "2"
assert_eq "G5 install.sh has no carriage return" "$(tr -cd '\r' < "$INSTALL_SH" | wc -c | tr -d ' ')" "0"

assert_eq "no case reached a package manager, a download tool or gpg" "$(cat "$CALL_LOG")" ""
if [ "$CALLS_THROUGH_SUDO" -ge 10 ]; then
    ok "the second run of the cases ran at least 10 privileged commands through the stand-in for sudo ($CALLS_THROUGH_SUDO)"
else
    not_ok "the second run of the cases ran at least 10 privileged commands through the stand-in for sudo ($CALLS_THROUGH_SUDO)"
fi
assert_eq "no case had two privileged commands alive at once" "$(cat "$SUDO_OVERLAPS")" ""

# =============================================================================
# Posture only: the places that use the block (check_existing_installation,
# install_linux_via_apt), loaded as install_callsite_test.sh loads them.
# =============================================================================
if grep -q '^check_existing_installation() {$' "$INSTALL_SH"; then
    # shellcheck disable=SC1090
    EDAMAME_INSTALL_SH_LIB=1 . "$INSTALL_SH"
    awk '/^check_existing_installation\(\) \{$/ { on = 1 } on { print } on && /^}$/ { exit }' "$INSTALL_SH" > "$WORK/check_existing_installation.sh"
    # shellcheck disable=SC1091
    . "$WORK/check_existing_installation.sh"
    set +e
    SUDO=""
    PLATFORM="linux"
    # apt-get refuses the package when APT_NO_CANDIDATE is set, as apt does
    # when no source it reads offers it.
    # shellcheck disable=SC2016
    printf '#!/bin/sh\nprintf "apt-get %%s\\n" "$*" >> "$CALL_LOG"\ncase " $* " in *" install "*) if [ -n "${APT_NO_CANDIDATE:-}" ]; then echo "E: Unable to locate package edamame-posture"; exit 100; fi ;; esac\nexit 0\n' > "$MOCK_BIN/apt-get"
    # shellcheck disable=SC2016
    printf '#!/bin/sh\ncase "$1" in\n    --print-architecture) echo amd64 ;;\n    *) if [ -n "${DPKG_INSTALLED:-}" ]; then echo "ii  edamame-posture 1.0.0-1 amd64 EDAMAME Posture"; else exit 1; fi ;;\nesac\n' > "$MOCK_BIN/dpkg"
    # shellcheck disable=SC2016
    printf '#!/bin/sh\nif [ -n "${APT_UPGRADABLE:-}" ]; then echo "edamame-posture/stable 2.0.0-1 amd64 [upgradable from: 1.0.0-1]"; fi\n' > "$MOCK_BIN/apt"
    printf '#!/bin/sh\necho "edamame_posture 1.0.0"\n' > "$MOCK_BIN/edamame_posture"
    chmod +x "$MOCK_BIN"/*
    systemd_available() { return 0; }
    fix_broken_package_state() { return 0; }
    ensure_linux_packet_capture_support() { return 0; }
    sleep() { :; }
    credentials_provided() { return 1; }
    service_agentic_update_pending() { return 1; }
    agentic_requested() { return 1; }
    call() {
        if "$@" > "$OUT" 2>&1; then RC=0; else RC=$?; fi
        set +e
    }

    # R7. The package is installed and the list is there with its entry
    #     commented out, as a release upgrade or an administrator leaves a
    #     source that is switched off. The upgrade check is not an install:
    #     it leaves the list as it is.
    new_root
    : > "$CALL_LOG"
    DPKG_INSTALLED=1
    export DPKG_INSTALLED
    cp "$GOOD_RING" "$EDAMAME_APT_KEYRING"
    chmod 644 "$EDAMAME_APT_KEYRING"
    printf '# deb [arch=amd64 signed-by=%s] %s stable main # disabled on upgrade\n' "$EDAMAME_APT_KEYRING" "$EDAMAME_APT_REPO_URL" > "$EDAMAME_APT_LIST"
    _before="$(cat "$EDAMAME_APT_LIST")"
    call check_existing_installation
    assert_eq "R7 installed package, list switched off: the upgrade check leaves the list as it is" "$(cat "$EDAMAME_APT_LIST")" "$_before"
    unset DPKG_INSTALLED

    # G8. The repository is counted as configured (another file names it)
    #     but apt has no candidate: a stanza that is switched off, an entry
    #     for another architecture. The APT route hands over to the binary,
    #     as it does when the setup fails, and does not end the installer.
    new_root
    : > "$CALL_LOG"
    printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By: %s\nEnabled: no\n' "$EDAMAME_APT_REPO_URL" "$ROOT/etc/apt/keyrings/edamame.gpg" > "$SRC_DIR/edamame.sources"
    APT_NO_CANDIDATE=1
    export APT_NO_CANDIDATE
    ( if install_linux_via_apt; then echo "returned:0"; else echo "returned:$?"; fi ) > "$OUT" 2>&1
    set +e
    unset APT_NO_CANDIDATE
    assert_eq "G8 repository in a stanza that is switched off, no candidate: the APT route returns for the binary fallback" \
        "$(grep -c '^returned:1$' "$OUT")" "1"
    assert_absent "G8 repository in a stanza that is switched off: nothing is written" "$EDAMAME_APT_LIST"
fi

printf '\n%d passed, %d failed, %d known limitations\n' "$PASS" "$FAIL" "$LIMITS"
[ "$FAIL" -eq 0 ]
