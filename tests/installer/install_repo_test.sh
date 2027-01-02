#!/usr/bin/env bash
# Tests of the package repository block of install.sh (APT, APK).
#
# The block between the two marker lines of install.sh is loaded alone, with
# its paths pointed at a scratch root: no root, no network, no package
# manager (a stand-in answers the one question the block asks apt). Each case
# builds a host state, runs the setup or the repair, and asserts the end
# state of the list, the key file and the status. The file is the same in the
# edamame_posture and edamame_cli repositories.
#
# Every case runs twice: once as the installer runs as root ($SUDO empty),
# once as it runs for another account, through a stand-in for sudo that lets
# one privileged command run at a time (ONE_AT_A_TIME_SUDO). A case in which
# two privileged commands were alive at once fails.
#
#   bash tests/installer/install_repo_test.sh
#   dash tests/installer/install_repo_test.sh
#
# The EDAMAME_* / SUDO assignments are read by the sourced block, and the
# cases that point the block at other paths run in a subshell on purpose.
# shellcheck disable=SC2034,SC2030,SC2031

set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
APT_FIXTURE="$REPO_ROOT/tests/installer/fixtures/edamame-apt-public.key"
APK_FIXTURE="$REPO_ROOT/tests/installer/fixtures/edamame-apk-public.rsa.pub"
START_MARK='# >>> EDAMAME package repositories (APT, APK) >>>'
END_MARK='# <<< EDAMAME package repositories (APT, APK) <<<'

PASS=0
FAIL=0
SKIP=0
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
skip() { SKIP=$((SKIP + 1)); printf 'skip - %s%s\n' "$PASS_LABEL" "$1"; }
assert_eq() {
    if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1 (expected [$3], got [$2])"; fi
}
assert_absent() {
    if [ -e "$2" ] || [ -L "$2" ]; then not_ok "$1 ($2 exists)"; else ok "$1"; fi
}
file_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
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
trap 'chmod -R u+rwx "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT

# The real gpg, when there is one: only the fixture cases use it.
REAL_GPG="$(command -v gpg 2>/dev/null || true)"

# --- Load the block ----------------------------------------------------------
BLOCK="$WORK/block.sh"
sed -n "/^$START_MARK\$/,/^$END_MARK\$/p" "$INSTALL_SH" > "$BLOCK"
assert_eq "install.sh has one start marker" "$(grep -c -x -F -e "$START_MARK" "$INSTALL_SH")" "1"
assert_eq "install.sh has one end marker" "$(grep -c -x -F -e "$END_MARK" "$INSTALL_SH")" "1"
info() { printf '[INFO] %s\n' "$1"; }
warn() { printf '[WARN] %s\n' "$1"; }
SUDO=""
# shellcheck disable=SC1090
. "$BLOCK"
APT_PIN="$EDAMAME_APT_KEYRING_SHA256"
APK_PIN="$EDAMAME_APK_KEY_SHA256"

HOME="$WORK/home"
TMPDIR="$WORK/tmp"
mkdir -p "$HOME" "$TMPDIR"
export HOME TMPDIR
unset GNUPGHOME

# Stand-ins, first on PATH: the package managers, the download tools and gpg
# are logged and fail. No case may reach one of them, with one exception: the
# question the block asks apt about a list it wrote, `apt-get update`
# restricted to that list. The stand-in logs it in APT_CHECK_LOG, with the
# last line of the list and the digest of the keyring apt would find, and
# the locale it was given (LC_ALL) in APT_CHECK_LOCALE. It prints
# what apt prints, and answers with APT_CHECK_RC (0, apt accepts the list,
# unless a case sets it). With another status it prints what apt prints when
# a keyring cannot check a repository: a warning, then two errors. A case
# can set the error output itself (APT_CHECK_SAYS). apk is asked one thing
# too, the architecture of the host: its stand-in logs the question in
# APK_ARCH_LOG and answers x86_64, or APK_ARCH when a case sets it (empty:
# apk does not say).
MOCK_BIN="$WORK/mock_bin"
CALL_LOG="$WORK/calls"
APT_CHECK_LOG="$WORK/apt_checks"
APT_CHECK_LOCALE="$WORK/apt_check_locale"
APK_ARCH_LOG="$WORK/apk_arch_questions"
mkdir -p "$MOCK_BIN"
for _tool in curl wget gpg gpgv; do
    # shellcheck disable=SC2016 # expanded by the stand-in, not here
    printf '#!/bin/sh\nprintf "%s %%s\\n" "$*" >> "$CALL_LOG"\nexit 1\n' "$_tool" > "$MOCK_BIN/$_tool"
    chmod +x "$MOCK_BIN/$_tool"
done
cat > "$MOCK_BIN/apk" <<'STAND_IN'
#!/bin/sh
if [ "$*" = "--print-arch" ]; then
    echo asked >> "$APK_ARCH_LOG"
    if [ -z "${APK_ARCH-x86_64}" ]; then
        exit 1
    fi
    printf '%s\n' "${APK_ARCH-x86_64}"
    exit 0
fi
printf 'apk %s\n' "$*" >> "$CALL_LOG"
exit 1
STAND_IN
chmod +x "$MOCK_BIN/apk"
cat > "$MOCK_BIN/apt-get" <<'STAND_IN'
#!/bin/sh
case "$*" in
    "update -o Dir::Etc::sourcelist="*" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0")
        _list="${3#Dir::Etc::sourcelist=}"
        printf '%s|%s|%s\n' "$*" "$(tail -n 1 "$_list" 2>/dev/null)" "$(sha256sum < "$APT_CHECK_KEYRING" 2>/dev/null | cut -d' ' -f1)" >> "$APT_CHECK_LOG"
        printf '%s\n' "${LC_ALL-not set}" > "$APT_CHECK_LOCALE"
        echo "Get:1 the output of apt-get update"
        if [ "$(wc -l < "$APT_CHECK_LOG" | tr -d ' ')" -le "${APT_CHECK_LOCKED:-0}" ]; then
            echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 4242 (apt-get)" >&2
            echo "E: Unable to lock directory /var/lib/apt/lists/" >&2
            exit 100
        fi
        if [ -n "${APT_CHECK_SAYS+set}" ]; then
            printf '%s\n' "$APT_CHECK_SAYS" >&2
        elif [ "${APT_CHECK_RC:-0}" -ne 0 ]; then
            echo "W: GPG error: the test repository stable InRelease: NO_PUBKEY 0000000000000000" >&2
            echo "E: The repository 'the test repository stable InRelease' is not signed." >&2
            echo "E: a second error of apt-get update" >&2
        else
            echo "W: a line apt-get update prints on its error output" >&2
        fi
        exit "${APT_CHECK_RC:-0}"
        ;;
esac
printf 'apt-get %s\n' "$*" >> "$CALL_LOG"
exit 1
STAND_IN
chmod +x "$MOCK_BIN/apt-get"
printf '#!/bin/sh\necho arm64\n' > "$MOCK_BIN/dpkg"
chmod +x "$MOCK_BIN/dpkg"
: > "$CALL_LOG"
: > "$APT_CHECK_LOG"
: > "$APK_ARCH_LOG"
export CALL_LOG APT_CHECK_LOG APT_CHECK_LOCALE APK_ARCH_LOG
BASE_PATH="$MOCK_BIN:$PATH"
PATH="$BASE_PATH"

# A search path with the tools the block uses, one by one, so that a case can
# leave one out.
tool_dir() {
    _dir="$WORK/tools_$1"
    mkdir -p "$_dir"
    for _tool in sh cat grep ls tail tee mktemp chmod mv rm dirname test wc dd cut awk apt-get apk base64 sha256sum; do
        if [ "$_tool" = "$1" ]; then
            continue
        fi
        _tool_path="$(PATH="$BASE_PATH" command -v "$_tool" 2>/dev/null)"
        case "$_tool_path" in
            /*) ln -sf "$_tool_path" "$_dir/$_tool" ;;
        esac
    done
    printf '%s\n' "$_dir"
}
PATH_NO_SHA256="$MOCK_BIN:$(tool_dir sha256sum)"
PATH_NO_BASE64="$MOCK_BIN:$(tool_dir base64)"
PATH_NO_MKTEMP="$MOCK_BIN:$(tool_dir mktemp)"
PATH_NO_DPKG="$(tool_dir dpkg)"
PATH_NO_AWK="$MOCK_BIN:$(tool_dir awk)"

# Stand-ins for $SUDO: one logs what runs with privileges, the others break
# one step of a write.
SUDO_LOG="$WORK/sudo_calls"
export SUDO_LOG
LOGGING_SUDO="$WORK/logging_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "$SUDO_LOG"\nexec "$@"\n' > "$LOGGING_SUDO"
SHORT_TEE_SUDO="$WORK/short_tee_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "tee" ] && [ "$2" != "-a" ]; then head -c 100 > "$2"; exit 0; fi\nexec "$@"\n' > "$SHORT_TEE_SUDO"
NO_MV_SUDO="$WORK/no_mv_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "mv" ]; then exit 1; fi\nexec "$@"\n' > "$NO_MV_SUDO"
NO_CHMOD_SUDO="$WORK/no_chmod_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "chmod" ]; then exit 1; fi\nexec "$@"\n' > "$NO_CHMOD_SUDO"
# A host where a file cannot be cut back (the append itself works).
NO_CUT_SUDO="$WORK/no_cut_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "dd" ]; then exit 1; fi\nexec "$@"\n' > "$NO_CUT_SUDO"
NO_APPEND_SUDO="$WORK/no_append_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "tee" ] && [ "$2" = "-a" ]; then cat > /dev/null; exit 0; fi\nexec "$@"\n' > "$NO_APPEND_SUDO"
BAD_MV_SUDO="$WORK/bad_mv_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "mv" ]; then head -c 100 "$3" > "$4"; rm -f "$3"; exit 0; fi\nexec "$@"\n' > "$BAD_MV_SUDO"
# An append that stops after 40 bytes and fails, as a write does when the
# filesystem fills up under it; the same on a host where the file cannot be
# cut back afterwards.
TORN_SUDO="$WORK/torn_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "tee" ] && [ "$2" = "-a" ]; then head -c 40 >> "$3"; cat > /dev/null; exit 1; fi\nexec "$@"\n' > "$TORN_SUDO"
TORN_NO_CUT_SUDO="$WORK/torn_no_cut_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "tee" ] && [ "$2" = "-a" ]; then head -c 40 >> "$3"; cat > /dev/null; exit 1; fi\nif [ "$1" = "dd" ]; then exit 1; fi\nexec "$@"\n' > "$TORN_NO_CUT_SUDO"
# An append that writes every byte and still reports a failure, as a write
# does when the error comes with the close of the file.
FAILED_APPEND_SUDO="$WORK/failed_append_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "tee" ] && [ "$2" = "-a" ]; then cat >> "$3"; exit 1; fi\nexec "$@"\n' > "$FAILED_APPEND_SUDO"
# The same on a host where the file cannot be cut back afterwards.
FAILED_APPEND_NO_CUT_SUDO="$WORK/failed_append_no_cut_sudo"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = "tee" ] && [ "$2" = "-a" ]; then cat >> "$3"; exit 1; fi\nif [ "$1" = "dd" ]; then exit 1; fi\nexec "$@"\n' > "$FAILED_APPEND_NO_CUT_SUDO"
# A host where the account cannot read a file and a command run with
# privileges can. The account sees $PRIV_PATH, a file it cannot read; a
# command run through this stand-in is given $PRIV_SHADOW in its place, and
# its name is logged in $PRIV_LOG. The stand-in fails call number
# $PRIV_FAIL_AT of the command $PRIV_FAIL_CMD, and prints $PRIV_WC_SAYS as
# the answer of wc when a case sets it ("EMPTY": nothing).
PRIV_SUDO="$WORK/priv_sudo"
PRIV_LOG="$WORK/priv_calls"
PRIV_COUNT="$WORK/priv_count"
PRIV_SHADOW="$WORK/priv_shadow"
PRIV_PATH=""
PRIV_FAIL_CMD=""
PRIV_FAIL_AT=0
PRIV_WC_SAYS=""
export PRIV_LOG PRIV_COUNT PRIV_SHADOW PRIV_PATH PRIV_FAIL_CMD PRIV_FAIL_AT PRIV_WC_SAYS
cat > "$PRIV_SUDO" <<'STAND_IN'
#!/bin/sh
printf '%s\n' "$1" >> "$PRIV_LOG"
if [ "$1" = "$PRIV_FAIL_CMD" ]; then
    n=$(cat "$PRIV_COUNT" 2>/dev/null || echo 0)
    n=$((n + 1))
    echo "$n" > "$PRIV_COUNT"
    if [ "$n" -eq "$PRIV_FAIL_AT" ]; then
        exit 1
    fi
fi
if [ "$1" = "wc" ] && [ -n "$PRIV_WC_SAYS" ]; then
    if [ "$PRIV_WC_SAYS" != "EMPTY" ]; then
        printf '%s\n' "$PRIV_WC_SAYS"
    fi
    exit 0
fi
for arg in "$@"; do
    case "$arg" in
        "$PRIV_PATH") set -- "$@" "$PRIV_SHADOW" ;;
        "of=$PRIV_PATH") set -- "$@" "of=$PRIV_SHADOW" ;;
        *) set -- "$@" "$arg" ;;
    esac
    shift
done
exec "$@"
STAND_IN
chmod +x "$LOGGING_SUDO" "$SHORT_TEE_SUDO" "$NO_MV_SUDO" "$NO_CHMOD_SUDO" "$NO_APPEND_SUDO" "$BAD_MV_SUDO" "$TORN_SUDO" "$TORN_NO_CUT_SUDO" "$NO_CUT_SUDO" "$FAILED_APPEND_SUDO" "$FAILED_APPEND_NO_CUT_SUDO" "$PRIV_SUDO"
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
# Every stand-in for $SUDO above runs its command through this one.
LOGGING_SUDO="$ONE_AT_A_TIME_SUDO $LOGGING_SUDO"
SHORT_TEE_SUDO="$ONE_AT_A_TIME_SUDO $SHORT_TEE_SUDO"
NO_MV_SUDO="$ONE_AT_A_TIME_SUDO $NO_MV_SUDO"
NO_CHMOD_SUDO="$ONE_AT_A_TIME_SUDO $NO_CHMOD_SUDO"
NO_CUT_SUDO="$ONE_AT_A_TIME_SUDO $NO_CUT_SUDO"
NO_APPEND_SUDO="$ONE_AT_A_TIME_SUDO $NO_APPEND_SUDO"
BAD_MV_SUDO="$ONE_AT_A_TIME_SUDO $BAD_MV_SUDO"
TORN_SUDO="$ONE_AT_A_TIME_SUDO $TORN_SUDO"
TORN_NO_CUT_SUDO="$ONE_AT_A_TIME_SUDO $TORN_NO_CUT_SUDO"
FAILED_APPEND_SUDO="$ONE_AT_A_TIME_SUDO $FAILED_APPEND_SUDO"
FAILED_APPEND_NO_CUT_SUDO="$ONE_AT_A_TIME_SUDO $FAILED_APPEND_NO_CUT_SUDO"
PRIV_SUDO="$ONE_AT_A_TIME_SUDO $PRIV_SUDO"
# The $SUDO of a case: empty in the first run of the cases, ONE_AT_A_TIME_SUDO
# in the second (run_cases).
SUITE_SUDO=""
# A search path where wc fails, for a file whose size cannot be read.
mkdir -p "$WORK/failing_wc"
printf '#!/bin/sh\nexit 1\n' > "$WORK/failing_wc/wc"
chmod +x "$WORK/failing_wc/wc"
PATH_FAILING_WC="$WORK/failing_wc:$BASE_PATH"

# --- The scratch root --------------------------------------------------------
ROOT="$WORK/root"
KEYRING_DIR="$ROOT/usr/share/keyrings"
SOURCES_DIR="$ROOT/etc/apt/sources.list.d"
OTHER_KEYRING="$ROOT/etc/apt/keyrings/edamame.gpg"
GOOD_RING="$WORK/good.gpg"
edamame_apt_keyring_bytes > "$GOOD_RING"
OLD_RING="$WORK/old.gpg"
printf 'an earlier keyring of ours, for the tests\n' > "$OLD_RING"
OLD_RING_SUM="$(sum_of "$OLD_RING")"
OLD_APK_KEY="$WORK/old.rsa.pub"
printf 'an earlier key file of ours, for the tests\n' > "$OLD_APK_KEY"
OLD_APK_SUM="$(sum_of "$OLD_APK_KEY")"
OTHER_RING="$WORK/other.gpg"
printf 'a keyring this installer did not write\n' > "$OTHER_RING"
OUT="$WORK/out"
RC=0
APK_BASE_TEXT='https://dl-cdn.alpinelinux.org/alpine/v3.20/main
https://dl-cdn.alpinelinux.org/alpine/v3.20/community'

reset_case() {
    chmod -R u+rwx "$ROOT" 2>/dev/null
    rm -rf "$ROOT"
    mkdir -p "$KEYRING_DIR" "$SOURCES_DIR" "$ROOT/etc/apt/keyrings" "$ROOT/etc/apk/keys"
    EDAMAME_APT_KEYRING="$KEYRING_DIR/edamame.gpg"
    EDAMAME_APT_LIST="$SOURCES_DIR/edamame.list"
    EDAMAME_APK_KEY="$ROOT/etc/apk/keys/edamame.rsa.pub"
    EDAMAME_APK_REPOSITORIES="$ROOT/etc/apk/repositories"
    EDAMAME_APT_KEYRING_SHA256="$APT_PIN"
    EDAMAME_APT_KEYRING_PREVIOUS_SHA256=""
    EDAMAME_APK_KEY_SHA256="$APK_PIN"
    EDAMAME_APK_KEY_PREVIOUS_SHA256=""
    EDAMAME_APT_WARNED="false"
    EDAMAME_APK_WARNED="false"
    EDAMAME_APT_REPO_CHANGED="unset"
    PATH="$BASE_PATH"
    SUDO="$SUITE_SUDO"
    TMPDIR="$WORK/tmp"
    : > "$SUDO_LOG"
    : > "$APT_CHECK_LOG"
    : > "$APK_ARCH_LOG"
    unset APT_CHECK_RC APT_CHECK_SAYS APT_CHECK_LOCKED APK_ARCH
    APT_CHECK_KEYRING="$EDAMAME_APT_KEYRING"
    export APT_CHECK_KEYRING
    printf '%s\n' "$APK_BASE_TEXT" > "$EDAMAME_APK_REPOSITORIES"
}
reset_case
OUR_ENTRY="deb [arch=arm64 signed-by=$EDAMAME_APT_KEYRING] $EDAMAME_APT_REPO_URL stable main"
REPO_NAME="${EDAMAME_APT_REPO_URL#https://}"
APK_CONFIGURED_TEXT="$APK_BASE_TEXT
$EDAMAME_APK_REPO_URL"

our_list() { printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"; chmod 644 "$EDAMAME_APT_LIST"; }
good_keyring() { cp "$GOOD_RING" "$EDAMAME_APT_KEYRING"; chmod 644 "$EDAMAME_APT_KEYRING"; }
valid_configuration() { our_list; good_keyring; }
apk_entry() { printf '%s\n' "$APK_CONFIGURED_TEXT" > "$EDAMAME_APK_REPOSITORIES"; }
apk_good_key() { cp "$APK_FIXTURE" "$EDAMAME_APK_KEY"; chmod 644 "$EDAMAME_APK_KEY"; }
# Every setup of the suite that returns another status than 0 must leave
# EDAMAME_APT_REPO_CHANGED at "false", whatever it wrote on its way: counted
# here, asserted once at the end.
SETUPS_FAILED=0
SETUPS_FAILED_CHANGED=0
run_setup() {
    ensure_edamame_apt_repository > "$OUT" 2>&1
    RC=$?
    if [ "$RC" -ne 0 ]; then
        SETUPS_FAILED=$((SETUPS_FAILED + 1))
        if [ "$EDAMAME_APT_REPO_CHANGED" != "false" ]; then
            SETUPS_FAILED_CHANGED=$((SETUPS_FAILED_CHANGED + 1))
        fi
    fi
}
run_repair() { repair_edamame_apt_repository > "$OUT" 2>&1; RC=$?; }
run_apk_setup() { ensure_edamame_apk_repository > "$OUT" 2>&1; RC=$?; }
run_apk_repair() { repair_edamame_apk_repository > "$OUT" 2>&1; RC=$?; }
warn_count() { grep -c 'WARN' "$OUT"; }
# run_bounded <seconds> <command...>: RC is "blocked" when the command did not
# return in time, as a write to a FIFO nobody reads does not. The command
# runs in a subshell: what it prints is in $OUT, what it sets is lost.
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
# After a case that blocked on <fifo>: let what still waits on it end, so
# that a red case leaves no process behind. The FIFO is held open for reading
# and writing for a moment: a reader that waits for a writer gets one, then
# the end of the data; a writer that waits for a reader gets one.
release_fifo() {
    if [ "$RC" = "blocked" ] && [ -p "$1" ]; then
        (sleep 0.3 <> "$1") > /dev/null 2>&1
    fi
}
# Everything under the scratch root: names, inodes, modes, owners, and for
# what is not a directory sizes, link targets and contents. Two equal
# snapshots: nothing was replaced, removed or changed. A directory's own size
# is left out: a temporary file created and removed in it changes it and
# leaves the host as it was. No dates: ls shows them to the minute, so they
# told two writes apart only when the minute changed between them, and a write
# that is put back then failed the case.
snapshot() {
    find "$ROOT" | sort | while IFS= read -r _path; do
        if [ -d "$_path" ] && [ ! -L "$_path" ]; then
            # shellcheck disable=SC2012 # the fields of ls are what is compared
            printf '%s %s\n' "$(ls -ldi "$_path" | awk '{ print $1, $2, $4, $5 }')" "$_path"
            continue
        fi
        # shellcheck disable=SC2012 # the fields of ls are what is compared
        printf '%s %s %s\n' "$(ls -ldi "$_path" | awk '{ print $1, $2, $3, $4, $5, $6 }')" "$_path" \
            "$(readlink "$_path")"
        if [ -f "$_path" ] && [ -r "$_path" ]; then
            sum_of "$_path"
        fi
    done 2>/dev/null
}
assert_untouched() {
    if [ "$(snapshot)" = "$2" ]; then ok "$1"; else not_ok "$1 (the scratch root changed)"; fi
}
assert_keyring_good() {
    if [ "$(sum_of "$EDAMAME_APT_KEYRING")" = "$APT_PIN" ]; then ok "$1"; else not_ok "$1"; fi
}
leftovers() { find "$1" -name "$2.*" 2>/dev/null | wc -l | tr -d ' '; }
# The question the block asks apt, as the stand-in logs it: the arguments,
# the last line of the list and the digest of the keyring at that moment.
apt_checks() { wc -l < "$APT_CHECK_LOG" | tr -d ' '; }
apk_arch_questions() { wc -l < "$APK_ARCH_LOG" | tr -d ' '; }
entries_in() { find "$1" -mindepth 1 | wc -l | tr -d ' '; }

# --- The cases, run twice ----------------------------------------------------
# Sections 1 to 8 run first with $SUDO empty, as the installer runs as root,
# then with ONE_AT_A_TIME_SUDO as $SUDO, as it runs for another account (the
# calls after section 8). A case that gives $SUDO a stand-in of its own sets
# it back to SUITE_SUDO.
run_cases() {

# --- 1. the embedded keys ----------------------------------------------------
assert_eq "apt: the embedded keyring has the pinned SHA-256" "$(edamame_apt_keyring_bytes | sha256sum | cut -d' ' -f1)" "$APT_PIN"
assert_eq "apt: the pin is a SHA-256" "$(printf '%s\n' "$APT_PIN" | grep -c -x '[0-9a-f]\{64\}')" "1"
# The fixture is the key as the repository serves it, in armor. Its body,
# decoded, is the binary key: the bytes `gpg --dearmor` writes.
assert_eq "apt: the embedded keyring is the fixture key, decoded" \
    "$(sed -e '1,/^$/d' -e '/^=/,$d' -e '/^-----END/,$d' "$APT_FIXTURE" | base64 -d | sha256sum | cut -d' ' -f1)" "$APT_PIN"
if [ -n "$REAL_GPG" ]; then
    [ -d "$WORK/gpg_home" ] || mkdir -m 700 "$WORK/gpg_home"
    assert_eq "apt: the embedded keyring is what gpg --dearmor gives for the fixture key" \
        "$("$REAL_GPG" --homedir "$WORK/gpg_home" --batch --no-tty --dearmor < "$APT_FIXTURE" 2>/dev/null | sha256sum | cut -d' ' -f1)" "$APT_PIN"
    assert_eq "apt: gpg reads one primary key in the embedded keyring, the repository's" \
        "$("$REAL_GPG" --homedir "$WORK/gpg_home" --batch --no-tty --with-colons --import-options show-only --import "$GOOD_RING" 2>/dev/null | awk -F: '$1 == "pub" { n++ } $1 == "fpr" && !f { f = $10 } END { print n ":" f }')" \
        "1:D1C58B47675E486792DAFBAE42A2002B57F1A203"
    "${REAL_GPG}conf" --homedir "$WORK/gpg_home" --kill all >/dev/null 2>&1 || true
else
    skip "gpg is not installed: the embedded keyring is not compared with gpg --dearmor of the fixture"
fi
edamame_apk_key_bytes > "$WORK/apk_key"
if cmp -s "$WORK/apk_key" "$APK_FIXTURE"; then
    ok "apk: the embedded key is the fixture key file, byte for byte"
else
    not_ok "apk: the embedded key is the fixture key file, byte for byte"
fi
assert_eq "apk: the embedded key has the pinned SHA-256" "$(sum_of "$WORK/apk_key")" "$APK_PIN"
assert_eq "no earlier keyring is listed today" "$EDAMAME_APT_KEYRING_PREVIOUS_SHA256$EDAMAME_APK_KEY_PREVIOUS_SHA256" ""

# --- 2. the state of a key file ----------------------------------------------
key_state() { edamame_repo_key_state "$EDAMAME_APT_KEYRING" "$EDAMAME_APT_KEYRING_SHA256" "$EDAMAME_APT_KEYRING_PREVIOUS_SHA256"; }
reset_case
assert_eq "state: no file" "$(key_state)" "absent"
: > "$EDAMAME_APT_KEYRING"
assert_eq "state: empty file" "$(key_state)" "absent"
good_keyring
assert_eq "state: the embedded bytes, 0644" "$(key_state)" "good"
chmod 600 "$EDAMAME_APT_KEYRING"
assert_eq "state: the embedded bytes, 0600" "$(key_state)" "mode"
chmod 640 "$EDAMAME_APT_KEYRING"
assert_eq "state: the embedded bytes, 0640" "$(key_state)" "mode"
cp "$OLD_RING" "$EDAMAME_APT_KEYRING"
chmod 644 "$EDAMAME_APT_KEYRING"
assert_eq "state: an unknown file" "$(key_state)" "other"
EDAMAME_APT_KEYRING_PREVIOUS_SHA256="0000 $OLD_RING_SUM"
assert_eq "state: a file whose digest is in the earlier list" "$(key_state)" "previous"
EDAMAME_APT_KEYRING_PREVIOUS_SHA256="${OLD_RING_SUM%????}"
assert_eq "state: an earlier digest that is only the beginning of the file's" "$(key_state)" "other"
EDAMAME_APT_KEYRING_PREVIOUS_SHA256="${OLD_RING_SUM}00"
assert_eq "state: an earlier digest that only begins with the file's" "$(key_state)" "other"
EDAMAME_APT_KEYRING_PREVIOUS_SHA256=""
good_keyring
EDAMAME_APT_KEYRING_SHA256="${APT_PIN%????}"
assert_eq "state: a pin that is only the beginning of the digest" "$(key_state)" "other"
EDAMAME_APT_KEYRING_SHA256="${APT_PIN}00"
assert_eq "state: a pin that only begins with the digest" "$(key_state)" "other"
EDAMAME_APT_KEYRING_SHA256="$APT_PIN"
head -c 1000 "$GOOD_RING" > "$EDAMAME_APT_KEYRING"
assert_eq "state: the beginning of the embedded bytes" "$(key_state)" "other"
cat "$GOOD_RING" "$OTHER_RING" > "$EDAMAME_APT_KEYRING"
assert_eq "state: the embedded bytes followed by more" "$(key_state)" "other"
cp "$APT_FIXTURE" "$EDAMAME_APT_KEYRING"
assert_eq "state: the key in armor" "$(key_state)" "other"
rm -f "$EDAMAME_APT_KEYRING"
mkdir "$EDAMAME_APT_KEYRING"
assert_eq "state: a directory" "$(key_state)" "other"
rmdir "$EDAMAME_APT_KEYRING"
ln -s "$KEYRING_DIR/nowhere" "$EDAMAME_APT_KEYRING"
assert_eq "state: a symbolic link that leads nowhere" "$(key_state)" "other"
rm -f "$EDAMAME_APT_KEYRING"
cp "$GOOD_RING" "$KEYRING_DIR/real.gpg"
chmod 644 "$KEYRING_DIR/real.gpg"
ln -s "$KEYRING_DIR/real.gpg" "$EDAMAME_APT_KEYRING"
assert_eq "state: a symbolic link to the embedded bytes" "$(key_state)" "good"
chmod 600 "$KEYRING_DIR/real.gpg"
assert_eq "state: a symbolic link to the embedded bytes, 0600" "$(key_state)" "other"
EDAMAME_APT_KEYRING_PREVIOUS_SHA256="$OLD_RING_SUM"
cp "$OLD_RING" "$KEYRING_DIR/real.gpg"
assert_eq "state: a symbolic link to an earlier keyring" "$(key_state)" "other"
reset_case
good_keyring
PATH="$PATH_NO_SHA256"
_state="$(key_state)"
PATH="$BASE_PATH"
assert_eq "state: no sha256sum" "$_state" "unread"
if [ "$(id -u)" -ne 0 ]; then
    chmod 000 "$EDAMAME_APT_KEYRING"
    assert_eq "state: a file this account cannot read, no privileges" "$(key_state)" "unread"
    SUDO="$LOGGING_SUDO"
    assert_eq "state: a file this account cannot read, privileges that cannot either" "$(key_state)" "unread"
    SUDO="$SUITE_SUDO"
    chmod 644 "$EDAMAME_APT_KEYRING"
else
    skip "state: unreadable files (runs as root: every file is readable)"
fi

# --- 3. APT, a host without the repository -----------------------------------
reset_case
run_setup
assert_eq "fresh: status" "$RC" "0"
assert_keyring_good "fresh: the keyring is the embedded one"
assert_eq "fresh: keyring mode" "$(file_mode "$EDAMAME_APT_KEYRING")" "644"
assert_eq "fresh: the list" "$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" "$OUR_ENTRY"
assert_eq "fresh: list mode" "$(file_mode "$EDAMAME_APT_LIST")" "644"
assert_eq "fresh: reported as changed" "$EDAMAME_APT_REPO_CHANGED" "true"
assert_eq "fresh: apt is asked once about the list, with the entry and the keyring in place" "$(cat "$APT_CHECK_LOG")" \
    "update -o Dir::Etc::sourcelist=$EDAMAME_APT_LIST -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0|$OUR_ENTRY|$APT_PIN"
assert_eq "fresh: what apt prints for that question is not shown" "$(grep -c 'apt-get update' "$OUT")" "0"
assert_eq "fresh: no warning" "$(warn_count)" "0"
assert_eq "fresh: nothing else in the keyring directory" "$(entries_in "$KEYRING_DIR")" "1"
assert_eq "fresh: nothing else in the sources directory" "$(entries_in "$SOURCES_DIR")" "1"
assert_eq "fresh: the list is then ours" "$(edamame_apt_list_state)" "ours"
BEFORE="$(snapshot)"
run_setup
assert_eq "second setup: status and output" "$RC:$(cat "$OUT")" "0:"
assert_eq "second setup: not reported as changed" "$EDAMAME_APT_REPO_CHANGED" "false"
assert_untouched "second setup: nothing touched" "$BEFORE"
run_repair
assert_eq "repair after setup: status and output" "$RC:$(cat "$OUT")" "0:"
assert_untouched "repair after setup: nothing touched" "$BEFORE"
# No architecture from dpkg: amd64, as before.
reset_case
PATH="$PATH_NO_DPKG"
run_setup
PATH="$BASE_PATH"
assert_eq "fresh, no dpkg: the entry names amd64" "$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" \
    "deb [arch=amd64 signed-by=$EDAMAME_APT_KEYRING] $EDAMAME_APT_REPO_URL stable main"
# The valid keyring of an earlier run, no list.
reset_case
good_keyring
_inode="$(ls -di "$EDAMAME_APT_KEYRING")"
run_setup
assert_eq "good keyring, no list: status" "$RC" "0"
assert_eq "good keyring, no list: the list is written" "$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" "$OUR_ENTRY"
assert_eq "good keyring, no list: reported as changed" "$EDAMAME_APT_REPO_CHANGED" "true"
assert_eq "good keyring, no list: the keyring is not written again" "$(ls -di "$EDAMAME_APT_KEYRING")" "$_inode"
reset_case
run_repair
assert_eq "repair, no repository: status and output" "$RC:$(cat "$OUT")" "0:"
assert_absent "repair, no repository: no list" "$EDAMAME_APT_LIST"
assert_absent "repair, no repository: no keyring" "$EDAMAME_APT_KEYRING"
: > "$EDAMAME_APT_LIST"
run_setup
assert_eq "empty list file: the repository is added" "$RC:$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" "0:$OUR_ENTRY"

# --- 4. APT, a host that has the repository as this installer wrote it -------
# Valid, and nothing a run could need is usable: no temporary directory, no
# mktemp, no sha256sum, no base64. Untouched, APT, silent.
for _case in plain tmpdir-missing no-mktemp no-base64 no-sha256sum; do
    for _mode in setup repair; do
        reset_case
        valid_configuration
        BEFORE="$(snapshot)"
        case "$_case" in
            tmpdir-missing) TMPDIR="$WORK/missing_tmp" ;;
            no-mktemp) PATH="$PATH_NO_MKTEMP" ;;
            no-base64) PATH="$PATH_NO_BASE64" ;;
            no-sha256sum) PATH="$PATH_NO_SHA256" ;;
        esac
        SUDO="$LOGGING_SUDO"
        "run_$_mode"
        PATH="$BASE_PATH"
        assert_eq "valid configuration, $_case, $_mode: status and output" "$RC:$(cat "$OUT")" "0:"
        assert_untouched "valid configuration, $_case, $_mode: untouched" "$BEFORE"
        assert_eq "valid configuration, $_case, $_mode: nothing runs with privileges" "$(cat "$SUDO_LOG")" ""
    done
done
reset_case
valid_configuration
run_setup
assert_eq "valid configuration, setup: not reported as changed" "$EDAMAME_APT_REPO_CHANGED" "false"

# The keyring is missing or empty: restored, by the repair of every run and
# by the setup, without a temporary directory and without a network tool.
for _keyring in missing empty; do
    for _mode in setup repair; do
        reset_case
        our_list
        if [ "$_keyring" = "empty" ]; then : > "$EDAMAME_APT_KEYRING"; fi
        _list_before="$(ls -li "$EDAMAME_APT_LIST")"
        TMPDIR="$WORK/missing_tmp"
        "run_$_mode"
        assert_eq "our list, keyring $_keyring, $_mode: status" "$RC" "0"
        assert_keyring_good "our list, keyring $_keyring, $_mode: the keyring is restored"
        assert_eq "our list, keyring $_keyring, $_mode: keyring mode" "$(file_mode "$EDAMAME_APT_KEYRING")" "644"
        assert_eq "our list, keyring $_keyring, $_mode: the list is not touched" "$(ls -li "$EDAMAME_APT_LIST")" "$_list_before"
        assert_eq "our list, keyring $_keyring, $_mode: no warning" "$(warn_count)" "0"
        assert_eq "our list, keyring $_keyring, $_mode: nothing left beside the keyring" "$(leftovers "$KEYRING_DIR" edamame.gpg)" "0"
    done
done
assert_eq "our list, keyring restored by the repair: says what it did" "$(grep -c 'Repairing the EDAMAME APT keyring' "$OUT")" "1"
reset_case
our_list
run_setup
assert_eq "our list, keyring missing, setup: reported as changed" "$EDAMAME_APT_REPO_CHANGED" "true"

# A keyring apt cannot read: made readable, not written again.
for _bits in 600 640; do
    for _mode in setup repair; do
        reset_case
        valid_configuration
        chmod "$_bits" "$EDAMAME_APT_KEYRING"
        _inode="$(ls -di "$EDAMAME_APT_KEYRING")"
        "run_$_mode"
        assert_eq "our list, keyring 0$_bits, $_mode: status" "$RC" "0"
        assert_eq "our list, keyring 0$_bits, $_mode: readable by every account" "$(file_mode "$EDAMAME_APT_KEYRING")" "644"
        assert_eq "our list, keyring 0$_bits, $_mode: the same file" "$(ls -di "$EDAMAME_APT_KEYRING")" "$_inode"
    done
done
reset_case
valid_configuration
chmod 640 "$EDAMAME_APT_KEYRING"
run_setup
assert_eq "our list, keyring 0640, setup: reported as changed" "$EDAMAME_APT_REPO_CHANGED" "true"

# A keyring this installer did not write is never replaced, whatever it is:
# the key in armor, an unknown file, the right key with another beside it, a
# directory, a symbolic link. Under our list apt decides.
for _other in armored unknown two-keys directory dangling-link; do
    for _mode in setup repair; do
        reset_case
        our_list
        case "$_other" in
            armored) cp "$APT_FIXTURE" "$EDAMAME_APT_KEYRING" ;;
            unknown) cp "$OTHER_RING" "$EDAMAME_APT_KEYRING" ;;
            two-keys) cat "$GOOD_RING" "$OTHER_RING" > "$EDAMAME_APT_KEYRING" ;;
            directory) mkdir "$EDAMAME_APT_KEYRING" ;;
            dangling-link) ln -s "$KEYRING_DIR/nowhere" "$EDAMAME_APT_KEYRING" ;;
        esac
        BEFORE="$(snapshot)"
        "run_$_mode"
        assert_eq "our list, keyring $_other, $_mode: left to apt, silent" "$RC:$(cat "$OUT")" "0:"
        assert_untouched "our list, keyring $_other, $_mode: untouched" "$BEFORE"
    done
done
# The same without a list: no list is added beside a key that was not checked.
for _other in unknown directory dangling-link; do
    reset_case
    case "$_other" in
        unknown) cp "$OTHER_RING" "$EDAMAME_APT_KEYRING" ;;
        directory) mkdir "$EDAMAME_APT_KEYRING" ;;
        dangling-link) ln -s "$KEYRING_DIR/nowhere" "$EDAMAME_APT_KEYRING" ;;
    esac
    BEFORE="$(snapshot)"
    run_setup
    assert_eq "no list, keyring $_other: fallback status" "$RC" "1"
    assert_eq "no list, keyring $_other: one warning" "$(warn_count)" "1"
    # The run stops at its own look at the keyring: it never says it is adding
    # the repository, and the write of the key is not asked to refuse.
    assert_eq "no list, keyring $_other: the warning is all the run says" "$(wc -l < "$OUT" | tr -d ' '):$(grep -c 'is not the keyring this installer writes' "$OUT")" "1:1"
    assert_untouched "no list, keyring $_other: nothing written" "$BEFORE"
done
# The write of a key refuses such a file on its own, whatever its caller
# looked at: a second barrier, tried here without the first.
for _state in other unread; do
    for _other in unknown directory dangling-link; do
        reset_case
        case "$_other" in
            unknown) cp "$OTHER_RING" "$EDAMAME_APT_KEYRING" ;;
            directory) mkdir "$EDAMAME_APT_KEYRING" ;;
            dangling-link) ln -s "$KEYRING_DIR/nowhere" "$EDAMAME_APT_KEYRING" ;;
        esac
        BEFORE="$(snapshot)"
        edamame_repo_key_settle edamame_apt_keyring_bytes "$EDAMAME_APT_KEYRING" "$EDAMAME_APT_KEYRING_SHA256" "$_state" > "$OUT" 2>&1
        RC=$?
        assert_eq "key write, a file in state $_state ($_other): refused, said, not marked as created" \
            "$RC:$EDAMAME_REPO_FAILURE:$EDAMAME_REPO_KEY_CREATED" "1:$EDAMAME_APT_KEYRING is not a file this installer writes:false"
        assert_untouched "key write, a file in state $_state ($_other): nothing written" "$BEFORE"
    done
done
# A symbolic link to the right keyring is a valid configuration.
reset_case
our_list
cp "$GOOD_RING" "$KEYRING_DIR/real.gpg"
chmod 644 "$KEYRING_DIR/real.gpg"
ln -s "$KEYRING_DIR/real.gpg" "$EDAMAME_APT_KEYRING"
BEFORE="$(snapshot)"
run_setup
assert_eq "our list, keyring a link to the right one: status and output" "$RC:$(cat "$OUT")" "0:"
assert_untouched "our list, keyring a link to the right one: untouched" "$BEFORE"

# An earlier keyring of ours is replaced (a key rotation).
for _mode in setup repair; do
    reset_case
    our_list
    cp "$OLD_RING" "$EDAMAME_APT_KEYRING"
    chmod 644 "$EDAMAME_APT_KEYRING"
    EDAMAME_APT_KEYRING_PREVIOUS_SHA256="$OLD_RING_SUM"
    "run_$_mode"
    assert_eq "our list, earlier keyring, $_mode: status" "$RC" "0"
    assert_keyring_good "our list, earlier keyring, $_mode: replaced by the embedded one"
done
reset_case
cp "$OLD_RING" "$EDAMAME_APT_KEYRING"
EDAMAME_APT_KEYRING_PREVIOUS_SHA256="$OLD_RING_SUM"
run_setup
assert_eq "no list, earlier keyring: replaced and the list added" "$RC:$(sum_of "$EDAMAME_APT_KEYRING"):$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" "0:$APT_PIN:$OUR_ENTRY"
# The same file when its digest is not listed stays.
reset_case
our_list
cp "$OLD_RING" "$EDAMAME_APT_KEYRING"
run_setup
assert_eq "our list, a keyring not in the earlier list: kept" "$RC:$(sum_of "$EDAMAME_APT_KEYRING")" "0:$OLD_RING_SUM"

# --- 5. APT, the repository in another form or another place -----------------
# Every form here is the administrator's: nothing is written, APT is used.
managed_case() {
    BEFORE="$(snapshot)"
    run_setup
    assert_eq "$1, setup: the APT route, silent" "$RC:$(cat "$OUT")" "0:"
    assert_untouched "$1, setup: nothing written" "$BEFORE"
    run_repair
    assert_eq "$1, repair: silent" "$RC:$(cat "$OUT")" "0:"
    assert_untouched "$1, repair: nothing written" "$BEFORE"
}
reset_case
printf 'deb [arch=arm64 signed-by=%s] http://%s stable main\n' "$EDAMAME_APT_KEYRING" "$REPO_NAME" > "$EDAMAME_APT_LIST"
managed_case "list over http, no keyring"
good_keyring
managed_case "list over http, good keyring"
reset_case
printf 'deb [signed-by=%s] %s stable main\n' "$OTHER_KEYRING" "$EDAMAME_APT_REPO_URL" > "$EDAMAME_APT_LIST"
managed_case "list with another keyring path"
reset_case
printf 'deb %s stable main\n' "$EDAMAME_APT_REPO_URL" > "$EDAMAME_APT_LIST"
managed_case "list without signed-by"
reset_case
printf '%s\ndeb https://example.invalid/debian stable main\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
managed_case "our entry and another entry"
reset_case
printf '%s\ndeb [signed-by=%s] https://mirror.example.invalid/repo stable main\n' "$OUR_ENTRY" "$EDAMAME_APT_KEYRING" > "$EDAMAME_APT_LIST"
managed_case "our entry and a mirror entry with our keyring"
for _keyring_path in "$EDAMAME_APT_KEYRING" "$OTHER_KEYRING"; do
    case "$_keyring_path" in "$OTHER_KEYRING") _which="another keyring path" ;; *) _which="our keyring path" ;; esac
    reset_case
    printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By: %s\n' "$EDAMAME_APT_REPO_URL" "$_keyring_path" > "$SOURCES_DIR/edamame.sources"
    managed_case "repository in edamame.sources, $_which"
    reset_case
    printf 'deb [signed-by=%s] %s stable main\n' "$_keyring_path" "$EDAMAME_APT_REPO_URL" > "$SOURCES_DIR/edamame-tools.list"
    managed_case "repository in a list of another name, $_which"
    reset_case
    printf 'deb http://deb.example.invalid/debian stable main\ndeb [signed-by=%s] %s stable main\n' "$_keyring_path" "$EDAMAME_APT_REPO_URL" > "$ROOT/etc/apt/sources.list"
    managed_case "repository in sources.list, $_which"
done
reset_case
printf 'deb [signed-by=%s] http://%s stable main\n' "$OTHER_KEYRING" "$REPO_NAME" > "$SOURCES_DIR/tools.list"
managed_case "repository over http in a list of another name"
# With the list of an upgrade beside it (every entry commented out) and with
# another repository under our file name.
reset_case
printf '# %s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By: %s\n' "$EDAMAME_APT_REPO_URL" "$OTHER_KEYRING" > "$SOURCES_DIR/edamame.sources"
managed_case "commented list beside edamame.sources"
reset_case
printf 'deb https://example.invalid/debian stable main\n' > "$EDAMAME_APT_LIST"
printf 'deb [signed-by=%s] %s stable main\n' "$OTHER_KEYRING" "$EDAMAME_APT_REPO_URL" > "$SOURCES_DIR/tools.list"
managed_case "another repository under our file name, ours in another list"
# A commented mention in another file configures nothing: the repository is added.
reset_case
printf '# deb [signed-by=%s] %s stable main\n' "$OTHER_KEYRING" "$EDAMAME_APT_REPO_URL" > "$SOURCES_DIR/tools.list"
printf '# URIs: %s\n' "$EDAMAME_APT_REPO_URL" > "$SOURCES_DIR/old.sources"
run_setup
assert_eq "repository only in comments of other files: added" "$RC:$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" "0:$OUR_ENTRY"
# A file apt does not read does not count.
reset_case
printf 'deb [signed-by=%s] %s stable main\n' "$OTHER_KEYRING" "$EDAMAME_APT_REPO_URL" > "$SOURCES_DIR/edamame.list.bak"
run_setup
assert_eq "repository only in a file apt does not read: added" "$RC:$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" "0:$OUR_ENTRY"

# A deb822 file that names the repository in a stanza that is switched off:
# the administrator's choice is kept. Nothing is written, one warning names
# the file, and the status sends the caller to the binary.
stanza() {
    printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By: %s\n' "$1" "$OTHER_KEYRING"
}
OTHER_REPO="https://deb.example.invalid/debian"
disabled_case() {
    BEFORE="$(snapshot)"
    assert_eq "$1: state" "$(edamame_apt_list_state)" "disabled $2"
    run_setup
    assert_eq "$1, setup: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_eq "$1, setup: the warning names the file and says the repository is disabled there" \
        "$(grep -c -F "EDAMAME APT repository not used: it is configured in $2 and disabled there (left as it is)" "$OUT")" "1"
    assert_untouched "$1, setup: nothing written" "$BEFORE"
    assert_eq "$1, setup: apt is not asked" "$(apt_checks)" "0"
    run_repair
    assert_eq "$1, repair: silent" "$RC:$(cat "$OUT")" "0:"
    assert_untouched "$1, repair: nothing written" "$BEFORE"
}
for _value in "Enabled: no" "Enabled: No" "enabled: NO" "Enabled:no" "Enabled: false" "Enabled: off" "Enabled: 0" "Enabled: without" "Enabled: disable" "Enabled:	no	"; do
    reset_case
    { stanza "$EDAMAME_APT_REPO_URL"; printf '%s\n' "$_value"; } > "$SOURCES_DIR/edamame.sources"
    disabled_case "repository in a stanza with [$_value]" "$SOURCES_DIR/edamame.sources"
done
# The field in the middle of the stanza, and over http.
reset_case
printf 'Types: deb\nEnabled: no\nURIs: http://%s\nSuites: stable\nComponents: main\n' "$REPO_NAME" > "$SOURCES_DIR/edamame.sources"
disabled_case "repository over http in a stanza switched off by its second field" "$SOURCES_DIR/edamame.sources"
# Beside a stanza for another repository that is in use, and beside our own
# list with its entry commented out: still switched off, nothing appended.
reset_case
{ stanza "$OTHER_REPO"; printf '\n'; stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/tools.sources"
disabled_case "repository switched off beside a stanza for another repository" "$SOURCES_DIR/tools.sources"
# A comment that names the repository does not make the stanza it stands in
# one that names it.
reset_case
{ printf '# formerly %s\n' "$EDAMAME_APT_REPO_URL"; stanza "$OTHER_REPO"; printf '\n'; stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/tools.sources"
disabled_case "repository switched off beside a stanza in use whose comment names it" "$SOURCES_DIR/tools.sources"
reset_case
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n\n'; printf 'Types: deb\n# a mirror of %s\nURIs: %s\nSuites: stable\nComponents: main\n' "$EDAMAME_APT_REPO_URL" "$OTHER_REPO"; } > "$SOURCES_DIR/tools.sources"
disabled_case "repository switched off before a stanza in use with a comment that names it in the middle" "$SOURCES_DIR/tools.sources"
reset_case
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/edamame.sources"
printf '# %s # disabled on upgrade\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
disabled_case "repository switched off, our list commented out" "$SOURCES_DIR/edamame.sources"
# Two files that both switch it off: the warning names the first.
reset_case
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/a.sources"
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/b.sources"
disabled_case "repository switched off in two files" "$SOURCES_DIR/a.sources"
# A stanza that is in use anywhere wins: the repository is configured, and
# nothing is written or said.
reset_case
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n\n'; stanza "$EDAMAME_APT_REPO_URL"; } > "$SOURCES_DIR/edamame.sources"
managed_case "repository in one stanza switched off and one in use"
reset_case
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/a.sources"
stanza "$EDAMAME_APT_REPO_URL" > "$SOURCES_DIR/b.sources"
managed_case "repository switched off in one file and in use in another"
reset_case
stanza "$EDAMAME_APT_REPO_URL" > "$SOURCES_DIR/a.sources"
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/b.sources"
managed_case "repository in use in one file and switched off in another"
reset_case
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/edamame.sources"
printf 'deb [signed-by=%s] %s stable main\n' "$OTHER_KEYRING" "$EDAMAME_APT_REPO_URL" > "$SOURCES_DIR/tools.list"
managed_case "repository switched off in a stanza and in use in a list"
# What does not switch the stanza off: the field of another stanza, a value
# apt reads as yes or does not know, the field in a comment, and the same
# words in a file of the one-line format.
reset_case
{ stanza "$OTHER_REPO"; printf 'Enabled: no\n\n'; stanza "$EDAMAME_APT_REPO_URL"; } > "$SOURCES_DIR/tools.sources"
managed_case "repository in use beside a stanza for another repository that is switched off"
for _value in "Enabled: yes" "Enabled: true" "Enabled: maybe" "Enabled: nope" "# Enabled: no" "X-Enabled: no"; do
    reset_case
    { stanza "$EDAMAME_APT_REPO_URL"; printf '%s\n' "$_value"; } > "$SOURCES_DIR/edamame.sources"
    managed_case "repository in a stanza with [$_value]"
done
reset_case
printf 'deb [signed-by=%s] %s stable main\nEnabled: no\n' "$OTHER_KEYRING" "$EDAMAME_APT_REPO_URL" > "$SOURCES_DIR/tools.list"
managed_case "repository in a one-line list that also holds the words of the field"
# Several Enabled fields in one stanza: the last one counts, as for apt.
reset_case
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\nEnabled: yes\n'; } > "$SOURCES_DIR/edamame.sources"
managed_case "repository in a stanza with Enabled: no, then Enabled: yes"
reset_case
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: yes\nEnabled: no\n'; } > "$SOURCES_DIR/edamame.sources"
disabled_case "repository in a stanza with Enabled: yes, then Enabled: no" "$SOURCES_DIR/edamame.sources"
reset_case
printf 'Types: deb\nEnabled: no\nURIs: %s\nEnabled: true\nSuites: stable\nComponents: main\nEnabled: off\nSigned-By: %s\n' "$EDAMAME_APT_REPO_URL" "$OTHER_KEYRING" > "$SOURCES_DIR/edamame.sources"
disabled_case "repository in a stanza with three Enabled fields, the last one off" "$SOURCES_DIR/edamame.sources"
reset_case
printf 'Types: deb\nEnabled: no\nURIs: %s\nEnabled: off\nSuites: stable\nComponents: main\nEnabled: true\nSigned-By: %s\n' "$EDAMAME_APT_REPO_URL" "$OTHER_KEYRING" > "$SOURCES_DIR/edamame.sources"
managed_case "repository in a stanza with three Enabled fields, the last one true"
# A line of blanks inside a stanza ends it here (apt goes on with the same
# stanza): the Enabled field behind it is not read as part of the stanza, the
# repository counts as in use and nothing is written.
for _blank in ' ' '	' '  	 '; do
    reset_case
    { stanza "$EDAMAME_APT_REPO_URL"; printf '%s\nEnabled: no\n' "$_blank"; } > "$SOURCES_DIR/edamame.sources"
    managed_case "repository in a stanza, then a line of blanks ($(printf '%s' "$_blank" | wc -c | tr -d ' ') bytes), then Enabled: no"
done
# Our own list in use beside a stanza that is switched off: ours, untouched.
reset_case
valid_configuration
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/edamame.sources"
BEFORE="$(snapshot)"
run_setup
assert_eq "our list in use beside a stanza that is switched off: the APT route, silent" "$RC:$(cat "$OUT"):$(edamame_apt_list_state)" "0::ours"
assert_untouched "our list in use beside a stanza that is switched off: untouched" "$BEFORE"
# A host without awk cannot read stanzas: the file counts as it did before,
# the repository is configured there and nothing is written.
reset_case
{ stanza "$EDAMAME_APT_REPO_URL"; printf 'Enabled: no\n'; } > "$SOURCES_DIR/edamame.sources"
BEFORE="$(snapshot)"
PATH="$PATH_NO_AWK"
run_setup
PATH="$BASE_PATH"
assert_eq "stanza switched off, no awk: the APT route, silent" "$RC:$(cat "$OUT")" "0:"
assert_untouched "stanza switched off, no awk: nothing written" "$BEFORE"

# Another repository under our file name: left, one warning, the binary.
reset_case
printf 'deb https://example.invalid/debian stable main\n' > "$EDAMAME_APT_LIST"
BEFORE="$(snapshot)"
run_setup
assert_eq "another repository under our file name: fallback status" "$RC" "1"
assert_eq "another repository under our file name: one warning" "$(warn_count)" "1"
assert_untouched "another repository under our file name: nothing written" "$BEFORE"
run_setup
assert_eq "another repository under our file name, second setup of the run: no second warning" "$RC:$(warn_count)" "1:0"
run_repair
assert_eq "another repository under our file name, repair: silent" "$RC:$(cat "$OUT")" "0:"
assert_untouched "another repository under our file name, repair: nothing written" "$BEFORE"

# Every entry commented out, as a release upgrade leaves a third-party list:
# the repair does nothing; the setup adds the entry below, the keyring first.
COMMENTED="# $OUR_ENTRY # disabled on upgrade"
for _keyring in good missing; do
    reset_case
    printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
    chmod 640 "$EDAMAME_APT_LIST"
    if [ "$_keyring" = "good" ]; then good_keyring; fi
    BEFORE="$(snapshot)"
    run_repair
    assert_eq "commented list, keyring $_keyring, repair: silent" "$RC:$(cat "$OUT")" "0:"
    assert_untouched "commented list, keyring $_keyring, repair: untouched" "$BEFORE"
    _inode="$(ls -di "$EDAMAME_APT_LIST")"
    run_setup
    assert_eq "commented list, keyring $_keyring, setup: status" "$RC" "0"
    assert_eq "commented list, keyring $_keyring, setup: the entry is added below the comment" "$(cat "$EDAMAME_APT_LIST")" "$COMMENTED
$OUR_ENTRY"
    assert_eq "commented list, keyring $_keyring, setup: the same file, its mode kept" "$(ls -di "$EDAMAME_APT_LIST"):$(file_mode "$EDAMAME_APT_LIST")" "$_inode:640"
    assert_keyring_good "commented list, keyring $_keyring, setup: the keyring is in place"
    assert_eq "commented list, keyring $_keyring, setup: reported as changed" "$EDAMAME_APT_REPO_CHANGED" "true"
    assert_eq "commented list, keyring $_keyring, setup: the list is then ours" "$(edamame_apt_list_state)" "ours"
done
reset_case
printf '%s' "$COMMENTED" > "$EDAMAME_APT_LIST"
run_setup
assert_eq "commented list without a final newline: the entry is on a line of its own" "$(cat "$EDAMAME_APT_LIST")" "$COMMENTED
$OUR_ENTRY"
reset_case
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
cp "$OTHER_RING" "$EDAMAME_APT_KEYRING"
BEFORE="$(snapshot)"
run_setup
assert_eq "commented list, a keyring that is not ours: fallback status, one warning" "$RC:$(warn_count)" "1:1"
assert_untouched "commented list, a keyring that is not ours: nothing written" "$BEFORE"
# The list is a symbolic link: the entry goes through it and the link stays.
reset_case
printf '%s\n' "$COMMENTED" > "$ROOT/etc/apt/edamame.real"
ln -s "$ROOT/etc/apt/edamame.real" "$EDAMAME_APT_LIST"
run_setup
if [ -L "$EDAMAME_APT_LIST" ] && [ "$(tail -n 1 "$ROOT/etc/apt/edamame.real")" = "$OUR_ENTRY" ]; then
    ok "commented list behind a symbolic link: the link stays and the entry is added"
else
    not_ok "commented list behind a symbolic link: the link stays and the entry is added"
fi
# The link leads nowhere: the entry goes through it as well. Its target is
# created and the link stays; no file takes the place of the link.
reset_case
ln -s "$ROOT/etc/apt/edamame.real" "$EDAMAME_APT_LIST"
assert_eq "list behind a link that leads nowhere: state" "$(edamame_apt_own_list_state)" "absent"
run_setup
assert_eq "list behind a link that leads nowhere, setup: status, reported as changed" "$RC:$EDAMAME_APT_REPO_CHANGED" "0:true"
if [ -L "$EDAMAME_APT_LIST" ] && [ -f "$ROOT/etc/apt/edamame.real" ] && [ ! -L "$ROOT/etc/apt/edamame.real" ] &&
    [ "$(cat "$ROOT/etc/apt/edamame.real")" = "$OUR_ENTRY" ]; then
    ok "list behind a link that leads nowhere, setup: the link stays and its target holds the entry"
else
    not_ok "list behind a link that leads nowhere, setup: the link stays and its target holds the entry"
fi
assert_eq "list behind a link that leads nowhere, setup: the list is then ours, apt was asked once" "$(edamame_apt_list_state):$(apt_checks)" "ours:1"
assert_eq "list behind a link that leads nowhere, setup: no temporary file is left" "$(leftovers "$SOURCES_DIR" edamame.list)" "0"

# A list path that is not a regular file (a FIFO, a directory, a link to one)
# is never opened: it is "unread", the setup leaves it to apt and writes
# nothing, and nothing is ever appended to it. An append to a FIFO nobody
# reads would never return.
for _kind in fifo link-to-fifo directory link-to-directory; do
    reset_case
    case "$_kind" in
        fifo) mkfifo "$EDAMAME_APT_LIST" ;;
        link-to-fifo) mkfifo "$ROOT/etc/apt/pipe"; ln -s "$ROOT/etc/apt/pipe" "$EDAMAME_APT_LIST" ;;
        directory) mkdir "$EDAMAME_APT_LIST" ;;
        link-to-directory) mkdir "$ROOT/etc/apt/dir"; ln -s "$ROOT/etc/apt/dir" "$EDAMAME_APT_LIST" ;;
    esac
    BEFORE="$(snapshot)"
    run_bounded 5 edamame_apt_own_list_state
    assert_eq "list path is a $_kind: state" "$RC:$(cat "$OUT")" "0:unread"
    release_fifo "$EDAMAME_APT_LIST"
    run_bounded 5 ensure_edamame_apt_repository
    assert_eq "list path is a $_kind, setup: returns, left to apt, silent" "$RC:$(cat "$OUT")" "0:"
    release_fifo "$EDAMAME_APT_LIST"
    run_bounded 5 repair_edamame_apt_repository
    assert_eq "list path is a $_kind, repair: returns, silent" "$RC:$(cat "$OUT")" "0:"
    release_fifo "$EDAMAME_APT_LIST"
    # The write itself refuses such a path, whatever the state said.
    run_bounded 5 edamame_repo_add_line "$EDAMAME_APT_LIST" "$OUR_ENTRY"
    assert_eq "list path is a $_kind: a line is never added to it" "$RC" "1"
    release_fifo "$EDAMAME_APT_LIST"
    case "$_kind" in
        directory | link-to-directory)
            EDAMAME_REPO_FAILURE=""
            edamame_repo_add_line "$EDAMAME_APT_LIST" "$OUR_ENTRY" > "$OUT" 2>&1
            assert_eq "list path is a $_kind: the refusal says why" "$EDAMAME_REPO_FAILURE" "$EDAMAME_APT_LIST is not a regular file"
            ;;
    esac
    assert_untouched "list path is a $_kind: nothing written" "$BEFORE"
done

# --- 5b. APT, what apt says about a list this run wrote ----------------------
# apt is asked only about a list this run wrote: not on a host that is
# already right, not when only the keyring was restored, not by the repair.
reset_case
valid_configuration
run_setup
_setup="$(apt_checks)"
rm -f "$EDAMAME_APT_KEYRING"
run_setup
_restored="$(apt_checks)"
rm -f "$EDAMAME_APT_KEYRING"
run_repair
assert_eq "apt is not asked: valid configuration, keyring restored by the setup, keyring restored by the repair" "$_setup:$_restored:$(apt_checks)" "0:0:0"
reset_case
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
run_setup
assert_eq "commented list: apt is asked once, with the entry added" "$(apt_checks):$(cut -d'|' -f2 "$APT_CHECK_LOG")" "1:$OUR_ENTRY"
# The question is asked with privileges, like every other step that needs
# them.
reset_case
SUDO="$LOGGING_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "fresh: apt is asked with privileges" \
    "$(grep -c -x -F "apt-get update -o Dir::Etc::sourcelist=$EDAMAME_APT_LIST -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0" "$SUDO_LOG")" "1"
# apt refuses the repository (a status other than 0, as when the keyring
# cannot check its signature): what this run wrote is taken back, one
# warning with the status and the first error apt printed, the status that
# sends the caller to the binary. What was there before the run stays.
APT_SAID="The repository 'the test repository stable InRelease' is not signed."
not_added() {
    printf '[WARN] EDAMAME APT repository not added: apt-get update failed on it (%s); if apt does not accept the signature of the repository, a newer copy of this installer is needed\n' "$1"
}
for _status in 100 1 127; do
    reset_case
    BEFORE="$(snapshot)"
    APT_CHECK_RC="$_status"
    export APT_CHECK_RC
    run_setup
    assert_eq "apt refuses the list (status $_status), fresh host: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_eq "apt refuses the list (status $_status), fresh host: the warning gives the status and the first error apt printed" \
        "$(grep 'WARN' "$OUT")" "$(not_added "status $_status: $APT_SAID")"
    assert_eq "apt refuses the list (status $_status), fresh host: nothing else of what apt printed is shown" \
        "$(grep -c -e 'Get:' -e 'W: ' -e 'NO_PUBKEY' -e 'a second error' "$OUT")" "0"
    assert_untouched "apt refuses the list (status $_status), fresh host: the list and the keyring of this run are gone" "$BEFORE"
    assert_eq "apt refuses the list (status $_status), fresh host: asked once" "$(apt_checks)" "1"
    assert_eq "apt refuses the list (status $_status), fresh host: not reported as changed" "$EDAMAME_APT_REPO_CHANGED" "false"
done
reset_case
good_keyring
BEFORE="$(snapshot)"
APT_CHECK_RC=100
export APT_CHECK_RC
run_setup
assert_eq "apt refuses the list, good keyring before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
assert_untouched "apt refuses the list, good keyring before: the list is gone, the keyring stays" "$BEFORE"
assert_eq "apt refuses the list: not reported as added" "$(grep -c 'Repository added' "$OUT")" "0"
# A keyring file that was there, empty or an earlier one of ours, now holds
# the key and stays: this run did not create the file.
for _keyring in empty earlier; do
    reset_case
    if [ "$_keyring" = "empty" ]; then
        : > "$EDAMAME_APT_KEYRING"
    else
        cp "$OLD_RING" "$EDAMAME_APT_KEYRING"
        EDAMAME_APT_KEYRING_PREVIOUS_SHA256="$OLD_RING_SUM"
    fi
    APT_CHECK_RC=100
    export APT_CHECK_RC
    run_setup
    assert_eq "apt refuses the list, $_keyring keyring before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_absent "apt refuses the list, $_keyring keyring before: the list is gone" "$EDAMAME_APT_LIST"
    assert_keyring_good "apt refuses the list, $_keyring keyring before: the keyring file is not removed"
    assert_eq "apt refuses the list, $_keyring keyring before: not reported as changed, although the keyring file was written" "$EDAMAME_APT_REPO_CHANGED" "false"
done
# A list that was there with its entries commented out is put back to what
# it held, in place; behind a link, the link stays.
for _keyring in missing good; do
    reset_case
    if [ "$_keyring" = "good" ]; then good_keyring; fi
    printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
    chmod 640 "$EDAMAME_APT_LIST"
    _inode="$(ls -di "$EDAMAME_APT_LIST")"
    APT_CHECK_RC=100
    export APT_CHECK_RC
    run_setup
    assert_eq "apt refuses the list, commented list, keyring $_keyring before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_eq "apt refuses the list, commented list, keyring $_keyring before: the list holds what it held" "$(cat "$EDAMAME_APT_LIST")" "$COMMENTED"
    assert_eq "apt refuses the list, commented list, keyring $_keyring before: the same file, its mode kept" "$(ls -di "$EDAMAME_APT_LIST"):$(file_mode "$EDAMAME_APT_LIST")" "$_inode:640"
    if [ "$_keyring" = "good" ]; then
        assert_keyring_good "apt refuses the list, commented list, keyring good before: the keyring stays"
    else
        assert_absent "apt refuses the list, commented list, keyring missing before: the keyring this run created is removed" "$EDAMAME_APT_KEYRING"
    fi
done
reset_case
printf '%s\n' "$COMMENTED" > "$ROOT/etc/apt/edamame.real"
ln -s "$ROOT/etc/apt/edamame.real" "$EDAMAME_APT_LIST"
APT_CHECK_RC=100
export APT_CHECK_RC
run_setup
if [ -L "$EDAMAME_APT_LIST" ] && [ "$(cat "$ROOT/etc/apt/edamame.real")" = "$COMMENTED" ]; then
    ok "apt refuses the list, commented list behind a symbolic link: the link stays and its target holds what it held"
else
    not_ok "apt refuses the list, commented list behind a symbolic link: the link stays and its target holds what it held"
fi
# A link that led nowhere: the target the append created is left empty, the
# link stays, and the keyring this run created is removed.
reset_case
ln -s "$ROOT/etc/apt/edamame.real" "$EDAMAME_APT_LIST"
APT_CHECK_RC=100
export APT_CHECK_RC
run_setup
assert_eq "apt refuses the list behind a link that led nowhere: fallback status, one warning" "$RC:$(warn_count)" "1:1"
if [ -L "$EDAMAME_APT_LIST" ] && [ -f "$ROOT/etc/apt/edamame.real" ] && [ ! -s "$ROOT/etc/apt/edamame.real" ]; then
    ok "apt refuses the list behind a link that led nowhere: the link stays and its target is empty"
else
    not_ok "apt refuses the list behind a link that led nowhere: the link stays and its target is empty"
fi
assert_absent "apt refuses the list behind a link that led nowhere: the keyring this run created is removed" "$EDAMAME_APT_KEYRING"
assert_eq "apt refuses the list behind a link that led nowhere: the list is absent again" "$(edamame_apt_own_list_state)" "absent"
# The entry cannot be taken out again: the warning says so, and the keyring
# is left with the entry that names it.
reset_case
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
APT_CHECK_RC=100
export APT_CHECK_RC
SUDO="$NO_CUT_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "apt refuses the list and the entry cannot be taken out: fallback status, one warning" "$RC:$(warn_count)" "1:1"
assert_eq "apt refuses the list and the entry cannot be taken out: the warning says so, with the status and the error" \
    "$(grep 'WARN' "$OUT")" "[WARN] EDAMAME APT repository: apt-get update failed on it (status 100: $APT_SAID), and its entry could not be taken out of $EDAMAME_APT_LIST"
assert_keyring_good "apt refuses the list and the entry cannot be taken out: the keyring is left with the entry"
assert_eq "apt refuses the list and the entry cannot be taken out: not reported as changed" "$EDAMAME_APT_REPO_CHANGED" "false"
# A second setup in the same run asks again and warns once.
reset_case
APT_CHECK_RC=100
export APT_CHECK_RC
run_setup
run_setup
assert_eq "apt refuses the list, second setup of the run: fallback status, no second warning" "$RC:$(warn_count)" "1:0"
# What apt printed, case by case: the text of its first line that starts
# with "E: " and holds printable ASCII only is given as it is, up to 200
# bytes; a line that holds any other byte is passed over, and without such a
# line the warning gives the status alone.
# grep byte for byte. The C locale is set in a subshell, not by an assignment
# before grep: bash prints a warning of its own for that form when the locale
# of the session is one the host does not have (the last locale case below).
bytes_grep() {
    (
        LC_ALL=C
        export LC_ALL
        grep "$@"
    )
}
said_case() {
    reset_case
    APT_CHECK_RC=100
    APT_CHECK_SAYS="$2"
    export APT_CHECK_RC APT_CHECK_SAYS
    run_setup
    assert_eq "apt refuses the list, $1" "$RC:$(bytes_grep 'WARN' "$OUT")" "1:$(not_added "$3")"
    assert_eq "apt refuses the list, $1: nothing else is shown" "$(bytes_grep -c -v -e '^\[INFO\] Adding EDAMAME APT repository\.\.\.$' -e '^\[INFO\] Signing key in place ' -e '^\[WARN\] EDAMAME APT repository not added: ' "$OUT")" "0"
}
said_case "apt prints no error: the status alone" "W: a warning and nothing else" "status 100"
said_case "apt prints nothing: the status alone" "" "status 100"
said_case "apt prints two errors: the first" "$(printf 'W: a warning\nE: the first\nE: the second')" "status 100: the first"
said_case "an error whose text starts like an error line: cut once" "E: E: twice" "status 100: E: twice"
# Another program holds apt's lock on the package lists: the setup says so
# once, waits and asks again, EDAMAME_APT_LOCK_WAIT seconds at most (120; 10
# here, two waits, and `sleep` returns at once).
locked_case() {
    reset_case
    APT_CHECK_LOCKED="$2"
    export APT_CHECK_LOCKED
    _lock_wait_was="$EDAMAME_APT_LOCK_WAIT"
    EDAMAME_APT_LOCK_WAIT=10
    : > "$WORK/slept"
    sleep() { printf '%s\n' "$1" >> "$WORK/slept"; }
    run_setup
    unset -f sleep
    EDAMAME_APT_LOCK_WAIT="$_lock_wait_was"
    assert_eq "$1: status, questions to apt, seconds waited, how often it is said" \
        "$RC:$(wc -l < "$APT_CHECK_LOG" | tr -d ' '):$(awk '{ s += $1 } END { print s + 0 }' "$WORK/slept"):$(grep -c 'Another program is using apt: waiting for it, 10 seconds at most' "$OUT")" "$3"
}
assert_eq "the wait for apt's lock is 120 seconds" "$EDAMAME_APT_LOCK_WAIT" "120"
locked_case "apt's lock is held once" 1 "0:2:5:1"
assert_eq "apt's lock is held once: the list is added, no warning" "$(cat "$EDAMAME_APT_LIST"):$(warn_count)" "$OUR_ENTRY:0"
locked_case "apt's lock is held until the last question" 2 "0:3:10:1"
locked_case "apt's lock stays held" 99 "1:3:10:1"
assert_eq "apt's lock stays held: the warning says so, the list is taken back" "$(grep 'WARN' "$OUT")" \
    "$(not_added "status 100: Could not get lock /var/lib/apt/lists/lock. It is held by process 4242 (apt-get)")"
assert_absent "apt's lock stays held: no list is left" "$EDAMAME_APT_LIST"
said_case "\"E: \" further in a line: not an error line" "$(printf ' E: after a blank\nW: E: in a warning\nN: E: in a notice\nE:no blank')" "status 100"
said_case "an error with a control character: passed over for the next" "$(printf 'E: with \033[31m an escape\nE: a tab\tin it\nE: the plain one')" "status 100: the plain one"
said_case "only an error with a control character: the status alone" "$(printf 'E: with \033]0;a title\007 in it')" "status 100"
# shellcheck disable=SC2016 # the text apt printed, not an expansion
said_case "what apt printed is given as it is" 'E: 100% of $(id) `id` \n %s "quoted" '"'"'it'"'"' * ~ done' 'status 100: 100% of $(id) `id` \n %s "quoted" '"'"'it'"'"' * ~ done'
# Printable ASCII only: a byte above 0x7e or below 0x20 anywhere in a line
# and the line is passed over, a letter with an accent in UTF-8 or in
# Latin-1 and a control character of the C1 range in UTF-8 included.
said_case "an error with letters outside ASCII (UTF-8): passed over" "$(printf 'E: Le d\303\251p\303\264t n\047est pas sign\303\251.')" "status 100"
said_case "an error with letters outside ASCII (Latin-1): passed over for the next" "$(printf 'E: d\351p\364t non sign\351\nE: the plain one')" "status 100: the plain one"
said_case "an error with a C1 control character in UTF-8: passed over for the next" "$(printf 'E: Failed to fetch \302\2332J text\nE: the plain one')" "status 100: the plain one"
said_case "an error with the byte 0x7f: passed over for the next" "$(printf 'E: a \177 in it\nE: the plain one')" "status 100: the plain one"
said_case "an error with the byte 0x80 at its end: passed over" "$(printf 'E: ends with \200')" "status 100"
said_case "an error made of the first and the last printable characters: given as it is" "E:  ~ ~ " "status 100:  ~ ~ "
# The quote is cut at 200 bytes.
_x200="$(awk 'BEGIN { s = sprintf("%200s", ""); gsub(/ /, "x", s); print s }')"
said_case "an error of 200 bytes: given whole" "E: $_x200" "status 100: $_x200"
said_case "an error of 201 bytes: cut at 200" "E: ${_x200}y" "status 100: $_x200"
said_case "an error of 4000 bytes: cut at 200" "E: $_x200$(awk 'BEGIN { s = sprintf("%3800s", ""); gsub(/ /, "y", s); print s }')" "status 100: $_x200"
# The line is read byte for byte, whatever the locale of the host: a line
# with a byte that is not valid in the locale is passed over like any other,
# and the plain line behind it is found. apt itself is asked in the C locale,
# whatever the locale of the session, so that the text it prints is its
# untranslated one. A locale the host does not have reads as the C locale,
# and the last one is a locale no host has: the setup then shows its own
# lines and nothing of the shell's (bash warns about such a locale when it
# is assigned, here too, which is why the assignment is silenced).
_lc_all_was_set="${LC_ALL+set}"
_lc_all_before="${LC_ALL-}"
for _locale in en_US.UTF-8 C.UTF-8 fr_FR.UTF-8 xx_XX.UTF-8; do
    { LC_ALL="$_locale"; export LC_ALL; } 2>/dev/null
    said_case "an error in another encoding than that of the locale ($_locale)" "$(printf 'E: d\351p\364t non sign\351\nE: the plain one')" "status 100: the plain one"
    assert_eq "apt refuses the list, session locale $_locale: apt was asked in the C locale" "$(cat "$APT_CHECK_LOCALE")" "C"
done
reset_case
SUDO="$LOGGING_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "apt accepts the list, asked with privileges, session locale $_locale: apt was asked in the C locale, the session keeps its own" \
    "$RC:$(cat "$APT_CHECK_LOCALE"):$LC_ALL" "0:C:$_locale"
# Without LC_ALL in the environment of the session, apt still gets it, and
# the session still has none afterwards.
unset LC_ALL
reset_case
run_setup
assert_eq "apt accepts the list, LC_ALL not in the environment: apt was asked in the C locale, and the session has none afterwards" \
    "$RC:$(cat "$APT_CHECK_LOCALE"):${LC_ALL-not set}" "0:C:not set"
if [ -n "$_lc_all_was_set" ]; then
    { LC_ALL="$_lc_all_before"; export LC_ALL; } 2>/dev/null
fi
# An update that succeeds keeps the repository whatever it printed.
reset_case
APT_CHECK_SAYS="E: an error line of an update that gives status 0"
export APT_CHECK_SAYS
run_setup
assert_eq "apt accepts the list and prints an error line: the repository stays, nothing of it is shown" \
    "$RC:$(warn_count):$(grep -c 'E: ' "$OUT"):$(edamame_apt_own_list_state)" "0:0:0:ours"
unset APT_CHECK_RC APT_CHECK_SAYS

# --- 6. APT, what cannot be written ------------------------------------------
# The embedded bytes cannot be reproduced: a cut or altered block, no base64,
# no sha256sum. Nothing is written.
cut_bytes() { edamame_apt_keyring_bytes | head -c 1000; }
altered_bytes() { edamame_apt_keyring_bytes | tr 'A' 'B'; }
no_bytes() { return 0; }
for _producer in cut_bytes altered_bytes no_bytes; do
    reset_case
    BEFORE="$(snapshot)"
    if edamame_repo_key_write "$_producer" "$EDAMAME_APT_KEYRING" "$APT_PIN" > "$OUT" 2>&1; then
        not_ok "key write, $_producer: fails"
    else
        ok "key write, $_producer: fails"
    fi
    assert_untouched "key write, $_producer: nothing written" "$BEFORE"
done
# A pin left empty accepts nothing.
reset_case
BEFORE="$(snapshot)"
if edamame_repo_key_write no_bytes "$EDAMAME_APT_KEYRING" "" > "$OUT" 2>&1; then
    not_ok "key write, empty pin: fails"
else
    ok "key write, empty pin: fails"
fi
assert_untouched "key write, empty pin: nothing written" "$BEFORE"
# A real altered copy of the block: one line of the embedded keyring is gone.
ALTERED_BLOCK="$WORK/altered_block.sh"
awk '/^edamame_apt_keyring_bytes\(\) \{$/ { inside = 1 } inside && /^[A-Za-z0-9+\/=]+$/ && !done { done = 1; next } /^}$/ { inside = 0 } { print }' "$BLOCK" > "$ALTERED_BLOCK"
assert_eq "the altered copy of the block misses one line" "$(($(wc -l < "$BLOCK") - $(wc -l < "$ALTERED_BLOCK")))" "1"
for _host in fresh our-list our-list-earlier-keyring; do
    reset_case
    case "$_host" in
        our-list) our_list ;;
        our-list-earlier-keyring) our_list; cp "$OLD_RING" "$EDAMAME_APT_KEYRING" ;;
    esac
    BEFORE="$(snapshot)"
    (
        _keyring="$EDAMAME_APT_KEYRING"
        _list="$EDAMAME_APT_LIST"
        # shellcheck disable=SC1090
        . "$ALTERED_BLOCK"
        EDAMAME_APT_KEYRING="$_keyring"
        EDAMAME_APT_LIST="$_list"
        EDAMAME_APT_KEYRING_PREVIOUS_SHA256="$OLD_RING_SUM"
        ensure_edamame_apt_repository > "$OUT" 2>&1
        echo "$?" > "$WORK/rc"
    )
    case "$_host" in
        our-list-earlier-keyring) _expected="0" ;;
        *) _expected="1" ;;
    esac
    assert_eq "altered block, $_host: status" "$(cat "$WORK/rc")" "$_expected"
    assert_eq "altered block, $_host: one warning" "$(warn_count)" "1"
    assert_untouched "altered block, $_host: nothing written" "$BEFORE"
done
for _missing in base64 sha256sum; do
    for _host in fresh our-list; do
        reset_case
        if [ "$_host" = "our-list" ]; then our_list; fi
        BEFORE="$(snapshot)"
        case "$_missing" in base64) PATH="$PATH_NO_BASE64" ;; *) PATH="$PATH_NO_SHA256" ;; esac
        run_setup
        _setup="$RC:$(warn_count)"
        EDAMAME_APT_WARNED="false"
        run_repair
        PATH="$BASE_PATH"
        assert_eq "no $_missing, $_host, setup: fallback status, one warning" "$_setup" "1:1"
        assert_untouched "no $_missing, $_host: nothing written" "$BEFORE"
        assert_eq "no $_missing, $_host, repair: never fails" "$RC" "0"
    done
done
# An empty digest matches nothing: with the recorded SHA-256 lost and no tool
# to compute one, nothing is written.
for _host in fresh our-list; do
    reset_case
    if [ "$_host" = "our-list" ]; then our_list; fi
    BEFORE="$(snapshot)"
    EDAMAME_APT_KEYRING_SHA256=""
    PATH="$PATH_NO_SHA256"
    run_setup
    PATH="$BASE_PATH"
    assert_eq "no recorded SHA-256 and no sha256sum, $_host: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_untouched "no recorded SHA-256 and no sha256sum, $_host: nothing written" "$BEFORE"
done
# One warning in a run: the repair that could not restore the keyring, then
# the setup.
reset_case
our_list
PATH="$PATH_NO_BASE64"
run_repair
_repair_warnings="$(warn_count)"
run_setup
PATH="$BASE_PATH"
assert_eq "keyring not restored, repair then setup: one warning in the run" "$_repair_warnings:$(warn_count):$RC" "1:0:1"
# An earlier keyring that cannot be replaced stays in use.
reset_case
our_list
cp "$OLD_RING" "$EDAMAME_APT_KEYRING"
EDAMAME_APT_KEYRING_PREVIOUS_SHA256="$OLD_RING_SUM"
BEFORE="$(snapshot)"
PATH="$PATH_NO_BASE64"
run_setup
PATH="$BASE_PATH"
assert_eq "our list, earlier keyring, no base64: left to apt, one warning" "$RC:$(warn_count)" "0:1"
assert_untouched "our list, earlier keyring, no base64: untouched" "$BEFORE"

# A write that goes wrong on the way: short, not renamed, not made readable.
for _sudo in "$SHORT_TEE_SUDO" "$NO_MV_SUDO" "$NO_CHMOD_SUDO"; do
    for _host in fresh our-list; do
        reset_case
        if [ "$_host" = "our-list" ]; then our_list; fi
        BEFORE="$(snapshot)"
        SUDO="$_sudo"
        run_setup
        SUDO="$SUITE_SUDO"
        assert_eq "write broken by ${_sudo##*/}, $_host: fallback status, one warning" "$RC:$(warn_count)" "1:1"
        assert_untouched "write broken by ${_sudo##*/}, $_host: nothing in place, nothing left" "$BEFORE"
    done
done
# The file is read once more in place: a rename that leaves something else
# there is a failure, and no list is added.
reset_case
SUDO="$BAD_MV_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "keyring that is not the embedded one after the rename: fallback status, one warning" "$RC:$(warn_count)" "1:1"
assert_absent "keyring that is not the embedded one after the rename: no list" "$EDAMAME_APT_LIST"
# The keyring of an earlier installer survives a write that goes wrong.
reset_case
our_list
cp "$OLD_RING" "$EDAMAME_APT_KEYRING"
EDAMAME_APT_KEYRING_PREVIOUS_SHA256="$OLD_RING_SUM"
BEFORE="$(snapshot)"
SUDO="$SHORT_TEE_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "our list, earlier keyring, short write: left to apt, one warning" "$RC:$(warn_count)" "0:1"
assert_untouched "our list, earlier keyring, short write: the keyring is as it was" "$BEFORE"
# A keyring that cannot be made readable stays as it is.
reset_case
valid_configuration
chmod 600 "$EDAMAME_APT_KEYRING"
BEFORE="$(snapshot)"
SUDO="$NO_CHMOD_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "our list, keyring 0600 that cannot be changed: left to apt, one warning" "$RC:$(warn_count)" "0:1"
assert_untouched "our list, keyring 0600 that cannot be changed: untouched" "$BEFORE"
# The list cannot be written: the keyring this run created goes, one that was
# there stays.
for _keyring in missing good; do
    reset_case
    if [ "$_keyring" = "good" ]; then good_keyring; fi
    printf '# a comment\n' > "$EDAMAME_APT_LIST"
    BEFORE="$(snapshot)"
    SUDO="$NO_APPEND_SUDO"
    run_setup
    SUDO="$SUITE_SUDO"
    assert_eq "list not written, keyring $_keyring before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_untouched "list not written, keyring $_keyring before: the host is as it was" "$BEFORE"
done
for _keyring in empty earlier; do
    reset_case
    if [ "$_keyring" = "empty" ]; then
        : > "$EDAMAME_APT_KEYRING"
    else
        cp "$OLD_RING" "$EDAMAME_APT_KEYRING"
        EDAMAME_APT_KEYRING_PREVIOUS_SHA256="$OLD_RING_SUM"
    fi
    printf '# a comment\n' > "$EDAMAME_APT_LIST"
    SUDO="$NO_APPEND_SUDO"
    run_setup
    SUDO="$SUITE_SUDO"
    assert_eq "list not written, $_keyring keyring before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_keyring_good "list not written, $_keyring keyring before: the keyring file is not removed"
    assert_eq "list not written, $_keyring keyring before: the list is as it was" "$(cat "$EDAMAME_APT_LIST")" "# a comment"
done
reset_case
BEFORE="$(snapshot)"
SUDO="$NO_MV_SUDO"
EDAMAME_REPO_KEY_CREATED="false"
if edamame_repo_add_line "$EDAMAME_APT_LIST" "$OUR_ENTRY" > "$OUT" 2>&1; then
    not_ok "new list that cannot be renamed into place: fails"
else
    ok "new list that cannot be renamed into place: fails"
fi
SUDO="$SUITE_SUDO"
assert_untouched "new list that cannot be renamed into place: nothing left" "$BEFORE"
# An append that stops half way: the list is cut back, in place, to what it
# held. The keyring this run created goes, one that was there stays.
for _keyring in missing good; do
    reset_case
    if [ "$_keyring" = "good" ]; then good_keyring; fi
    printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
    chmod 640 "$EDAMAME_APT_LIST"
    cp "$EDAMAME_APT_LIST" "$WORK/list_before"
    _inode="$(ls -di "$EDAMAME_APT_LIST")"
    SUDO="$TORN_SUDO"
    run_setup
    SUDO="$SUITE_SUDO"
    assert_eq "append cut short, keyring $_keyring before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_eq "append cut short, keyring $_keyring before: the warning names the list and no incomplete line" \
        "$(grep -c -F "could not write $EDAMAME_APT_LIST" "$OUT"):$(grep -c 'incomplete' "$OUT")" "1:0"
    if cmp -s "$EDAMAME_APT_LIST" "$WORK/list_before"; then
        ok "append cut short, keyring $_keyring before: the list holds what it held"
    else
        not_ok "append cut short, keyring $_keyring before: the list holds what it held"
    fi
    assert_eq "append cut short, keyring $_keyring before: the same file, its mode kept" "$(ls -di "$EDAMAME_APT_LIST"):$(file_mode "$EDAMAME_APT_LIST")" "$_inode:640"
    if [ "$_keyring" = "good" ]; then
        assert_keyring_good "append cut short, keyring good before: the keyring stays"
    else
        assert_absent "append cut short, keyring missing before: the keyring this run created is removed" "$EDAMAME_APT_KEYRING"
    fi
    assert_eq "append cut short, keyring $_keyring before: no temporary file" "$(leftovers "$SOURCES_DIR" edamame.list):$(leftovers "$KEYRING_DIR" edamame.gpg)" "0:0"
done
# An append that is reported as failed is taken back although the whole line
# reads back: a write that failed may not have reached the disk.
reset_case
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
chmod 640 "$EDAMAME_APT_LIST"
cp "$EDAMAME_APT_LIST" "$WORK/list_before"
_inode="$(ls -di "$EDAMAME_APT_LIST")"
SUDO="$FAILED_APPEND_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "append reported as failed, the line in the list: fallback status, one warning, apt is not asked" "$RC:$(warn_count):$(apt_checks)" "1:1:0"
if cmp -s "$EDAMAME_APT_LIST" "$WORK/list_before"; then
    ok "append reported as failed, the line in the list: the list holds what it held"
else
    not_ok "append reported as failed, the line in the list: the list holds what it held"
fi
assert_eq "append reported as failed, the line in the list: the same file, its mode kept" "$(ls -di "$EDAMAME_APT_LIST"):$(file_mode "$EDAMAME_APT_LIST")" "$_inode:640"
assert_absent "append reported as failed, the line in the list: the keyring this run created is removed" "$EDAMAME_APT_KEYRING"
# A list whose size cannot be read is not appended to: without the size a
# write that stops half way could not be taken back.
reset_case
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
cp "$EDAMAME_APT_LIST" "$WORK/list_before"
PATH="$PATH_FAILING_WC"
if edamame_repo_add_line "$EDAMAME_APT_LIST" "$OUR_ENTRY" > "$OUT" 2>&1; then _added=0; else _added=$?; fi
PATH="$BASE_PATH"
assert_eq "list whose size cannot be read: no line is added, the failure names the write" "$_added:$EDAMAME_REPO_FAILURE" "1:could not write $EDAMAME_APT_LIST"
if cmp -s "$EDAMAME_APT_LIST" "$WORK/list_before"; then
    ok "list whose size cannot be read: the list holds what it held"
else
    not_ok "list whose size cannot be read: the list holds what it held"
fi
# The same when the list did not end with a newline, and behind a link.
reset_case
good_keyring
printf '%s' "$COMMENTED" > "$EDAMAME_APT_LIST"
cp "$EDAMAME_APT_LIST" "$WORK/list_before"
SUDO="$TORN_SUDO"
run_setup
SUDO="$SUITE_SUDO"
if cmp -s "$EDAMAME_APT_LIST" "$WORK/list_before"; then
    ok "append cut short, list without a final newline: the list holds what it held"
else
    not_ok "append cut short, list without a final newline: the list holds what it held"
fi
reset_case
good_keyring
printf '%s\n' "$COMMENTED" > "$ROOT/etc/apt/edamame.real"
ln -s "$ROOT/etc/apt/edamame.real" "$EDAMAME_APT_LIST"
SUDO="$TORN_SUDO"
run_setup
SUDO="$SUITE_SUDO"
if [ -L "$EDAMAME_APT_LIST" ] && [ "$(cat "$ROOT/etc/apt/edamame.real")" = "$COMMENTED" ]; then
    ok "append cut short behind a symbolic link: the link stays and its target holds what it held"
else
    not_ok "append cut short behind a symbolic link: the link stays and its target holds what it held"
fi
reset_case
good_keyring
ln -s "$ROOT/etc/apt/edamame.real" "$EDAMAME_APT_LIST"
SUDO="$TORN_SUDO"
run_setup
SUDO="$SUITE_SUDO"
if [ "$RC" = "1" ] && [ -L "$EDAMAME_APT_LIST" ] && [ ! -s "$ROOT/etc/apt/edamame.real" ]; then
    ok "append cut short behind a link that led nowhere: fallback status, the link stays and its target holds nothing"
else
    not_ok "append cut short behind a link that led nowhere: fallback status, the link stays and its target holds nothing"
fi
# An empty list is put back to empty, and stays.
reset_case
good_keyring
: > "$EDAMAME_APT_LIST"
SUDO="$TORN_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "append cut short, empty list: fallback status, the list is empty again" "$RC:$(wc -c < "$EDAMAME_APT_LIST" | tr -d ' ')" "1:0"
# A host where the list cannot be cut back: the one warning says what is left.
reset_case
good_keyring
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
SUDO="$TORN_NO_CUT_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "append cut short, the list cannot be cut back: fallback status, one warning" "$RC:$(warn_count)" "1:1"
assert_eq "append cut short, the list cannot be cut back: the warning says an incomplete line may be left" \
    "$(grep -c -F "could not write $EDAMAME_APT_LIST, which may now hold an incomplete line" "$OUT")" "1"
# What this run wrote and could not take out of the list keeps its keyring:
# the keyring this run created goes only when the list is as it was. A whole
# entry left without its keyring would make every `apt-get update` of the
# host fail.
reset_case
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
SUDO="$FAILED_APPEND_NO_CUT_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "append reported as failed, the whole entry in a list that cannot be cut back: fallback status, one warning, apt is not asked" \
    "$RC:$(warn_count):$(apt_checks)" "1:1:0"
assert_eq "append reported as failed, the whole entry in a list that cannot be cut back: the warning names the list and does not say 'not added'" \
    "$(grep 'WARN' "$OUT")" "[WARN] EDAMAME APT repository: could not write $EDAMAME_APT_LIST, which may now hold an incomplete line"
assert_eq "append reported as failed, the whole entry in a list that cannot be cut back: the entry stays" \
    "$(cat "$EDAMAME_APT_LIST")" "$COMMENTED
$OUR_ENTRY"
assert_keyring_good "append reported as failed, the whole entry in a list that cannot be cut back: the keyring this run created stays with the entry"
assert_eq "append reported as failed, the whole entry in a list that cannot be cut back: not reported as changed" "$EDAMAME_APT_REPO_CHANGED" "false"
assert_eq "append reported as failed, the whole entry in a list that cannot be cut back: the next run finds the repository in place" \
    "$(edamame_apt_own_list_state):$(edamame_repo_key_state "$EDAMAME_APT_KEYRING" "$APT_PIN" "")" "ours:good"
reset_case
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
SUDO="$TORN_NO_CUT_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "append cut short, the list cannot be cut back, no keyring before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
assert_keyring_good "append cut short, the list cannot be cut back, no keyring before: the keyring this run created stays"
# A new list that does not hold the entry once in place is removed again:
# this run created it.
reset_case
good_keyring
BEFORE="$(snapshot)"
SUDO="$BAD_MV_SUDO"
run_setup
SUDO="$SUITE_SUDO"
assert_eq "new list that does not hold the entry once in place: fallback status, one warning" "$RC:$(warn_count)" "1:1"
assert_untouched "new list that does not hold the entry once in place: removed again, the keyring stays" "$BEFORE"
# The step back on its own: it removes only a file the last write created,
# never makes a file longer, and has nothing to do when the last write
# stopped before it wrote (no file created, no size recorded).
reset_case
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
BEFORE="$(snapshot)"
EDAMAME_REPO_LINE_CREATED="false"
EDAMAME_REPO_LINE_SIZE=""
if edamame_repo_drop_line "$EDAMAME_APT_LIST" > "$OUT" 2>&1; then ok "step back, nothing was written: nothing to do"; else not_ok "step back, nothing was written: nothing to do"; fi
assert_untouched "step back, nothing was written: the list is not touched" "$BEFORE"
EDAMAME_REPO_LINE_SIZE="$(wc -c < "$EDAMAME_APT_LIST" | tr -d ' ')"
if edamame_repo_drop_line "$EDAMAME_APT_LIST" > "$OUT" 2>&1; then ok "step back, the list has the recorded size: nothing to do"; else not_ok "step back, the list has the recorded size: nothing to do"; fi
assert_untouched "step back, the list has the recorded size: the list is not touched" "$BEFORE"
EDAMAME_REPO_LINE_SIZE="100000"
if edamame_repo_drop_line "$EDAMAME_APT_LIST" > "$OUT" 2>&1; then not_ok "step back, the list is shorter than recorded: fails"; else ok "step back, the list is shorter than recorded: fails"; fi
assert_untouched "step back, the list is shorter than recorded: never made longer" "$BEFORE"
# The write and the step back, without the caller: a write that stops half
# way leaves the file to the step back, which puts it back.
reset_case
printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
BEFORE="$(snapshot)"
SUDO="$TORN_SUDO"
if edamame_repo_add_line "$EDAMAME_APT_LIST" "$OUR_ENTRY" > "$OUT" 2>&1; then _added=0; else _added=$?; fi
_torn_size="$(wc -c < "$EDAMAME_APT_LIST" | tr -d ' ')"
if edamame_repo_drop_line "$EDAMAME_APT_LIST" > "$OUT" 2>&1; then _dropped=0; else _dropped=$?; fi
SUDO="$SUITE_SUDO"
assert_eq "write cut short then step back: the write fails and leaves 40 bytes, the step back succeeds" \
    "$_added:$((_torn_size - ${#COMMENTED} - 1)):$_dropped" "1:40:0"
assert_untouched "write cut short then step back: the list is as it was" "$BEFORE"
# The key file of a repository goes with the step back, never without it.
for _created in true false; do
    reset_case
    good_keyring
    printf '%s\n' "$COMMENTED" > "$EDAMAME_APT_LIST"
    EDAMAME_REPO_KEY_CREATED="$_created"
    EDAMAME_REPO_LINE_CREATED="false"
    EDAMAME_REPO_LINE_SIZE="100000"
    if edamame_repo_take_back "$EDAMAME_APT_LIST" "$EDAMAME_APT_KEYRING" > "$OUT" 2>&1; then _taken=0; else _taken=$?; fi
    assert_eq "take back, the list is not as it was, key created by this run: $_created: fails, the key file stays" \
        "$_taken:$(sum_of "$EDAMAME_APT_KEYRING")" "1:$APT_PIN"
    EDAMAME_REPO_LINE_SIZE="$(wc -c < "$EDAMAME_APT_LIST" | tr -d ' ')"
    if edamame_repo_take_back "$EDAMAME_APT_LIST" "$EDAMAME_APT_KEYRING" > "$OUT" 2>&1; then _taken=0; else _taken=$?; fi
    if [ "$_created" = "true" ]; then
        assert_eq "take back, the list is as it was, key created by this run: succeeds, the key file is removed" \
            "$_taken:$([ -e "$EDAMAME_APT_KEYRING" ] && echo there)" "0:"
    else
        assert_eq "take back, the list is as it was, key there before the run: succeeds, the key file stays" \
            "$_taken:$(sum_of "$EDAMAME_APT_KEYRING")" "0:$APT_PIN"
    fi
done
if [ "$(id -u)" -ne 0 ]; then
    reset_case
    chmod 555 "$KEYRING_DIR"
    BEFORE="$(snapshot)"
    run_setup
    assert_eq "keyring directory not writable: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_untouched "keyring directory not writable: nothing written" "$BEFORE"
    reset_case
    chmod 555 "$SOURCES_DIR"
    BEFORE="$(snapshot)"
    run_setup
    assert_eq "sources directory not writable: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_untouched "sources directory not writable: the keyring of this run is gone" "$BEFORE"
    reset_case
    valid_configuration
    chmod 000 "$EDAMAME_APT_LIST"
    BEFORE="$(snapshot)"
    run_setup
    _setup="$RC:$(cat "$OUT")"
    run_repair
    assert_eq "a list this account cannot read: left as it is, APT" "$_setup|$RC:$(cat "$OUT")" "0:|0:"
    assert_untouched "a list this account cannot read: untouched" "$BEFORE"
    reset_case
    valid_configuration
    chmod 000 "$EDAMAME_APT_KEYRING"
    BEFORE="$(snapshot)"
    run_setup
    assert_eq "a keyring this account cannot read, no privileges: left to apt" "$RC:$(cat "$OUT")" "0:"
    assert_untouched "a keyring this account cannot read, no privileges: untouched" "$BEFORE"
else
    skip "unwritable and unreadable paths (runs as root)"
fi

# --- 6b. files the account cannot read, read with privileges -----------------
# priv_file <path> <file>: the account cannot read <path>; a command run with
# privileges finds there a copy of <file>.
priv_file() {
    PRIV_PATH="$1"
    printf 'what the account sees: a file it cannot read\n' > "$PRIV_PATH"
    chmod 000 "$PRIV_PATH"
    rm -f "$PRIV_SHADOW" "$PRIV_COUNT"
    cp "$2" "$PRIV_SHADOW"
    chmod 600 "$PRIV_SHADOW"
    PRIV_FAIL_CMD=""
    PRIV_FAIL_AT=0
    PRIV_WC_SAYS=""
    : > "$PRIV_LOG"
    SUDO="$PRIV_SUDO"
}
priv_calls() { tr '\n' ' ' < "$PRIV_LOG"; }
if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' "$COMMENTED" > "$WORK/commented.list"
    printf '%s' "$COMMENTED" > "$WORK/commented_no_newline.list"
    _commented_size="$(wc -c < "$WORK/commented.list" | tr -d ' ')"

    # The size: one command with privileges, and what it printed must begin
    # with a number.
    reset_case
    priv_file "$EDAMAME_APT_LIST" "$WORK/commented.list"
    _size="$(edamame_repo_file_size "$EDAMAME_APT_LIST")" || _size="failed"
    assert_eq "size of a list read with privileges: the size, read by wc alone" "$_size:$(priv_calls)" "$_commented_size:test wc "
    for _says in "57 /etc/apt/sources.list.d/edamame.list|57" "      57 /etc/apt/sources.list.d/edamame.list|57" "57|57" "0 /a|0" \
        "x57 /a|failed" "-57 /a|failed" " |failed" "EMPTY|failed" "wc: /a: Permission denied|failed"; do
        PRIV_WC_SAYS="${_says%|*}"
        _size="$(edamame_repo_file_size "$EDAMAME_APT_LIST")" || _size="failed"
        assert_eq "size of a list read with privileges, wc prints [${_says%|*}]" "$_size" "${_says##*|}"
    done
    PRIV_WC_SAYS=""
    PRIV_FAIL_CMD="wc"
    PRIV_FAIL_AT=1
    _size="$(edamame_repo_file_size "$EDAMAME_APT_LIST")" || _size="failed"
    assert_eq "size of a list read with privileges, the read fails: no size" "$_size" "failed"

    # A size read that fails once: nothing is written. A size of 0 in its
    # place would let a later step back empty the list.
    reset_case
    priv_file "$EDAMAME_APT_LIST" "$WORK/commented.list"
    PRIV_FAIL_CMD="wc"
    PRIV_FAIL_AT=1
    if edamame_repo_add_line "$EDAMAME_APT_LIST" "$OUR_ENTRY" > "$OUT" 2>&1; then _added=0; else _added=$?; fi
    assert_eq "list read with privileges, the size read fails once: no line is added, nothing is written with privileges" \
        "$_added:$EDAMAME_REPO_FAILURE:$(grep -c -x -e tee -e dd -e rm "$PRIV_LOG")" "1:could not write $EDAMAME_APT_LIST:0"
    assert_eq "list read with privileges, the size read fails once: the list holds what it held" \
        "$(cmp -s "$PRIV_SHADOW" "$WORK/commented.list" && echo same)" "same"
    for _apt_answer in 0 100; do
        reset_case
        priv_file "$EDAMAME_APT_LIST" "$WORK/commented.list"
        PRIV_FAIL_CMD="wc"
        PRIV_FAIL_AT=1
        APT_CHECK_RC="$_apt_answer"
        export APT_CHECK_RC
        run_setup
        assert_eq "list read with privileges, the size read fails once, apt would answer $_apt_answer: fallback status, one warning, apt is not asked" \
            "$RC:$(warn_count):$(grep -c -F "not added: could not write $EDAMAME_APT_LIST" "$OUT"):$(apt_checks)" "1:1:1:0"
        assert_eq "list read with privileges, the size read fails once, apt would answer $_apt_answer: the list holds what it held" \
            "$(cmp -s "$PRIV_SHADOW" "$WORK/commented.list" && echo same)" "same"
        assert_absent "list read with privileges, the size read fails once, apt would answer $_apt_answer: the keyring this run created is removed" "$EDAMAME_APT_KEYRING"
    done

    # With every read answered: the entry is added behind the lines that were
    # there, and taken back to the byte when apt refuses the list.
    reset_case
    priv_file "$EDAMAME_APT_LIST" "$WORK/commented.list"
    run_setup
    assert_eq "list read with privileges, apt accepts: APT status, no warning, the entry is the last line" \
        "$RC:$(warn_count):$(tail -n 1 "$PRIV_SHADOW"):$(head -n 1 "$PRIV_SHADOW")" "0:0:$OUR_ENTRY:$COMMENTED"
    assert_eq "list read with privileges, apt accepts: what the account sees is not touched" \
        "$(cat "$EDAMAME_APT_LIST" 2>/dev/null):$(file_mode "$EDAMAME_APT_LIST")" ":0"
    for _list in commented commented_no_newline; do
        reset_case
        priv_file "$EDAMAME_APT_LIST" "$WORK/$_list.list"
        APT_CHECK_RC=100
        export APT_CHECK_RC
        run_setup
        assert_eq "list read with privileges ($_list), apt refuses: fallback status, one warning, apt asked once" "$RC:$(warn_count):$(apt_checks)" "1:1:1"
        assert_eq "list read with privileges ($_list), apt refuses: the list is as it was, byte for byte" \
            "$(cmp -s "$PRIV_SHADOW" "$WORK/$_list.list" && echo same)" "same"
        assert_absent "list read with privileges ($_list), apt refuses: the keyring this run created is removed" "$EDAMAME_APT_KEYRING"
    done
    # A sudo that asks for a password at every call: the whole setup, each
    # privileged command waiting as a prompt does. A terminal answers one
    # prompt at a time, so no privileged command may start while another one
    # is alive, the read of the list's last byte and its append included.
    for _list in commented commented_no_newline; do
        reset_case
        priv_file "$EDAMAME_APT_LIST" "$WORK/$_list.list"
        SUDO_WAIT=0.2
        run_setup
        SUDO_WAIT=""
        assert_eq "list read with privileges ($_list), sudo asks at every call: APT status, no warning, one privileged command at a time" \
            "$RC:$(warn_count):$(cat "$SUDO_OVERLAPS")" "0:0:"
        assert_eq "list read with privileges ($_list), sudo asks at every call: the lines that were there, then the entry on a line of its own" \
            "$(cat "$PRIV_SHADOW")" "$COMMENTED
$OUR_ENTRY"
    done

    # The read of the last byte fails once on a list that does not end with a
    # line end: the entry lands on the last line, does not read back as a
    # line of its own, and is taken back.
    reset_case
    priv_file "$EDAMAME_APT_LIST" "$WORK/commented_no_newline.list"
    PRIV_FAIL_CMD="cat"
    PRIV_FAIL_AT=2
    run_setup
    assert_eq "list read with privileges, the read of its last byte fails once: fallback status, one warning, apt is not asked" \
        "$RC:$(warn_count):$(apt_checks)" "1:1:0"
    assert_eq "list read with privileges, the read of its last byte fails once: the list is as it was, byte for byte" \
        "$(cmp -s "$PRIV_SHADOW" "$WORK/commented_no_newline.list" && echo same)" "same"
    # The read back fails once: the entry is taken out again.
    reset_case
    priv_file "$EDAMAME_APT_LIST" "$WORK/commented.list"
    PRIV_FAIL_CMD="cat"
    PRIV_FAIL_AT=3
    run_setup
    assert_eq "list read with privileges, the read back fails once: fallback status, one warning, the list is as it was" \
        "$RC:$(warn_count):$(cmp -s "$PRIV_SHADOW" "$WORK/commented.list" && echo same)" "1:1:same"
    # The read of the state fails once: the list is left as it is.
    reset_case
    priv_file "$EDAMAME_APT_LIST" "$WORK/commented.list"
    PRIV_FAIL_CMD="cat"
    PRIV_FAIL_AT=1
    run_setup
    assert_eq "list read with privileges, the first read fails once: APT status, silent, nothing written" \
        "$RC:$(cat "$OUT"):$(cmp -s "$PRIV_SHADOW" "$WORK/commented.list" && echo same):$(grep -c -x -e tee -e dd -e rm -e mv "$PRIV_LOG")" "0::same:0"

    # The digest of a key file: one command with privileges. A read that
    # fails is "unread", never the digest of nothing.
    reset_case
    priv_file "$EDAMAME_APT_KEYRING" "$GOOD_RING"
    assert_eq "keyring read with privileges, the embedded key: its digest is read by sha256sum alone" \
        "$(edamame_repo_file_sha256 "$EDAMAME_APT_KEYRING"):$(priv_calls)" "$APT_PIN:test sha256sum "
    assert_eq "keyring read with privileges, the embedded key, not readable by every account: state" \
        "$(edamame_repo_key_state "$EDAMAME_APT_KEYRING" "$APT_PIN" "")" "mode"
    PRIV_FAIL_CMD="sha256sum"
    PRIV_FAIL_AT=1
    assert_eq "keyring read with privileges, the read fails: state" "$(edamame_repo_key_state "$EDAMAME_APT_KEYRING" "$APT_PIN" "")" "unread"
    reset_case
    priv_file "$EDAMAME_APT_KEYRING" "$OTHER_RING"
    assert_eq "keyring read with privileges, another key: state" "$(edamame_repo_key_state "$EDAMAME_APT_KEYRING" "$APT_PIN" "")" "other"
    reset_case
    priv_file "$EDAMAME_APT_KEYRING" "$GOOD_RING"
    PRIV_FAIL_CMD="sha256sum"
    PRIV_FAIL_AT=1
    run_setup
    assert_eq "keyring read with privileges, the read fails once, no list: fallback status, one warning, nothing written" \
        "$RC:$(warn_count):$(grep -c -F "is not the keyring this installer writes" "$OUT"):$(cmp -s "$PRIV_SHADOW" "$GOOD_RING" && echo same)" "1:1:1:same"
    assert_absent "keyring read with privileges, the read fails once, no list: no list" "$EDAMAME_APT_LIST"
    SUDO="$SUITE_SUDO"
else
    skip "files read with privileges (runs as root: every file is readable)"
fi

# --- 7. the repair of every run ----------------------------------------------
# A host with neither repository: nothing to read, nothing with privileges.
reset_case
rm -f "$EDAMAME_APK_REPOSITORIES"
SUDO="$LOGGING_SUDO"
run_repair
_apt="$RC:$(cat "$OUT")"
run_apk_repair
SUDO="$SUITE_SUDO"
assert_eq "repair on a host with neither repository: silent" "$_apt|$RC:$(cat "$OUT")" "0:|0:"
assert_eq "repair on a host with neither repository: no privileged command" "$(cat "$SUDO_LOG")" ""
# The repair adds nothing: a keyring without a list stays alone.
reset_case
good_keyring
BEFORE="$(snapshot)"
run_repair
assert_untouched "repair, keyring without a list: nothing added" "$BEFORE"

# --- 8. APK ------------------------------------------------------------------
reset_case
run_apk_setup
assert_eq "apk fresh: status" "$RC" "0"
assert_eq "apk fresh: the key is the embedded one" "$(sum_of "$EDAMAME_APK_KEY")" "$APK_PIN"
assert_eq "apk fresh: key mode" "$(file_mode "$EDAMAME_APK_KEY")" "644"
assert_eq "apk fresh: the entry is added, the other lines kept" "$(cat "$EDAMAME_APK_REPOSITORIES")" "$APK_CONFIGURED_TEXT"
assert_eq "apk fresh: no warning" "$(warn_count)" "0"
assert_eq "apk fresh: nothing else among the keys" "$(entries_in "$ROOT/etc/apk/keys")" "1"
assert_eq "apk fresh: apk is asked for the architecture once" "$(apk_arch_questions)" "1"
BEFORE="$(snapshot)"
run_apk_setup
_setup="$RC:$(cat "$OUT")"
run_apk_repair
assert_eq "apk second setup and repair: silent" "$_setup|$RC:$(cat "$OUT")" "0:|0:"
assert_untouched "apk second setup and repair: nothing touched" "$BEFORE"
reset_case
printf '%s' "$APK_BASE_TEXT" > "$EDAMAME_APK_REPOSITORIES"
chmod 640 "$EDAMAME_APK_REPOSITORIES"
_inode="$(ls -di "$EDAMAME_APK_REPOSITORIES")"
run_apk_setup
assert_eq "apk, repositories without a final newline: the entry is on a line of its own" "$(cat "$EDAMAME_APK_REPOSITORIES")" "$APK_CONFIGURED_TEXT"
assert_eq "apk, repositories file: the same file, its mode kept" "$(ls -di "$EDAMAME_APK_REPOSITORIES"):$(file_mode "$EDAMAME_APK_REPOSITORIES")" "$_inode:640"
reset_case
mkdir -p "$ROOT/etc/apk/real"
mv "$EDAMAME_APK_REPOSITORIES" "$ROOT/etc/apk/real/repositories"
ln -s "$ROOT/etc/apk/real/repositories" "$EDAMAME_APK_REPOSITORIES"
run_apk_setup
if [ -L "$EDAMAME_APK_REPOSITORIES" ] && [ "$(cat "$ROOT/etc/apk/real/repositories")" = "$APK_CONFIGURED_TEXT" ]; then
    ok "apk, repositories file behind a symbolic link: the link stays and the entry is added"
else
    not_ok "apk, repositories file behind a symbolic link: the link stays and the entry is added"
fi
reset_case
rm -f "$EDAMAME_APK_REPOSITORIES"
run_apk_setup
assert_eq "apk, no repositories file: created with the entry" "$RC:$(cat "$EDAMAME_APK_REPOSITORIES" 2>/dev/null):$(file_mode "$EDAMAME_APK_REPOSITORIES")" "0:$EDAMAME_APK_REPO_URL:644"
# Our entry, the key missing or empty: restored.
for _key in missing empty; do
    for _mode in apk_setup apk_repair; do
        reset_case
        apk_entry
        if [ "$_key" = "empty" ]; then : > "$EDAMAME_APK_KEY"; fi
        TMPDIR="$WORK/missing_tmp"
        "run_$_mode"
        assert_eq "apk, our entry, key $_key, $_mode: restored" "$RC:$(sum_of "$EDAMAME_APK_KEY"):$(warn_count)" "0:$APK_PIN:0"
        assert_eq "apk, our entry, key $_key, $_mode: the repositories file is as it was" "$(cat "$EDAMAME_APK_REPOSITORIES")" "$APK_CONFIGURED_TEXT"
        assert_eq "apk, our entry, key $_key, $_mode: nothing left beside the key" "$(leftovers "$ROOT/etc/apk/keys" edamame.rsa.pub)" "0"
    done
done
# A key file this installer did not write is never replaced: the same key
# in other bytes, an unknown file, a directory. A good key that only root
# reads is good: apk reads its keys as root.
for _other in other-bytes unknown directory good-0600; do
    for _mode in apk_setup apk_repair; do
        reset_case
        apk_entry
        case "$_other" in
            other-bytes) sed 's/$/ /' "$APK_FIXTURE" > "$EDAMAME_APK_KEY" ;;
            unknown) cp "$OTHER_RING" "$EDAMAME_APK_KEY" ;;
            directory) mkdir "$EDAMAME_APK_KEY" ;;
            good-0600) apk_good_key; chmod 600 "$EDAMAME_APK_KEY" ;;
        esac
        BEFORE="$(snapshot)"
        "run_$_mode"
        assert_eq "apk, our entry, key $_other, $_mode: left to apk, silent" "$RC:$(cat "$OUT")" "0:"
        assert_untouched "apk, our entry, key $_other, $_mode: untouched" "$BEFORE"
    done
done
reset_case
cp "$OTHER_RING" "$EDAMAME_APK_KEY"
BEFORE="$(snapshot)"
run_apk_setup
assert_eq "apk, no entry, a key file that is not ours: fallback status, one warning" "$RC:$(warn_count)" "1:1"
assert_eq "apk, no entry, a key file that is not ours: the warning is all the run says" "$(wc -l < "$OUT" | tr -d ' '):$(grep -c 'is not the key file this installer writes' "$OUT")" "1:1"
assert_untouched "apk, no entry, a key file that is not ours: nothing written" "$BEFORE"
run_apk_setup
assert_eq "apk, second setup of the run: no second warning" "$RC:$(warn_count)" "1:0"
if [ "$(id -u)" -ne 0 ]; then
    reset_case
    apk_entry
    apk_good_key
    chmod 000 "$EDAMAME_APK_KEY"
    BEFORE="$(snapshot)"
    run_apk_repair
    assert_eq "apk, our entry, a key this account cannot read: left to apk" "$RC:$(cat "$OUT")" "0:"
    assert_untouched "apk, our entry, a key this account cannot read: untouched" "$BEFORE"
    reset_case
    chmod 000 "$EDAMAME_APK_REPOSITORIES"
    BEFORE="$(snapshot)"
    run_apk_setup
    _setup="$RC:$(cat "$OUT")"
    run_apk_repair
    assert_eq "apk, a repositories file this account cannot read: left as it is, apk is used" "$_setup|$RC:$(cat "$OUT")" "0:|0:"
    assert_untouched "apk, a repositories file this account cannot read: untouched" "$BEFORE"
else
    skip "apk, a key this account cannot read (runs as root)"
fi
reset_case
apk_entry
cp "$OLD_APK_KEY" "$EDAMAME_APK_KEY"
EDAMAME_APK_KEY_PREVIOUS_SHA256="$OLD_APK_SUM"
run_apk_repair
assert_eq "apk, our entry, earlier key: replaced by the embedded one" "$RC:$(sum_of "$EDAMAME_APK_KEY")" "0:$APK_PIN"
# The repository in another form or place: nothing written, apk is used.
apk_managed_case() {
    BEFORE="$(snapshot)"
    run_apk_setup
    _setup="$RC:$(cat "$OUT")"
    run_apk_repair
    assert_eq "$1: apk is used, silent" "$_setup|$RC:$(cat "$OUT")" "0:|0:"
    assert_untouched "$1: nothing written" "$BEFORE"
}
reset_case
printf '%s\n@edamame %s\n' "$APK_BASE_TEXT" "$EDAMAME_APK_REPO_URL" > "$EDAMAME_APK_REPOSITORIES"
apk_managed_case "apk, tagged entry"
reset_case
printf '%s\nhttp://%s\n' "$APK_BASE_TEXT" "${EDAMAME_APK_REPO_URL#https://}" > "$EDAMAME_APK_REPOSITORIES"
apk_managed_case "apk, entry over http"
reset_case
mkdir -p "$ROOT/etc/apk/repositories.d"
printf '%s\n' "$EDAMAME_APK_REPO_URL" > "$ROOT/etc/apk/repositories.d/edamame.list"
apk_managed_case "apk, entry in a file of repositories.d"
# The key the repository changes to (EDAMAME_APK_NEXT_KEY), once the
# installer carries one: it is written beside the present one, under an entry
# that is ours. The bytes here are no key: apk is not asked.
assert_eq "apk, next key: its name, its digest and its bytes are given together or not at all" \
    "$([ -n "$EDAMAME_APK_NEXT_KEY" ] && echo given):$([ -n "$EDAMAME_APK_NEXT_KEY_SHA256" ] && echo given):$(edamame_apk_next_key_bytes | sha256sum | cut -d' ' -f1)" \
    "$(if [ -n "$EDAMAME_APK_NEXT_KEY" ]; then echo "given:given:$EDAMAME_APK_NEXT_KEY_SHA256"; else echo "::$(printf '' | sha256sum | cut -d' ' -f1)"; fi)"
NEXT_BYTES="$WORK/next_key_bytes"
printf 'the bytes of the next key\n' > "$NEXT_BYTES"
(
    edamame_apk_next_key_bytes() { cat "$NEXT_BYTES"; }
    next_case() {
        reset_case
        EDAMAME_APK_NEXT_KEY="$ROOT/etc/apk/keys/edamame-next.rsa.pub"
        EDAMAME_APK_NEXT_KEY_SHA256="$(sum_of "$NEXT_BYTES")"
    }
    next_case
    run_apk_setup
    printf 'fresh %s\n' "$RC:$(warn_count):$(sum_of "$EDAMAME_APK_KEY"):$(sum_of "$EDAMAME_APK_NEXT_KEY"):$(file_mode "$EDAMAME_APK_NEXT_KEY")"
    next_case
    apk_entry
    apk_good_key
    run_apk_repair
    printf 'repair %s\n' "$RC:$(warn_count):$(sum_of "$EDAMAME_APK_NEXT_KEY"):$(cat "$EDAMAME_APK_REPOSITORIES" | cksum)"
    run_apk_repair
    printf 'again %s\n' "$RC:$(cat "$OUT")"
    printf 'another file\n' > "$EDAMAME_APK_NEXT_KEY"
    run_apk_repair
    printf 'other %s\n' "$RC:$(cat "$OUT"):$(cat "$EDAMAME_APK_NEXT_KEY")"
    next_case
    run_apk_repair
    printf 'nowhere %s\n' "$RC:$(cat "$OUT"):$(entries_in "$ROOT/etc/apk/keys")"
    next_case
    apk_entry
    apk_good_key
    printf 'other bytes\n' > "$NEXT_BYTES"
    run_apk_repair
    printf 'wrong %s\n' "$RC:$(warn_count):$(entries_in "$ROOT/etc/apk/keys"):$(grep -c 'its next signing key is not in place' "$OUT")"
) > "$WORK/next_key_cases"
next_said() { sed -n "s/^$1 //p" "$WORK/next_key_cases"; }
printf 'the bytes of the next key\n' > "$NEXT_BYTES"
reset_case
apk_entry
assert_eq "apk, next key, fresh host: both keys are written, no warning" "$(next_said fresh)" "0:0:$APK_PIN:$(sum_of "$NEXT_BYTES"):644"
assert_eq "apk, next key, our entry and the present key: the repair adds the next one and leaves the repositories file" \
    "$(next_said repair)" "0:0:$(sum_of "$NEXT_BYTES"):$(cksum < "$EDAMAME_APK_REPOSITORIES")"
assert_eq "apk, next key in place: the repair is silent" "$(next_said again)" "0:"
assert_eq "apk, next key, another file at its path: left as it is, silent" "$(next_said other)" "0::another file"
assert_eq "apk, next key, no entry of ours: the repair writes nothing" "$(next_said nowhere)" "0::0"
assert_eq "apk, next key, bytes that are not the ones of its digest: no file is written, one warning, apk is used" "$(next_said wrong)" "0:1:1:1"
# A commented entry configures nothing: the repair does nothing, the setup
# adds the entry below.
reset_case
printf '%s\n# %s\n' "$APK_BASE_TEXT" "$EDAMAME_APK_REPO_URL" > "$EDAMAME_APK_REPOSITORIES"
BEFORE="$(snapshot)"
run_apk_repair
assert_untouched "apk, commented entry, repair: untouched" "$BEFORE"
run_apk_setup
assert_eq "apk, commented entry, setup: the entry is added below" "$RC:$(cat "$EDAMAME_APK_REPOSITORIES")" "0:$APK_BASE_TEXT
# $EDAMAME_APK_REPO_URL
$EDAMAME_APK_REPO_URL"
# The repository has packages for x86_64 and aarch64. On another
# architecture, or when apk does not say, nothing is added: one warning and
# the status that sends the caller to the binary.
reset_case
APK_ARCH="aarch64"
export APK_ARCH
run_apk_setup
assert_eq "apk, aarch64: the entry is added" "$RC:$(cat "$EDAMAME_APK_REPOSITORIES"):$(warn_count)" "0:$APK_CONFIGURED_TEXT:0"
for _arch in armv7 armhf x86 riscv64 ppc64le s390x loongarch64 x86_64v2 ""; do
    for _key in missing good; do
        reset_case
        if [ "$_key" = "good" ]; then apk_good_key; fi
        BEFORE="$(snapshot)"
        APK_ARCH="$_arch"
        export APK_ARCH
        run_apk_setup
        assert_eq "apk, architecture [$_arch], key $_key before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
        assert_eq "apk, architecture [$_arch], key $_key before: the warning names the architecture" \
            "$(grep -c -F "it has no packages for this architecture (${_arch:-not reported by apk})" "$OUT")" "1"
        assert_untouched "apk, architecture [$_arch], key $_key before: nothing written" "$BEFORE"
    done
done
# An entry that is already there is left to its administrator, whatever the
# architecture: its key is restored as on any host, and apk is not asked.
reset_case
apk_entry
APK_ARCH="armv7"
export APK_ARCH
run_apk_setup
assert_eq "apk, armv7, our entry there before: left in use, its key restored, apk not asked" "$RC:$(sum_of "$EDAMAME_APK_KEY"):$(warn_count):$(apk_arch_questions)" "0:$APK_PIN:0:0"
# The repair never asks: it adds nothing.
reset_case
run_apk_repair
_fresh="$(apk_arch_questions)"
apk_entry
run_apk_repair
assert_eq "apk, repair: apk is not asked for the architecture" "$_fresh:$(apk_arch_questions)" "0:0"
unset APK_ARCH
# A repositories path that is not a regular file is never opened.
for _kind in fifo link-to-fifo directory; do
    reset_case
    rm -f "$EDAMAME_APK_REPOSITORIES"
    case "$_kind" in
        fifo) mkfifo "$EDAMAME_APK_REPOSITORIES" ;;
        link-to-fifo) mkfifo "$ROOT/etc/apk/pipe"; ln -s "$ROOT/etc/apk/pipe" "$EDAMAME_APK_REPOSITORIES" ;;
        directory) mkdir "$EDAMAME_APK_REPOSITORIES" ;;
    esac
    BEFORE="$(snapshot)"
    run_bounded 5 edamame_apk_repo_state
    assert_eq "apk, repositories path is a $_kind: state" "$RC:$(cat "$OUT")" "0:unread"
    release_fifo "$EDAMAME_APK_REPOSITORIES"
    run_bounded 5 ensure_edamame_apk_repository
    assert_eq "apk, repositories path is a $_kind, setup: returns, left to apk, silent" "$RC:$(cat "$OUT")" "0:"
    release_fifo "$EDAMAME_APK_REPOSITORIES"
    run_bounded 5 repair_edamame_apk_repository
    assert_eq "apk, repositories path is a $_kind, repair: returns, silent" "$RC:$(cat "$OUT")" "0:"
    release_fifo "$EDAMAME_APK_REPOSITORIES"
    assert_untouched "apk, repositories path is a $_kind: nothing written" "$BEFORE"
done
# What cannot be written.
for _host in fresh our-entry; do
    reset_case
    if [ "$_host" = "our-entry" ]; then apk_entry; fi
    BEFORE="$(snapshot)"
    PATH="$PATH_NO_SHA256"
    run_apk_setup
    _setup="$RC:$(warn_count)"
    EDAMAME_APK_WARNED="false"
    run_apk_repair
    PATH="$BASE_PATH"
    assert_eq "apk, no sha256sum, $_host: fallback status, one warning; the repair never fails" "$_setup|$RC" "1:1|0"
    assert_untouched "apk, no sha256sum, $_host: nothing written" "$BEFORE"
    reset_case
    if [ "$_host" = "our-entry" ]; then apk_entry; fi
    BEFORE="$(snapshot)"
    SUDO="$SHORT_TEE_SUDO"
    run_apk_setup
    SUDO="$SUITE_SUDO"
    assert_eq "apk, short write, $_host: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_untouched "apk, short write, $_host: nothing in place, nothing left" "$BEFORE"
done
reset_case
apk_entry
apk_good_key
BEFORE="$(snapshot)"
PATH="$PATH_NO_SHA256"
SUDO="$LOGGING_SUDO"
run_apk_setup
PATH="$BASE_PATH"
SUDO="$SUITE_SUDO"
assert_eq "apk, valid configuration, no sha256sum: left to apk, silent, no privileged command" "$RC:$(cat "$OUT"):$(cat "$SUDO_LOG")" "0::"
assert_untouched "apk, valid configuration, no sha256sum: untouched" "$BEFORE"
for _key in missing good; do
    reset_case
    if [ "$_key" = "good" ]; then apk_good_key; fi
    BEFORE="$(snapshot)"
    SUDO="$NO_APPEND_SUDO"
    run_apk_setup
    SUDO="$SUITE_SUDO"
    assert_eq "apk, entry not written, key $_key before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_untouched "apk, entry not written, key $_key before: the host is as it was" "$BEFORE"
done
# An append that stops half way: the repositories file is cut back, in place.
for _key in missing good; do
    reset_case
    if [ "$_key" = "good" ]; then apk_good_key; fi
    chmod 640 "$EDAMAME_APK_REPOSITORIES"
    _inode="$(ls -di "$EDAMAME_APK_REPOSITORIES")"
    SUDO="$TORN_SUDO"
    run_apk_setup
    SUDO="$SUITE_SUDO"
    assert_eq "apk, append cut short, key $_key before: fallback status, one warning" "$RC:$(warn_count)" "1:1"
    assert_eq "apk, append cut short, key $_key before: the repositories file holds what it held" "$(cat "$EDAMAME_APK_REPOSITORIES")" "$APK_BASE_TEXT"
    assert_eq "apk, append cut short, key $_key before: the same file, its mode kept" "$(ls -di "$EDAMAME_APK_REPOSITORIES"):$(file_mode "$EDAMAME_APK_REPOSITORIES")" "$_inode:640"
    if [ "$_key" = "good" ]; then
        assert_eq "apk, append cut short, key good before: the key stays" "$(sum_of "$EDAMAME_APK_KEY")" "$APK_PIN"
    else
        assert_absent "apk, append cut short, key missing before: the key this run created is removed" "$EDAMAME_APK_KEY"
    fi
done
# An entry that could not be taken out of the repositories file keeps the key
# this run created: apk would not accept the index without it.
for _sudo in "$TORN_NO_CUT_SUDO" "$FAILED_APPEND_NO_CUT_SUDO"; do
    reset_case
    SUDO="$_sudo"
    run_apk_setup
    SUDO="$SUITE_SUDO"
    assert_eq "apk, ${_sudo##*/}: fallback status, one warning that names the file and does not say 'not added'" \
        "$RC:$(grep 'WARN' "$OUT")" "1:[WARN] EDAMAME APK repository: could not write $EDAMAME_APK_REPOSITORIES, which may now hold an incomplete line"
    assert_eq "apk, ${_sudo##*/}: the key this run created stays" "$(sum_of "$EDAMAME_APK_KEY")" "$APK_PIN"
done
assert_eq "apk, an append reported as failed in a file that cannot be cut back: the whole entry stays" \
    "$(cat "$EDAMAME_APK_REPOSITORIES")" "$APK_CONFIGURED_TEXT"

}
SUITE_SUDO=""
run_cases
PASS_LABEL="through sudo: "
SUITE_SUDO="$ONE_AT_A_TIME_SUDO"
: > "$SUDO_CALLS"
run_cases
CALLS_THROUGH_SUDO="$(grep -c . "$SUDO_CALLS")"
PASS_LABEL=""
SUITE_SUDO=""

# --- 9. what no case may do, and what the script may not hold ----------------
assert_eq "no case reached a package manager beyond apt's answer about a list and apk's about the architecture, a download tool or gpg" "$(cat "$CALL_LOG")" ""
# shellcheck disable=SC2016 # the text of the block, not an expansion
assert_eq "the block runs apk in one place, to ask for the architecture" \
    "$(grep -v '^[[:space:]]*#' "$BLOCK" | grep -E '(^[[:space:]]*|\$SUDO[[:space:]]+|[;&|(][[:space:]]*)apk( |$)' | sed 's/^ *//')" \
    '_apk_arch=$(apk --print-arch 2>/dev/null) || _apk_arch=""'
# shellcheck disable=SC2016,SC1003 # the text of the block, not an expansion
assert_eq "the block runs apt-get in one place, checks the EDAMAME list in one place, restricted to that list, and never asks for every error to count" \
    "$(grep -v '^[[:space:]]*#' "$BLOCK" | grep -c -E '(^[[:space:]]*|\$SUDO[[:space:]]+|[;&|(][[:space:]]*)apt-get'):$(grep -c -x -F '            $SUDO apt-get update "$@" < /dev/null 2>&1' "$BLOCK"):$(grep -v '^[[:space:]]*#' "$BLOCK" | grep -c -E '(^|[^a-z_])edamame_apt_update( |$)'):$(grep -c -F -e '-o Dir::Etc::sourcelist="$EDAMAME_APT_LIST"' "$BLOCK"):$(grep -c -F -e '-o Dir::Etc::sourceparts=-' "$BLOCK"):$(grep -c -F -e '-o APT::Get::List-Cleanup=0' "$BLOCK"):$(grep -v '^[[:space:]]*#' "$BLOCK" | grep -c 'Error-Mode')" \
    "1:1:1:1:1:1:0"
if [ "$SETUPS_FAILED" -ge 50 ]; then
    ok "the cases hold at least 50 setups that returned another status than 0 ($SETUPS_FAILED)"
else
    not_ok "the cases hold at least 50 setups that returned another status than 0 ($SETUPS_FAILED)"
fi
assert_eq "after a setup that returned another status than 0, the repository is never reported as changed" "$SETUPS_FAILED_CHANGED" "0"
assert_absent "the account's gpg home is never created" "$HOME/.gnupg"
assert_eq "nothing is left in the temporary directory" "$(entries_in "$WORK/tmp")" "0"
assert_eq "install.sh passes sh -n" "$(sh -n "$INSTALL_SH" 2>&1)" ""
assert_eq "install.sh runs no gpg and installs no gnupg" "$(grep -v '^[[:space:]]*#' "$INSTALL_SH" | grep -c -E '(^|[^a-z_./])(gpg|gpgv|gnupg)([^a-z_.]|$)')" "0"
assert_eq "install.sh downloads no signing key" "$(grep -v '^[[:space:]]*#' "$INSTALL_SH" | grep -c -E 'public\.key|KEY_URL')" "0"
# shellcheck disable=SC2016 # the text of the block, not an expansion
assert_eq "the block removes only its temporary files, a key file this run created and a list this run created" \
    "$(grep -v '^[[:space:]]*#' "$BLOCK" | grep -E '(^|[^a-z_])(rm|rmdir|unlink|truncate)([^a-z_]|$)' | grep -c -v -E 'rm -f "\$_repo_tmp" 2>/dev/null \|\| true$|rm -f "\$2" 2>/dev/null \|\| true$|rm -f "\$1" 2>/dev/null \|\| true$')" "0"
# shellcheck disable=SC2016
assert_eq "the block removes a key file in one place, after the step back of its list and under the mark of a key this run created" \
    "$(grep -c 'rm -f "\$2"' "$BLOCK"):$(awk '/^edamame_repo_take_back\(\) \{$/ { on = 1 } on && /edamame_repo_drop_line "\$1" \|\| return 1/ { step = NR } on && /"\$EDAMAME_REPO_KEY_CREATED" = "true"/ { mark = NR } on && /rm -f "\$2"/ { print (step == mark - 1 && NR == mark + 1); exit }' "$BLOCK")" "1:1"
# shellcheck disable=SC2016
assert_eq "the block removes a list in one place, under the mark of a file the last write created" \
    "$(grep -c 'rm -f "\$1"' "$BLOCK"):$(awk '/^edamame_repo_drop_line\(\) \{$/ { on = 1 } on && /"\$EDAMAME_REPO_LINE_CREATED" = "true"/ { mark = NR } on && /rm -f "\$1"/ { print (NR == mark + 1); exit }' "$BLOCK")" "1:1"
# shellcheck disable=SC2016
assert_eq "the block shortens a file in one place, to the size the last write recorded" \
    "$(grep -v '^[[:space:]]*#' "$BLOCK" | grep -E '(^|[^a-z_])dd ' | sed 's/^ *//')" \
    '$SUDO dd if=/dev/null of="$1" bs=1 seek="$EDAMAME_REPO_LINE_SIZE" >/dev/null 2>&1 || true'
assert_eq "the block has no local, no [[ and no function keyword" "$(grep -v '^[[:space:]]*#' "$BLOCK" | grep -c -E '(^|[^a-z_])local |\[\[[^:]|^function ')" "0"
assert_eq "the block computes digests with sha256sum and decodes with base64 -d, nothing else" \
    "$(grep -v '^[[:space:]]*#' "$BLOCK" | grep -c -E 'shasum|openssl|md5|base64 -D|base64 --decode'):$(grep -c 'sha256sum 2>/dev/null' "$BLOCK"):$(grep -c '^    base64 -d <<' "$BLOCK")" "0:1:1"
assert_eq "the block reads no setting from the environment" "$(grep -c -E '\$\{EDAMAME_[A-Z_0-9]*:[-=]' "$BLOCK")" "0"
if [ "$CALLS_THROUGH_SUDO" -ge 300 ]; then
    ok "the second run of the cases ran at least 300 privileged commands through the stand-in for sudo ($CALLS_THROUGH_SUDO)"
else
    not_ok "the second run of the cases ran at least 300 privileged commands through the stand-in for sudo ($CALLS_THROUGH_SUDO)"
fi
assert_eq "no case had two privileged commands alive at once" "$(cat "$SUDO_OVERLAPS")" ""

printf '\n%d passed, %d failed, %d skipped\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -eq 0 ]
