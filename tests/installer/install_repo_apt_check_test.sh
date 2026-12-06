#!/usr/bin/env bash
# Cases for the package repository block of install.sh once apt has the last
# word on a list the block wrote: what apt is asked, what is taken back when
# it refuses, what the warning quotes of its answer, and how a list the
# invoking account cannot read is read.
#
# The block is loaded from between its two marker lines, as
# install_repo_test.sh does, with its paths pointed at a scratch root: no
# root, no network, no package manager. `apt-get` is a stand-in that records
# its arguments and the bytes it was offered on standard input, prints what a
# case tells it to print and returns the status the case chose. The file is
# the same in the edamame_posture and edamame_cli repositories; the last
# section runs only where install.sh has install_linux_via_apt.
#
# The cases are numbered. Those named G pin a state install_repo_test.sh
# does not assert, or asserts once; those named R (R8, R9, R10) assert what
# the block must do.
#
# The cases before the last section run twice: once with $SUDO empty, as the
# installer runs as root, once through a stand-in for sudo that lets one
# privileged command run at a time (ONE_AT_A_TIME_SUDO, as in
# install_repo_test.sh), as it runs for another account. A case in which two
# privileged commands were alive at once fails.
#
#   bash tests/installer/install_repo_apt_check_test.sh
#   dash tests/installer/install_repo_apt_check_test.sh
#
# The EDAMAME_* / SUDO assignments are read by the sourced block.
# shellcheck disable=SC2012,SC2034,SC2030,SC2031

set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
START_MARK='# >>> EDAMAME package repositories (APT, APK) >>>'
END_MARK='# <<< EDAMAME package repositories (APT, APK) <<<'

PASS=0
FAIL=0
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

# Stand-ins, first on PATH. apt-get: one line a call in $CALL_LOG, the number
# of bytes it could read on standard input in $STDIN_LOG, then the text of
# $APT_SAYS when that file is there, and the status $APT_STATUS.
MOCK_BIN="$WORK/mock_bin"
CALL_LOG="$WORK/calls"
STDIN_LOG="$WORK/stdin_bytes"
APT_SAYS="$WORK/apt_says"
APT_STATUS=0
mkdir -p "$MOCK_BIN"
for _tool in apk curl wget gpg gpgv; do
    # shellcheck disable=SC2016 # expanded by the stand-in, not here
    printf '#!/bin/sh\nprintf "%s %%s\\n" "$*" >> "$CALL_LOG"\nexit 1\n' "$_tool" > "$MOCK_BIN/$_tool"
    chmod +x "$MOCK_BIN/$_tool"
done
# shellcheck disable=SC2016 # expanded by the stand-in, not here
printf '#!/bin/sh\nprintf "apt-get %%s\\n" "$*" >> "$CALL_LOG"\nwc -c | tr -d " " >> "$STDIN_LOG"\nif [ -f "$APT_SAYS" ]; then cat "$APT_SAYS"; fi\nexit "$APT_STATUS"\n' > "$MOCK_BIN/apt-get"
printf '#!/bin/sh\necho amd64\n' > "$MOCK_BIN/dpkg"
chmod +x "$MOCK_BIN/apt-get" "$MOCK_BIN/dpkg"
: > "$CALL_LOG"
: > "$STDIN_LOG"
export CALL_LOG STDIN_LOG APT_SAYS APT_STATUS
PATH="$MOCK_BIN:$PATH"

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
# The $SUDO of a case: empty in the first run of the cases, ONE_AT_A_TIME_SUDO
# in the second (run_cases).
SUITE_SUDO=""

GOOD_RING="$WORK/good.gpg"
edamame_apt_keyring_bytes > "$GOOD_RING"
# What a script piped into a shell has on its standard input: the rest of
# itself. A command of the block that read it would take the script away.
STDIN_TEXT="$WORK/stdin_text"
printf 'echo "the rest of the piped script"\n' > "$STDIN_TEXT"

OUT="$WORK/out"
RC=0
N=0
new_root() {
    N=$((N + 1))
    ROOT="$WORK/root$N"
    KEYRING_DIR="$ROOT/usr/share/keyrings"
    SRC_DIR="$ROOT/etc/apt/sources.list.d"
    mkdir -p "$KEYRING_DIR" "$SRC_DIR" "$ROOT/etc/apt/keyrings"
    EDAMAME_APT_KEYRING="$KEYRING_DIR/edamame.gpg"
    EDAMAME_APT_LIST="$SRC_DIR/edamame.list"
    EDAMAME_APT_WARNED="false"
    EDAMAME_APT_REPO_CHANGED="false"
    SUDO="$SUITE_SUDO"
    OUR_ENTRY="deb [arch=amd64 signed-by=$EDAMAME_APT_KEYRING] $EDAMAME_APT_REPO_URL stable main"
    rm -f "$APT_SAYS"
    APT_STATUS=0
    : > "$CALL_LOG"
    : > "$STDIN_LOG"
}
# The function runs in this shell (the run state it sets is read afterwards),
# with the text of a piped script on its standard input.
run() {
    if "$@" > "$OUT" 2>&1 < "$STDIN_TEXT"; then RC=0; else RC=$?; fi
}
refuse() {
    APT_STATUS="${1:-100}"
    printf 'Get:1 file:/srv/repo stable InRelease\nW: GPG error: the public key is not available: NO_PUBKEY 0123456789ABCDEF\nE: The repository is not signed.\nE: A second error line.\n' > "$APT_SAYS"
}
warn_count() { grep -c 'WARN' "$OUT"; }
calls() { grep -c . "$CALL_LOG"; }
leftovers() {
    find "$ROOT" \( -name 'edamame.gpg.*' -o -name 'edamame.list.*' \) | wc -l | tr -d ' '
}
stanza() {
    printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: main\nSigned-By: %s\n' "$EDAMAME_APT_REPO_URL" "$1" "$ROOT/etc/apt/keyrings/edamame.gpg"
}

# The cases that run the block, twice: first with $SUDO empty, as the
# installer runs as root, then with ONE_AT_A_TIME_SUDO as $SUDO, as it runs
# for another account (the calls after R10). A case that gives $SUDO a
# stand-in of its own sets it back to SUITE_SUDO.
run_cases() {

# =============================================================================
# G9. A run that wrote the list asks apt once, about that list alone, without
#     removing the lists of the other sources, and offers apt nothing on
#     standard input.
# =============================================================================
new_root
run ensure_edamame_apt_repository
assert_eq "G9 fresh host, apt accepts: APT status, repository changed" "$RC:$EDAMAME_APT_REPO_CHANGED" "0:true"
assert_eq "G9 fresh host, apt accepts: the list holds the entry" "$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" "$OUR_ENTRY"
assert_eq "G9 fresh host: apt-get is called once, with the update restricted to the list and its cleanup off" \
    "$(cat "$CALL_LOG")" "apt-get update -o Dir::Etc::sourcelist=$EDAMAME_APT_LIST -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"
assert_eq "G9 fresh host: apt-get could read nothing on standard input" "$(cat "$STDIN_LOG")" "0"

# =============================================================================
# G10. apt refuses the list this run wrote: the list is taken back, and the
#      keyring with it when this run created the file. One warning, with the
#      status and the first error line of apt.
# =============================================================================
new_root
refuse 100
run ensure_edamame_apt_repository
assert_eq "G10 refused, nothing before: binary status, one warning" "$RC:$(warn_count)" "1:1"
_changed_after_refusal="$EDAMAME_APT_REPO_CHANGED"
assert_absent "G10 refused, nothing before: no list" "$EDAMAME_APT_LIST"
assert_absent "G10 refused, nothing before: no keyring" "$EDAMAME_APT_KEYRING"
assert_eq "G10 refused, nothing before: no temporary file" "$(leftovers)" "0"
assert_eq "G10 the warning gives the status and apt's first error line, and only that line" \
    "$(grep -c 'status 100: The repository is not signed\.' "$OUT"):$(grep -c 'second error\|NO_PUBKEY\|Get:1' "$OUT")" "1:0"

new_root
refuse 1
rm -f "$APT_SAYS"
run ensure_edamame_apt_repository
assert_eq "G10 refused with status 1 and no error line: binary status, one warning that names the status" "$RC:$(warn_count):$(grep -c '(status 1)' "$OUT")" "1:1:1"
assert_absent "G10 refused with status 1: no list" "$EDAMAME_APT_LIST"

# =============================================================================
# G11. What was on the host before the run stays when apt refuses: a keyring
#      (the good one, or an empty file the run filled), a list with its entry
#      commented out, with its mode.
# =============================================================================
new_root
cp "$GOOD_RING" "$EDAMAME_APT_KEYRING"
chmod 644 "$EDAMAME_APT_KEYRING"
refuse 100
run ensure_edamame_apt_repository
assert_eq "G11 refused, the keyring was there: binary status, one warning" "$RC:$(warn_count)" "1:1"
assert_eq "G11 refused, the keyring was there: it stays" "$(sum_of "$EDAMAME_APT_KEYRING"):$(file_mode "$EDAMAME_APT_KEYRING")" "$APT_PIN:644"
assert_absent "G11 refused, the keyring was there: no list" "$EDAMAME_APT_LIST"

new_root
: > "$EDAMAME_APT_KEYRING"
refuse 100
run ensure_edamame_apt_repository
assert_eq "G11 refused, an empty file was at the keyring path: the file stays, with the key" "$RC:$(sum_of "$EDAMAME_APT_KEYRING")" "1:$APT_PIN"
assert_absent "G11 refused, an empty file was at the keyring path: no list" "$EDAMAME_APT_LIST"

new_root
cp "$GOOD_RING" "$EDAMAME_APT_KEYRING"
chmod 644 "$EDAMAME_APT_KEYRING"
printf '# kept by the administrator\n# %s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
chmod 640 "$EDAMAME_APT_LIST"
cp -p "$EDAMAME_APT_LIST" "$WORK/list.before"
refuse 100
run ensure_edamame_apt_repository
assert_eq "G11 refused, a list with its entry commented out: binary status, one warning" "$RC:$(warn_count)" "1:1"
assert_eq "G11 refused, a list with its entry commented out: the list is as it was, byte for byte, with its mode" \
    "$(cmp -s "$EDAMAME_APT_LIST" "$WORK/list.before" && echo same):$(file_mode "$EDAMAME_APT_LIST")" "same:640"
assert_eq "G11 refused, a list with its entry commented out: the keyring stays" "$(sum_of "$EDAMAME_APT_KEYRING")" "$APT_PIN"

# The same list without a line end after its last line: the cut gives back
# the bytes that were there, not one more.
new_root
printf '# %s' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
cp -p "$EDAMAME_APT_LIST" "$WORK/list.before"
refuse 100
run ensure_edamame_apt_repository
assert_eq "G11 refused, a list that did not end with a line end: as it was, byte for byte" \
    "$RC:$(cmp -s "$EDAMAME_APT_LIST" "$WORK/list.before" && echo same)" "1:same"

# =============================================================================
# G12. A list that was there before the run is never asked about: apt is not
#      called, whatever it would say, and nothing is removed.
# =============================================================================
new_root
cp "$GOOD_RING" "$EDAMAME_APT_KEYRING"
chmod 644 "$EDAMAME_APT_KEYRING"
printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
refuse 100
run ensure_edamame_apt_repository
assert_eq "G12 our list and keyring were there: APT status, silent, apt-get not called" "$RC:$(cat "$OUT"):$(calls)" "0::0"
new_root
printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
refuse 100
run ensure_edamame_apt_repository
assert_eq "G12 our list was there, the keyring was not: the keyring is restored, apt-get not called, the list stays" \
    "$RC:$(sum_of "$EDAMAME_APT_KEYRING"):$(calls):$(cat "$EDAMAME_APT_LIST")" "0:$APT_PIN:0:$OUR_ENTRY"
new_root
printf '%s\n' "$OUR_ENTRY" > "$EDAMAME_APT_LIST"
refuse 100
run repair_edamame_apt_repository
assert_eq "G12 the repair restores the keyring and does not call apt-get" "$RC:$(sum_of "$EDAMAME_APT_KEYRING"):$(calls)" "0:$APT_PIN:0"

# =============================================================================
# G13. Sources in the deb822 format. A file that switches the repository off
#      never hides a stanza or a file that uses it, and a stanza for another
#      repository that is switched off says nothing about ours.
# =============================================================================
new_root
{ stanza stable; printf 'Enabled: no\n\n'; stanza old; } > "$SRC_DIR/edamame.sources"
run ensure_edamame_apt_repository
assert_eq "G13 one stanza switched off, one in use, same file: configured, nothing written, silent, apt-get not called" \
    "$RC:$(cat "$OUT"):$(calls):$(ls "$SRC_DIR" | tr '\n' ' ')" "0::0:edamame.sources "
new_root
{ stanza stable; printf 'Enabled: no\n'; } > "$SRC_DIR/a.sources"
stanza stable > "$SRC_DIR/z.sources"
run ensure_edamame_apt_repository
assert_eq "G13 switched off in one file, in use in a later one: configured, nothing written, silent" \
    "$RC:$(cat "$OUT"):$(ls "$SRC_DIR" | tr '\n' ' ')" "0::a.sources z.sources "
new_root
{ stanza stable; printf 'Enabled: no\n'; } > "$SRC_DIR/a.sources"
printf 'deb [signed-by=%s] %s stable main\n' "$ROOT/etc/apt/keyrings/edamame.gpg" "$EDAMAME_APT_REPO_URL" > "$ROOT/etc/apt/sources.list"
run ensure_edamame_apt_repository
assert_eq "G13 switched off in a deb822 file, in use in sources.list: configured, nothing written, silent" \
    "$RC:$(cat "$OUT"):$(ls "$SRC_DIR" | tr '\n' ' ')" "0::a.sources "
new_root
{ stanza stable; printf 'Enabled: no\n'; } > "$SRC_DIR/a.sources"
{ stanza stable; printf 'Enabled: false\n'; } > "$SRC_DIR/b.sources"
run ensure_edamame_apt_repository
assert_eq "G13 switched off in two files: binary status, one warning that names the first, nothing written" \
    "$RC:$(warn_count):$(grep -c -F "$SRC_DIR/a.sources" "$OUT"):$(ls "$SRC_DIR" | tr '\n' ' ')" "1:1:1:a.sources b.sources "
new_root
printf 'Types: deb\nURIs: https://packages.example.invalid/apt\nSuites: stable\nComponents: main\nEnabled: no\n' > "$SRC_DIR/other.sources"
run ensure_edamame_apt_repository
assert_eq "G13 another repository is switched off: ours is added" "$RC:$(cat "$EDAMAME_APT_LIST" 2>/dev/null)" "0:$OUR_ENTRY"
new_root
{ printf '# Enabled: no\n'; stanza stable; printf 'X-Note: Enabled: no\nEnabled: yes\n'; } > "$SRC_DIR/edamame.sources"
run ensure_edamame_apt_repository
assert_eq "G13 the words in a comment and in another field, the stanza in use: configured, silent" "$RC:$(cat "$OUT")" "0:"

# =============================================================================
# R8. The warning quotes one line of apt. What it quotes is bounded, and is
#     text a terminal and a log reader can take as it is: printable ASCII.
#     apt writes its messages in the language of the session, and parts of
#     them come from outside the host (the reason a server or a proxy gave).
# =============================================================================
new_root
APT_STATUS=100
awk 'BEGIN { s = sprintf("%4000s", ""); gsub(/ /, "x", s); print "E: " s }' > "$APT_SAYS"
run ensure_edamame_apt_repository
_longest=$(awk '{ if (length($0) > n) n = length($0) } END { print n + 0 }' "$OUT")
if [ "$_longest" -le 1000 ]; then
    ok "R8 apt's error line is 4000 characters long: the warning stays under 1000"
else
    not_ok "R8 apt's error line is 4000 characters long: the warning stays under 1000 (it is $_longest long)"
fi
assert_eq "R8 apt's error line is 4000 characters long: the list is taken back all the same" "$RC:$(warn_count)" "1:1"
assert_absent "R8 apt's error line is 4000 characters long: no list" "$EDAMAME_APT_LIST"

new_root
APT_STATUS=100
# U+009B (a control sequence introducer for a terminal that reads UTF-8),
# then text. No byte of the line is below 0x20.
printf 'E: Failed to fetch \302\2332J\302\2331;31mthe sources of this host are fine\n' > "$APT_SAYS"
run ensure_edamame_apt_repository
assert_eq "R8 apt's error line holds a C1 control in UTF-8: no byte outside printable ASCII reaches the warning" \
    "$(LC_ALL=C tr -d '\040-\176\n' < "$OUT" | wc -c | tr -d ' ')" "0"
assert_eq "R8 apt's error line holds a C1 control in UTF-8: the list is taken back all the same" "$RC:$(warn_count)" "1:1"

# The bytes below 0x20 and 0x7f are passed over today: pinned here.
new_root
APT_STATUS=100
printf 'E: one \033[31mred\033[0m line\nE: a plain line\n' > "$APT_SAYS"
run ensure_edamame_apt_repository
assert_eq "G14 apt's first error line holds an escape byte: it is passed over, the next one is quoted" \
    "$(grep -c 'status 100: a plain line' "$OUT"):$(LC_ALL=C tr -d '\040-\176\n' < "$OUT" | wc -c | tr -d ' ')" "1:0"

# =============================================================================
# R9. After a run that took back everything it wrote, the run state does not
#     say that the repository changed. No caller reads it after a failure
#     today; the next one that does would refresh the package lists for
#     nothing, or report a change that is not there.
# =============================================================================
assert_eq "R9 refused, nothing before, all taken back: EDAMAME_APT_REPO_CHANGED" "$_changed_after_refusal" "false"

# =============================================================================
# R10. A list the invoking account cannot read is read with privileges. Its
#      size before the append is what a take-back cuts the file back to, so
#      a size read that failed must stop the append: a read that fails once
#      (a password prompt left unanswered) must not count as "0 bytes".
#      The account sees a file it cannot read at the list path; a command run
#      through the stand-in for sudo is given $SUDO_SHADOW in its place. The
#      stand-in fails call number $SUDO_FAIL_AT of the command $SUDO_FAIL_CMD.
#      The size is read by `wc`, so that is the command the cases fail.
# =============================================================================
SUDO_BIN="$WORK/sudo_standin"
SUDO_COUNT="$WORK/sudo_count"
SUDO_SHADOW="$WORK/sudo_shadow"
SUDO_LIST=""
SUDO_FAIL_CMD=""
SUDO_FAIL_AT=0
export SUDO_COUNT SUDO_SHADOW SUDO_LIST SUDO_FAIL_CMD SUDO_FAIL_AT
cat > "$SUDO_BIN" <<'STAND_IN'
#!/bin/sh
if [ "$1" = "$SUDO_FAIL_CMD" ]; then
    n=$(cat "$SUDO_COUNT" 2>/dev/null || echo 0)
    n=$((n + 1))
    echo "$n" > "$SUDO_COUNT"
    if [ "$n" -eq "$SUDO_FAIL_AT" ]; then
        exit 1
    fi
fi
for arg in "$@"; do
    case "$arg" in
        "$SUDO_LIST") set -- "$@" "$SUDO_SHADOW" ;;
        "of=$SUDO_LIST") set -- "$@" "of=$SUDO_SHADOW" ;;
        *) set -- "$@" "$arg" ;;
    esac
    shift
done
exec "$@"
STAND_IN
chmod +x "$SUDO_BIN"
# unreadable_list: the list of a new root holds two commented lines, and only
# a command run with privileges can read it.
unreadable_list() {
    new_root
    SUDO_LIST="$EDAMAME_APT_LIST"
    printf 'what the account sees: a file it cannot read\n' > "$EDAMAME_APT_LIST"
    chmod 000 "$EDAMAME_APT_LIST"
    printf '# switched off by the administrator\n# deb [signed-by=/k] %s stable main\n' "$EDAMAME_APT_REPO_URL" > "$SUDO_SHADOW"
    _before="$(sum_of "$SUDO_SHADOW")"
    rm -f "$SUDO_COUNT"
    SUDO_FAIL_CMD=""
    SUDO_FAIL_AT=0
    SUDO="$ONE_AT_A_TIME_SUDO $SUDO_BIN"
}
if [ "$(id -u)" -eq 0 ]; then
    printf 'skip - %sR10 needs a file the account cannot read: not as root\n' "$PASS_LABEL"
else
    # The two functions alone. A `cat` that fails once (the first one is the
    # read of the last byte of the list): nothing that was there is lost.
    unreadable_list
    SUDO_FAIL_CMD="cat"
    SUDO_FAIL_AT=1
    edamame_repo_add_line "$EDAMAME_APT_LIST" "$OUR_ENTRY" > /dev/null 2>&1 || true
    edamame_repo_drop_line "$EDAMAME_APT_LIST" > /dev/null 2>&1 || true
    assert_eq "R10 a read with privileges fails once, append then take-back: the lines that were there are still there" \
        "$(sum_of "$SUDO_SHADOW")" "$_before"
    # The size read fails once: nothing is appended.
    unreadable_list
    SUDO_FAIL_CMD="wc"
    SUDO_FAIL_AT=1
    _added=0
    edamame_repo_add_line "$EDAMAME_APT_LIST" "$OUR_ENTRY" > /dev/null 2>&1 || _added=$?
    edamame_repo_drop_line "$EDAMAME_APT_LIST" > /dev/null 2>&1 || true
    assert_eq "R10 the size read with privileges fails once, append then take-back: the lines that were there are still there" \
        "$(sum_of "$SUDO_SHADOW")" "$_before"
    assert_eq "R10 the size read with privileges fails: the append is refused" "$_added" "1"

    # The whole setup, and apt refuses the repository: the list is read for
    # its state (the first `cat`), then for its size and its last byte.
    for _failing in "cat 2" "wc 1"; do
        unreadable_list
        SUDO_FAIL_CMD="${_failing% *}"
        SUDO_FAIL_AT="${_failing#* }"
        refuse 100
        run ensure_edamame_apt_repository
        assert_eq "R10 the same through the setup ($SUDO_FAIL_CMD fails once), apt refuses the repository: the lines that were there are still there" \
            "$(sum_of "$SUDO_SHADOW")" "$_before"
    done

    # With every read answered, the same state is taken back to the byte.
    unreadable_list
    refuse 100
    run ensure_edamame_apt_repository
    assert_eq "G16 a list read with privileges, apt refuses the repository: status, one warning, the list as it was" \
        "$RC:$(warn_count):$(sum_of "$SUDO_SHADOW")" "1:1:$_before"
    SUDO="$SUITE_SUDO"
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

assert_eq "no case reached a download tool, apk or gpg" "$(grep -v '^apt-get ' "$CALL_LOG" | grep -c .)" "0"
if [ "$CALLS_THROUGH_SUDO" -ge 50 ]; then
    ok "the second run of the cases ran at least 50 privileged commands through the stand-in for sudo ($CALLS_THROUGH_SUDO)"
else
    not_ok "the second run of the cases ran at least 50 privileged commands through the stand-in for sudo ($CALLS_THROUGH_SUDO)"
fi
assert_eq "no case had two privileged commands alive at once" "$(cat "$SUDO_OVERLAPS")" ""

# =============================================================================
# Posture only: the APT route, loaded as install_callsite_test.sh loads it.
# =============================================================================
if grep -q '^install_linux_via_apt() {$' "$INSTALL_SH"; then
    # shellcheck disable=SC1090
    EDAMAME_INSTALL_SH_LIB=1 . "$INSTALL_SH"
    set +e
    SUDO=""
    PLATFORM="linux"
    # apt-get refuses the package when APT_NO_CANDIDATE is set, as apt does
    # when no source it reads offers it for the architecture of the host.
    # shellcheck disable=SC2016
    printf '#!/bin/sh\nprintf "apt-get %%s\\n" "$*" >> "$CALL_LOG"\ncase " $* " in *" install "*) if [ -n "${APT_NO_CANDIDATE:-}" ]; then echo "E: Unable to locate package edamame-posture"; exit 100; fi ;; esac\nexit 0\n' > "$MOCK_BIN/apt-get"
    # shellcheck disable=SC2016
    printf '#!/bin/sh\ncase "$1" in\n    --print-architecture) echo amd64 ;;\n    *) exit 1 ;;\nesac\n' > "$MOCK_BIN/dpkg"
    printf '#!/bin/sh\nexit 0\n' > "$MOCK_BIN/apt"
    chmod +x "$MOCK_BIN"/*
    systemd_available() { return 0; }
    fix_broken_package_state() { return 0; }
    ensure_linux_packet_capture_support() { return 0; }
    rollback_broken_deb_package() { echo "rollback"; }
    sleep() { :; }

    # G15. The repository is configured in a form the installer leaves alone
    #      (another keyring, entries for another architecture) and apt has no
    #      candidate: the route hands over to the binary, writes nothing and
    #      does not end the installer.
    new_root
    printf 'deb [arch=arm64 signed-by=%s] %s stable main\n' "$ROOT/etc/apt/keyrings/edamame.gpg" "$EDAMAME_APT_REPO_URL" > "$SRC_DIR/company.list"
    cp -p "$SRC_DIR/company.list" "$WORK/list.before"
    APT_NO_CANDIDATE=1
    export APT_NO_CANDIDATE
    ( if install_linux_via_apt; then echo "returned:0"; else echo "returned:$?"; fi ) > "$OUT" 2>&1 < "$STDIN_TEXT"
    set +e
    unset APT_NO_CANDIDATE
    assert_eq "G15 configured for another architecture, no candidate: the APT route returns for the binary fallback" \
        "$(grep -c '^returned:1$' "$OUT")" "1"
    assert_eq "G15 configured for another architecture: nothing is written" \
        "$(ls "$SRC_DIR" | tr '\n' ' '):$(cmp -s "$SRC_DIR/company.list" "$WORK/list.before" && echo same):$(ls "$KEYRING_DIR" | wc -l | tr -d ' ')" "company.list :same:0"
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
