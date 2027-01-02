#!/usr/bin/env bash
# Tests of `curl ... | sh` when the download is cut.
#
# The shell runs a script line by line while it arrives. install.sh is
# written so that nothing it does starts before its last line was read: a
# copy that ends earlier changes nothing, says that it is not complete and
# does not end with status 0. Here the copy is cut after every function, at
# every 25th line, and at every byte of the end, and given to the shell on
# its standard input with no program on PATH, in an empty directory.
# The file is the same in the edamame_posture and edamame_cli repositories.
#
#   bash tests/installer/install_truncated_test.sh
#   dash tests/installer/install_truncated_test.sh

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

# The installer runs under the shell that runs this file.
if [ -n "${BASH_VERSION:-}" ]; then
    PIPE_SH="$(command -v bash)"
elif command -v dash >/dev/null 2>&1; then
    PIPE_SH="$(command -v dash)"
else
    PIPE_SH="$(command -v sh)"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
CUT="$WORK/cut.sh"
OUT="$WORK/out"
mkdir -p "$WORK/no_programs" "$WORK/home"

# Run the script on standard input. RC is its status; TOUCHED what it left in
# the directories it knows about.
run_cut() {
    (
        cd "$WORK/home" || exit 0
        PATH="$WORK/no_programs" HOME="$WORK/home" TMPDIR="$WORK/home" "$PIPE_SH"
    ) < "$CUT" > "$OUT" 2>&1
    RC=$?
    TOUCHED="$(find "$WORK/home" "$WORK/no_programs" -mindepth 1 | wc -l | tr -d ' ')"
}
# Nothing ran: the status is not 0, something says why, no file is there, and
# no program was looked for (with nothing on PATH the shell would name it).
nothing_ran() {
    [ "$RC" -ne 0 ] && [ -s "$OUT" ] && [ "$TOUCHED" = "0" ] &&
        ! grep -q -E 'not found|No such file|\[INFO\]|\[WARN\]' "$OUT"
}

LINES_IN_ALL="$(wc -l < "$INSTALL_SH" | tr -d ' ')"
BYTES_IN_ALL="$(wc -c < "$INSTALL_SH" | tr -d ' ')"
# The lines above the end of the trap that speaks for a cut copy.
GUARD_END="$(grep -n "trap 'edamame_install_ended' EXIT" "$INSTALL_SH" | head -n 1 | cut -d: -f1)"
GUARD_END=$((${GUARD_END:-0} + 1))

assert_eq "the trap is within the first 30 lines" "$([ "$GUARD_END" -gt 1 ] && [ "$GUARD_END" -le 31 ] && echo yes)" "yes"
# shellcheck disable=SC2016 # the text of the script, not an expansion
assert_eq "the last line calls the one function that holds the run, in braces" \
    "$(tail -n 1 "$INSTALL_SH")" '{ edamame_install_main "$@"; }'
# shellcheck disable=SC2016
assert_eq "it is called in that one place" "$(grep -c 'edamame_install_main' "$INSTALL_SH"):$(grep -c '^edamame_install_main() {$' "$INSTALL_SH")" "$(grep '^#' "$INSTALL_SH" | grep -c 'edamame_install_main' | awk '{ print $1 + 2 }'):1"

BAD=""
CUTS=0
# After every line that closes a function, and at every 25th line.
# shellcheck disable=SC2013 # numbers, one word a line
for _line in $(awk -v from="$GUARD_END" -v all="$LINES_IN_ALL" 'NR >= from && NR < all && ($0 == "}" || NR % 25 == 0) { print NR }' "$INSTALL_SH"); do
    head -n "$_line" "$INSTALL_SH" > "$CUT"
    run_cut
    CUTS=$((CUTS + 1))
    nothing_ran || BAD="$BAD line $_line (status $RC, $TOUCHED files);"
done
assert_eq "cut after a line, $PIPE_SH: nothing runs, the status is not 0 and something says why" "$BAD" ""
if [ "$CUTS" -ge 60 ]; then ok "that many cuts: $CUTS"; else not_ok "that many cuts: $CUTS"; fi

# At every byte of the last 120, up to the brace of the last line: without it
# the shell does not take the line, with it the script is complete.
BAD=""
_byte=$((BYTES_IN_ALL - 120))
while [ "$_byte" -le $((BYTES_IN_ALL - 2)) ]; do
    head -c "$_byte" "$INSTALL_SH" > "$CUT"
    run_cut
    nothing_ran || BAD="$BAD byte $_byte (status $RC, $TOUCHED files);"
    _byte=$((_byte + 1))
done
assert_eq "cut at a byte of the last lines, $PIPE_SH: nothing runs, the status is not 0 and something says why" "$BAD" ""

# The complete script runs: with no program on PATH it stops at the first
# thing it needs, and does not call itself cut.
cat "$INSTALL_SH" > "$CUT"
run_cut
assert_eq "the complete script runs" "$([ "$RC" -ne 0 ] && echo stopped):$(grep -c 'is not complete' "$OUT"):$(grep -c -E 'ERROR.*(Unsupported platform|not found)' "$OUT")" "stopped:0:1"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
