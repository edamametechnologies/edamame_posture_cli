#!/usr/bin/env bash
# Compares the package repository block of this install.sh with the block of
# another installer.
#
# The edamame_posture and edamame_cli installers carry the same block between
# the same two marker lines: the same keys, the same rules. This check prints
# the difference when there is one. The file is the same in both
# repositories.
#
#   bash tests/installer/install_repo_drift_test.sh <path to the other install.sh>
#
# Status: 0 the two blocks are byte-identical, 1 they differ or one of the
# files has no block, 2 no file to compare with.

set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
OTHER="${1:-}"
START_MARK='# >>> EDAMAME package repositories (APT, APK) >>>'
END_MARK='# <<< EDAMAME package repositories (APT, APK) <<<'

if [ -z "$OTHER" ] || [ ! -f "$OTHER" ]; then
    printf 'usage: %s <path to the other install.sh>\n' "$0" >&2
    exit 2
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

block_of() {
    sed -n "/^$START_MARK\$/,/^$END_MARK\$/p" "$1"
}

STATUS=0
for _pair in "this:$INSTALL_SH" "other:$OTHER"; do
    _name="${_pair%%:*}"
    _file="${_pair#*:}"
    block_of "$_file" > "$WORK/$_name"
    if [ "$(grep -c -x -F -e "$START_MARK" "$_file")" != "1" ] ||
        [ "$(grep -c -x -F -e "$END_MARK" "$_file")" != "1" ] ||
        [ ! -s "$WORK/$_name" ]; then
        printf 'FAIL - %s does not carry one repository block between the marker lines\n' "$_file"
        STATUS=1
    fi
done
if [ "$STATUS" -ne 0 ]; then
    exit 1
fi

if cmp -s "$WORK/this" "$WORK/other"; then
    printf 'ok   - the repository block is byte-identical in both installers (%s lines)\n' \
        "$(wc -l < "$WORK/this" | tr -d ' ')"
    exit 0
fi
printf 'FAIL - the repository block differs between %s and %s\n' "$INSTALL_SH" "$OTHER"
diff "$WORK/other" "$WORK/this" | head -n 200
exit 1
