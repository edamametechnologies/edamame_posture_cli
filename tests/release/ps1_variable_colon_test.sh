#!/usr/bin/env bash
# Offline guard against a PowerShell parse error no test here can run into:
# `$Name:` followed by anything but a name character inside an expandable
# ("..." or @"..."@) string. PowerShell reads it as a drive-qualified
# variable with no name ("Variable reference is not valid. ':' was not
# followed by a valid variable name character") and refuses the WHOLE file,
# every mode of it (2026-12-19: three publish.ps1 did not load). Write
# `${Name}:` instead. CI also parses every .ps1 with
# PowerShell's own parser; this check runs where there is no pwsh.
#
#   bash tests/release/ps1_variable_colon_test.sh
#
# Checks every .ps1 / .psm1 of the repository, after a self-test of the
# scanner on fixtures. A heuristic (it does not follow a "..." nested inside
# a $(...) of a "..."), not a parser. The same file is in edamame_cli,
# edamame_helper and edamame_app (tools/release_tests): keep them identical.
set -u

REPO_ROOT="${PS1_GUARD_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
not_ok() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; }

# scan FILE...: prints "file:line: text" for each `$Name:` + non-name
# character inside an expandable string; status 1 when any.
scan() {
    awk '
    function report() { printf "%s:%d: %s\n", FILENAME, FNR, $0; found = 1 }
    # The `$Name:` at position i of the line, in an expandable string.
    function bad_colon(line, i,    rest) {
        rest = substr(line, i)
        if (!match(rest, /^\$[A-Za-z_][A-Za-z0-9_]*:/)) return 0
        nxt = substr(rest, RLENGTH + 1, 1)
        return nxt == "" || nxt !~ /[A-Za-z0-9_?:{]/
    }
    BEGIN { q = sprintf("%c", 39) }
    FNR == 1 { state = "code"; depth = 0 }
    {
        line = $0
        if (state == "hdq") {
            if (line ~ /^[ \t]*"@/) { state = "code" }
            else {
                for (i = 1; i <= length(line); i++) {
                    c = substr(line, i, 1)
                    if (c == "`") { i++; continue }
                    if (c == "$" && bad_colon(line, i)) { report(); break }
                }
                next
            }
        }
        if (state == "hsq") {
            if (line ~ ("^[ \t]*" q "@")) state = "code"
            next
        }
        n = length(line)
        for (i = 1; i <= n; i++) {
            c = substr(line, i, 1)
            if (state == "block") {
                if (substr(line, i, 2) == "#>") { state = "code"; i++ }
                continue
            }
            if (state == "sq") {
                if (c == q) {
                    if (substr(line, i + 1, 1) == q) i++
                    else state = "code"
                }
                continue
            }
            if (state == "dq") {
                if (c == "`") { i++; continue }
                if (c == "\"") {
                    if (substr(line, i + 1, 1) == "\"") i++
                    else state = "code"
                    continue
                }
                if (c == "$" && substr(line, i + 1, 1) == "(") { state = "sub"; depth = 1; i++; continue }
                if (c == "$" && bad_colon(line, i)) report()
                continue
            }
            if (state == "sub") {
                if (c == "(") depth++
                else if (c == ")") { depth--; if (depth == 0) state = "dq" }
                continue
            }
            # code
            if (c == "`") { i++; continue }
            if (substr(line, i, 2) == "<#") { state = "block"; i++; continue }
            if (c == "#") break
            if (substr(line, i, 2) == "@\"" && i + 1 == n) { state = "hdq"; break }
            if (substr(line, i, 2) == "@" q && i + 1 == n) { state = "hsq"; break }
            if (c == "\"") { state = "dq"; continue }
            if (c == q) { state = "sq"; continue }
        }
    }
    END { exit found }
    ' "$@"
}

# Self-test: what must be found, and what must not.
cat > "$WORK/bad.ps1" <<'PS1'
Write-Host "a deferred push of $PackageId: run it again"
$x = "ends with $Name:"
$h = @"
here $Version: too
"@
PS1
cat > "$WORK/good.ps1" <<'PS1'
Write-Host "a deferred push of ${PackageId}: run it again"
Write-Host "path $env:RUNNER_TEMP and $script:Count"
Write-Host 'literal $PackageId: is fine in single quotes'
Write-Host "escaped `$PackageId: is fine"
Write-Host "$($PackageId): a subexpression"
# a comment with "$PackageId: inside"
<#
"$Block: comment"
#>
$l = @'
literal $Here: string
'@
Write-Host ("{0}: {1}" -f $a, $b)
$o = @{ key = "v" }; $t = [int]::MaxValue
PS1
if out=$(scan "$WORK/bad.ps1"); then
    not_ok "the scanner finds the three bad shapes (found nothing)"
elif [ "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" = 3 ]; then
    ok "the scanner finds the three bad shapes"
else
    not_ok "the scanner finds the three bad shapes: $out"
fi
if out=$(scan "$WORK/good.ps1"); then
    ok "the scanner passes the valid shapes"
else
    not_ok "the scanner passes the valid shapes: $out"
fi

# The repository's PowerShell.
FILES=()
while IFS= read -r f; do
    FILES+=("$f")
done < <(find "$REPO_ROOT" \( -name .git -o -name .work -o -name node_modules -o -name build -o -name target \) -prune -o \
              -type f \( -name '*.ps1' -o -name '*.psm1' \) -print | sort)
if [ "${#FILES[@]}" -eq 0 ]; then
    ok "no .ps1 in the repository"
else
    for f in "${FILES[@]}"; do
        rel="${f#"$REPO_ROOT"/}"
        if out=$(scan "$f"); then
            ok "$rel"
        else
            not_ok "$rel: write \${Name}: in an expandable string:"$'\n'"$out"
        fi
    done
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
