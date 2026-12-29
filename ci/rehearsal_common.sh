# shellcheck shell=bash
# Shared by the publishing rehearsals (sourced): the scripts and the workflow
# steps that publish, run with the REAL aws, deb-s3, curl and gpg against a
# local S3 that answers as the real one does (ci/s3_stand_in.py: the bucket's
# region, the rights of the publishing account, who may read what).
#
# The offline tests of the same scripts replace those tools with stand-ins,
# which accept what their author expected; two publishing steps of 2.4.0 passed
# them and were refused live.
#
# One identical copy per repository that publishes, with ci/s3_stand_in.py and
# ci/workflow_step.py.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rehearsal.XXXXXX")"
SERVER=""
cleanup() {
    if [ -n "$SERVER" ]; then kill "$SERVER" 2>/dev/null || true; fi
    if [ -d "$WORK/gnupg" ]; then GNUPGHOME="$WORK/gnupg" gpgconf --kill all >/dev/null 2>&1 || true; fi
    rm -rf "$WORK"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
not_ok() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; }
# check <what> <command...>
check() {
    local what="$1"
    shift
    if "$@"; then ok "$what"; else not_ok "$what"; fi
}
is() { if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1 (got '$2', wanted '$3')"; fi; }
finish() {
    printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
    [ "$FAIL" -eq 0 ]
}

# need <tool...>: without one of them the rehearsal is skipped and says so; in
# CI it fails.
need() {
    local tool missing=""
    for tool in "$@"; do
        command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
    done
    [ -n "$missing" ] || return 0
    echo "not installed here:$missing"
    [ "${CI:-}" != true ] || exit 1
    echo "SKIPPED: nothing was rehearsed"
    exit 0
}

# start_s3 [bucket...]: serves the bucket edamame and those named, and points
# every client at them. The region is the one the workflows give.
start_s3() {
    local args=() b i
    for b in "$@"; do args+=(--bucket "$b"); done
    python3 "$REPO_ROOT/ci/s3_stand_in.py" serve --dir "$WORK/s3" --env-file "$WORK/s3.env" ${args[@]+"${args[@]}"} &
    SERVER=$!
    for i in $(seq 1 100); do
        [ ! -f "$WORK/s3.env" ] || break
        kill -0 "$SERVER" 2>/dev/null || break
        sleep 0.1
    done
    if [ ! -f "$WORK/s3.env" ]; then
        echo "the S3 stand-in did not start ($i)"
        exit 1
    fi
    # shellcheck disable=SC1091
    . "$WORK/s3.env"
    export AWS_REGION=eu-west-1
}
# shellcheck disable=SC2034 # read by the rehearsals
OBJECTS="$WORK/s3/objects"
REQUESTS="$WORK/s3/requests.log"
requested() { grep -qE -- "$1" "$REQUESTS"; }
never_requested() { ! grep -qE -- "$1" "$REQUESTS"; }
# shellcheck disable=SC2034 # read by the rehearsals
WRITES='^publisher (Put|Copy|Upload|Create|Complete|Delete)'
# What S3 answers to anybody who asks for <bucket> <key>.
public() { curl -sS -o /dev/null -w '%{http_code}' "https://$1.s3.eu-west-1.amazonaws.com/$2"; }

# A throwaway repository key, in place of the real one: GPG_KEY_ID,
# GPG_PASSPHRASE, GNUPGHOME, and the armored secret key in $WORK/key.asc.
make_gpg_key() {
    export GNUPGHOME="$WORK/gnupg" GPG_PASSPHRASE="rehearsal pass phrase"
    mkdir -m 700 "$GNUPGHOME"
    printf '%s' "$GPG_PASSPHRASE" > "$WORK/pass"
    gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$WORK/pass" \
        --quick-generate-key 'Rehearsal <rehearsal@example.invalid>' rsa2048 sign 2d 2> "$WORK/gpg.err" \
        || { cat "$WORK/gpg.err"; exit 1; }
    GPG_KEY_ID=$(gpg --list-secret-keys --keyid-format LONG 2>/dev/null | grep sec | awk '{print $2}' | cut -d'/' -f2)
    export GPG_KEY_ID
    gpg --batch --armor --pinentry-mode loopback --passphrase-file "$WORK/pass" --export-secret-keys "$GPG_KEY_ID" > "$WORK/key.asc"
}

# make_deb <package> <version> <arch> <file>: a real package with no content.
make_deb() {
    local tree="$WORK/tree-$1-$2-$3"
    mkdir -p "$tree/DEBIAN" "$(dirname "$4")"
    printf 'Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: Rehearsal <rehearsal@example.invalid>\nDescription: a package of the publishing rehearsal\n' \
        "$1" "$2" "$3" > "$tree/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$tree" "$4" > /dev/null
}

# step <workflow file> <step name> [--set EXPRESSION=VALUE...]: runs a step of a
# workflow from its own text, as run does.
step() {
    local workflow="$REPO_ROOT/.github/workflows/$1" name="$2"
    shift 2
    run python3 "$REPO_ROOT/ci/workflow_step.py" "$workflow" "$name" "$@"
}

# run <command...>: status in RC, output in $WORK/out.
run() {
    RC=0
    "$@" > "$WORK/out" 2>&1 || RC=$?
}
said() { grep -qF -- "$1" "$WORK/out"; }
# succeeded <what>: the last run ended with status 0; its output is shown otherwise.
succeeded() {
    if [ "$RC" -eq 0 ]; then
        ok "$1"
    else
        not_ok "$1 (status $RC)"
        # Without the frames of a Ruby backtrace: its first line names the error.
        grep -v '^[[:space:]]*from ' "$WORK/out" | tail -n 25 | sed 's/^/    | /'
        echo "    what S3 refused:"
        grep -vE ' (200|204|206)( |$)' "$REQUESTS" | tail -n 10 | sed 's/^/    | /'
    fi
}
