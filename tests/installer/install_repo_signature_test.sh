#!/usr/bin/env bash
# Tests of the reader that decides whether a file of the package repository
# is signed by a key install.sh carries (signed_by_embedded, in
# install_repo_published_test.sh, which runs it on what the repository
# serves).
#
# The reader is loaded from that file and run here on signatures made for the
# test: by a key of the keyring, by a key that is not in it, by both, over a
# file altered afterwards, by a key that has expired and by a key that was
# revoked. The last two are the ones gpgv reports as VALIDSIG without
# GOODSIG; apt refuses a repository signed that way, and so must the reader.
#
# The keys are made when the test runs, in a GnuPG home below a temporary
# directory that is removed at the end. No network. The file is the same in
# the edamame_posture and edamame_cli repositories.
#
#   bash tests/installer/install_repo_signature_test.sh
#   dash tests/installer/install_repo_signature_test.sh

set -u

TEST_DIR="$(cd "$(dirname "$0")" && pwd)"
READER_SOURCE="$TEST_DIR/install_repo_published_test.sh"

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
not_ok() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; }
assert_eq() {
    if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1 (expected [$3], got [$2])"; fi
}

for _tool in gpg gpgv; do
    if ! command -v "$_tool" >/dev/null 2>&1; then
        printf 'skip - this host has no %s: the reader is not tested here\n' "$_tool"
        exit 0
    fi
done

WORK="$(mktemp -d)"
GNUPGHOME="$WORK/gnupg"
export GNUPGHOME
mkdir -m 700 "$GNUPGHOME"
# The agent gpg starts for the test keys ends with the test.
cleanup() {
    gpgconf --kill all >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

# The reader, as the published-key check has it.
sed -n '/^signed_by_embedded() {$/,/^}$/p' "$READER_SOURCE" > "$WORK/reader.sh"
assert_eq "the reader is found in install_repo_published_test.sh" "$(grep -c '^signed_by_embedded() {$' "$WORK/reader.sh")" "1"
# shellcheck disable=SC1091 # written above
. "$WORK/reader.sh"

GPG="gpg --batch --no-tty --quiet --pinentry-mode loopback --passphrase="
# make_key <name> <expiry> [<gpg option>...]: a signing key; prints its
# fingerprint.
make_key() {
    _name="$1"
    _expiry="$2"
    shift 2
    # shellcheck disable=SC2086 # options
    $GPG "$@" --quick-generate-key "$_name <$_name@example.invalid>" ed25519 sign "$_expiry" >/dev/null 2>&1 || return 1
    gpg --batch --no-tty --with-colons --list-keys "$_name@example.invalid" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }'
}
# What a key of 2020 signed on its first day, checked today: the key expired
# the day after.
THEN="--faked-system-time 20200101T000000"
SOON="--faked-system-time 20200101T060000"

GOOD="$(make_key good never)"
OTHER="$(make_key other never)"
REVOKED="$(make_key revoked never)"
# shellcheck disable=SC2086 # options
EXPIRED="$(make_key expired 1d $THEN)"
if [ -z "$GOOD" ] || [ -z "$OTHER" ] || [ -z "$REVOKED" ] || [ -z "$EXPIRED" ]; then
    not_ok "gpg makes the four test keys"
    printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
    exit 1
fi
ok "gpg makes the four test keys"

# The signed text, and its signatures: in the clear and detached.
TEXT="$WORK/Release"
printf 'Origin: a test repository\nSuite: stable\nSHA256:\n 0000000000000000000000000000000000000000000000000000000000000000 0 main/binary-amd64/Packages\n' > "$TEXT"
# sign <name> <option of the time, or ""> <fingerprint>...
sign() {
    _out="$1"
    _time="$2"
    shift 2
    _signers=""
    for _fpr in "$@"; do
        _signers="$_signers -u $_fpr"
    done
    # shellcheck disable=SC2086 # options
    $GPG $_time $_signers --clearsign -o "$WORK/$_out.InRelease" "$TEXT" 2>/dev/null &&
        $GPG $_time $_signers --detach-sign -o "$WORK/$_out.Release.gpg" "$TEXT" 2>/dev/null
}
sign good "" "$GOOD"
sign other "" "$OTHER"
sign other_then_good "" "$OTHER" "$GOOD"
sign good_then_other "" "$GOOD" "$OTHER"
sign revoked "" "$REVOKED"
sign revoked_and_good "" "$REVOKED" "$GOOD"
sign good_and_revoked "" "$GOOD" "$REVOKED"
# shellcheck disable=SC2086 # options
sign expired "$SOON" "$EXPIRED"
assert_eq "gpg makes the signatures" "$(find "$WORK" -name '*.InRelease' -size +0 | wc -l | tr -d ' '):$(find "$WORK" -name '*.Release.gpg' -size +0 | wc -l | tr -d ' ')" "8:8"

# The revocation gpg wrote with the key, read into the keyring after the key
# signed.
sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$REVOKED.rev" | gpg --batch --no-tty --quiet --import >/dev/null 2>&1
assert_eq "the revoked key is revoked in the keyring" \
    "$(gpg --batch --no-tty --with-colons --list-keys "$REVOKED" 2>/dev/null | awk -F: '$1 == "pub" { print $2 }')" "r"

# keyring <fingerprint>...: what install.sh would carry, and its fingerprints.
RING="$WORK/embedded.gpg"
EMBEDDED_FPRS=""
keyring() {
    gpg --batch --no-tty --export "$@" > "$RING"
    EMBEDDED_FPRS="$(gpg --batch --no-tty --with-colons --import-options show-only --import "$RING" 2>/dev/null | awk -F: '$1 == "fpr" { print $10 }' | tr '\n' ' ')"
}
# reads <name>: the reader's answer for the file signed in the clear and for
# the detached signature, and what gpgv reported for the last signature.
reads() {
    _answers=""
    for _form in clear detached; do
        if [ "$_form" = "clear" ]; then
            if signed_by_embedded "$WORK/$1.InRelease"; then _answers="$_answers$_form:yes "; else _answers="$_answers$_form:no "; fi
        else
            if signed_by_embedded "$WORK/$1.Release.gpg" "$TEXT"; then _answers="$_answers$_form:yes "; else _answers="$_answers$_form:no "; fi
        fi
    done
    printf '%s\n' "${_answers% }"
}
reported() {
    signed_by_embedded "$WORK/$1.InRelease" || true
    awk '$1 == "[GNUPG:]" && $2 ~ /SIG$/ && $2 != "NEWSIG" { printf "%s ", $2 }' "$WORK/gpgv.status"
}

# --- A key of the keyring that is in order ------------------------------------
keyring "$GOOD"
assert_eq "signed by the key of the keyring" "$(reads good)" "clear:yes detached:yes"
assert_eq "signed by a key that is not in the keyring" "$(reads other)" "clear:no detached:no"
assert_eq "signed by two keys, the one of the keyring second" "$(reads other_then_good)" "clear:yes detached:yes"
assert_eq "signed by two keys, the one of the keyring first" "$(reads good_then_other)" "clear:yes detached:yes"
sed 's/^Suite: stable$/Suite: altered/' "$WORK/good.InRelease" > "$WORK/altered.InRelease"
cp "$WORK/good.Release.gpg" "$WORK/altered.Release.gpg"
printf 'Origin: another text\n' > "$WORK/other_text"
if signed_by_embedded "$WORK/altered.InRelease"; then _clear="yes"; else _clear="no"; fi
if signed_by_embedded "$WORK/altered.Release.gpg" "$WORK/other_text"; then _detached="yes"; else _detached="no"; fi
assert_eq "signed by the key of the keyring, the text altered afterwards" "clear:$_clear detached:$_detached" "clear:no detached:no"
printf 'Origin: a file without a signature\n' > "$WORK/none.InRelease"
: > "$WORK/none.Release.gpg"
assert_eq "no signature" "$(reads none)" "clear:no detached:no"
assert_eq "no signature: the reader says so" "$(signed_by_embedded "$WORK/none.InRelease"; cat "$WORK/gpgv.out")" "no signature was found in $WORK/none.InRelease"

# --- A key of the keyring that has expired ------------------------------------
keyring "$EXPIRED"
assert_eq "gpgv reports the signature of an expired key as valid, and not as good" "$(reported expired)" "EXPKEYSIG VALIDSIG "
assert_eq "signed by a key of the keyring that has expired" "$(reads expired)" "clear:no detached:no"
assert_eq "signed by a key of the keyring that has expired: the reader says what gpgv reported" \
    "$(signed_by_embedded "$WORK/expired.InRelease"; tail -n 1 "$WORK/gpgv.out")" \
    "a key of the embedded keyring made a signature that gpgv does not call good: EXPKEYSIG"

# --- A key of the keyring that was revoked ------------------------------------
keyring "$REVOKED"
assert_eq "gpgv reports the signature of a revoked key as valid, and not as good" "$(reported revoked)" "REVKEYSIG VALIDSIG "
assert_eq "signed by a key of the keyring that was revoked" "$(reads revoked)" "clear:no detached:no"
# One good signature is enough, whatever the other one is.
keyring "$REVOKED" "$GOOD"
assert_eq "signed by a revoked key and by a key in order, both in the keyring" "$(reads revoked_and_good)" "clear:yes detached:yes"
assert_eq "signed by a revoked key of the keyring alone, beside a key in order that did not sign" "$(reads revoked)" "clear:no detached:no"
# A good signature does not speak for the one beside it. gpgv reads both
# keys here, and only the revoked one is among the fingerprints that count.
# shellcheck disable=SC2034 # read by the reader
EMBEDDED_FPRS="$REVOKED"
assert_eq "signed by a revoked key that counts, then by a key in order that does not" "$(reads revoked_and_good)" "clear:no detached:no"
assert_eq "signed by a key in order that does not count, then by a revoked key that does" "$(reads good_and_revoked)" "clear:no detached:no"
for _name in revoked_and_good good_and_revoked; do
    assert_eq "two signatures, the one that counts by a revoked key ($_name): the reader says what gpgv reported for it" \
        "$(signed_by_embedded "$WORK/$_name.InRelease"; tail -n 1 "$WORK/gpgv.out")" \
        "a key of the embedded keyring made a signature that gpgv does not call good: REVKEYSIG"
done

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
