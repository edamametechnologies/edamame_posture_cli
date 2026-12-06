#!/usr/bin/env bash
# Checks the signing keys install.sh carries against what the package
# repositories serve today.
#
# install.sh writes the keys from its own text and never downloads one, so a
# key published without a matching installer would leave new hosts with a
# repository their package manager refuses. This check says so first:
#
#   - the APT key the repository serves, through `gpg --dearmor`, is byte for
#     byte the keyring install.sh carries;
#   - the repository's InRelease file (and Release.gpg, when it is served) is
#     signed by a key of that keyring;
#   - the APK key the repository serves, for each architecture, is the key
#     file install.sh carries.
#
# It needs the network, curl, gpg and gpgv, and writes only below a temporary
# directory. It runs on a schedule, never on a push: what it measures changes
# with the repository, not with the commit. The file is the same in the
# edamame_posture and edamame_cli repositories.
#
#   bash tests/installer/install_repo_published_test.sh
#
# Status 0: everything was fetched and matches. Status 1: a key or a
# signature does not match. Status 2: nothing differs, but something could
# not be verified (a file that could not be fetched, a tool that is missing).
# The caller decides what "not verified" is worth; a difference is a failure
# everywhere.
#
# A signature is read from `gpgv --status-fd`, not from gpgv's exit status,
# and each signature of a file is given to gpgv on its own: while the
# repository changes its key, its files carry two signatures, one of them by
# a key the embedded keyring does not hold. gpgv then exits with an error
# although the signature that matters is valid, and some versions stop at
# the first signature whose key they do not have.
#
# A signature counts when gpgv calls it good (GOODSIG) and names a key of the
# embedded keyring as its maker (VALIDSIG). VALIDSIG alone is not enough:
# gpgv prints it also for a signature by a key that has expired or was
# revoked, with EXPKEYSIG or REVKEYSIG in place of GOODSIG, and apt refuses
# such a repository. That is a difference (status 1), not "not verified".
# install_repo_signature_test.sh runs this reader on such signatures.
#
# The SUDO assignment and the info / warn functions are read by the sourced
# block.
# shellcheck disable=SC2034,SC2329

set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
START_MARK='# >>> EDAMAME package repositories (APT, APK) >>>'
END_MARK='# <<< EDAMAME package repositories (APT, APK) <<<'
APK_ARCHITECTURES="x86_64 aarch64"

PASS=0
FAIL=0
UNVERIFIED=0
ok() { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
not_ok() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; }
unverified() { UNVERIFIED=$((UNVERIFIED + 1)); printf 'not verified - %s\n' "$1"; }
assert_eq() {
    if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1 (expected [$3], got [$2])"; fi
}
sum_of() { sha256sum < "$1" 2>/dev/null | cut -d' ' -f1; }

for _tool in curl gpg gpgv sha256sum base64; do
    if ! command -v "$_tool" >/dev/null 2>&1; then
        printf 'not verified - this check needs %s\n' "$_tool"
        exit 2
    fi
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
GNUPGHOME="$WORK/gnupg"
export GNUPGHOME
mkdir -m 700 "$GNUPGHOME"

BLOCK="$WORK/block.sh"
sed -n "/^$START_MARK\$/,/^$END_MARK\$/p" "$INSTALL_SH" > "$BLOCK"
info() { printf '[INFO] %s\n' "$1"; }
warn() { printf '[WARN] %s\n' "$1"; }
SUDO=""
# shellcheck disable=SC1090
. "$BLOCK"

# fetch <url> <file>: 0 when the file was downloaded whole, curl's status
# otherwise (22: the server answered with an error). Every kind of failure is
# tried again, a connection that is reset or refused included.
CURL_RETRY="--retry 5 --retry-delay 2 --retry-connrefused"
if curl --help all 2>/dev/null | grep -q -e '--retry-all-errors'; then
    CURL_RETRY="$CURL_RETRY --retry-all-errors"
fi
fetch() {
    # shellcheck disable=SC2086 # options
    curl --proto '=https' --tlsv1.2 -fsSL $CURL_RETRY --max-time 60 -o "$2" "$1"
}

# signed_by_embedded <file> [<signed file>]: 0 when gpgv reports a good
# signature made by a key of the embedded keyring, for a file signed in the
# clear or for a detached signature and the file it signs. Each signature
# packet is checked on its own; what gpgv printed last is in $WORK/gpgv.out,
# followed by one line when a key of the embedded keyring made a signature
# that gpgv does not call good.
signed_by_embedded() {
    rm -f "$WORK"/sig.*
    : > "$WORK/gpgv.out"
    _not_good=""
    if [ $# -eq 1 ]; then
        # The text up to the signatures, and the signatures out of their armor.
        awk '/^-----BEGIN PGP SIGNATURE-----$/ { exit } { print }' "$1" > "$WORK/sig.text"
        awk '/^-----BEGIN PGP SIGNATURE-----$/ { on = 1 } on { print }' "$1" |
            gpg --batch --no-tty --dearmor > "$WORK/sig.all" 2>/dev/null || true
    elif [ "$(head -c 5 "$1" | LC_ALL=C tr -d '\000')" = "-----" ]; then
        gpg --batch --no-tty --dearmor < "$1" > "$WORK/sig.all" 2>/dev/null || true
    else
        cp "$1" "$WORK/sig.all"
    fi
    # One line a signature packet: where it begins and how long it is.
    gpg --batch --no-tty --list-packets --verbose "$WORK/sig.all" 2>/dev/null |
        sed -n 's/^# off=\([0-9]*\) ctb=[0-9a-f]* tag=2 hlen=\([0-9]*\) plen=\([0-9]*\).*/\1 \2 \3/p' > "$WORK/sig.packets"
    _sig=0
    while read -r _off _hlen _plen; do
        _sig=$((_sig + 1))
        tail -c "+$((_off + 1))" "$WORK/sig.all" | head -c "$((_hlen + _plen))" > "$WORK/sig.$_sig"
        if [ $# -eq 1 ]; then
            {
                cat "$WORK/sig.text"
                gpg --batch --no-tty --enarmor < "$WORK/sig.$_sig" 2>/dev/null |
                    sed -e 's/^-----BEGIN PGP ARMORED FILE-----$/-----BEGIN PGP SIGNATURE-----/' \
                        -e 's/^-----END PGP ARMORED FILE-----$/-----END PGP SIGNATURE-----/' \
                        -e '/^Comment: /d'
            } > "$WORK/sig.one"
            gpgv --status-fd 3 --keyring "$RING" "$WORK/sig.one" > "$WORK/gpgv.out" 2>&1 3> "$WORK/gpgv.status" || true
        else
            gpgv --status-fd 3 --keyring "$RING" "$WORK/sig.$_sig" "$2" > "$WORK/gpgv.out" 2>&1 3> "$WORK/gpgv.status" || true
        fi
        # shellcheck disable=SC2013 # one fingerprint a line, no blank in it
        for _fpr in $(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $3; print $NF }' "$WORK/gpgv.status"); do
            case " $EMBEDDED_FPRS " in
                *" $_fpr "*)
                    if grep -q '^\[GNUPG:\] GOODSIG ' "$WORK/gpgv.status"; then
                        return 0
                    fi
                    _not_good="$(awk '$1 == "[GNUPG:]" && $2 ~ /SIG$/ && $2 != "VALIDSIG" && $2 != "NEWSIG" { printf "%s ", $2 }' "$WORK/gpgv.status")"
                    ;;
            esac
        done
    done < "$WORK/sig.packets"
    if [ "$_sig" -eq 0 ]; then
        echo "no signature was found in $1" > "$WORK/gpgv.out"
    elif [ -n "$_not_good" ]; then
        echo "a key of the embedded keyring made a signature that gpgv does not call good: ${_not_good% }" >> "$WORK/gpgv.out"
    fi
    return 1
}

# --- The keys install.sh carries ---------------------------------------------
RING="$WORK/embedded.gpg"
edamame_apt_keyring_bytes > "$RING"
assert_eq "the embedded APT keyring has its recorded SHA-256" "$(sum_of "$RING")" "$EDAMAME_APT_KEYRING_SHA256"
APK_KEY="$WORK/embedded.rsa.pub"
edamame_apk_key_bytes > "$APK_KEY"
assert_eq "the embedded APK key has its recorded SHA-256" "$(sum_of "$APK_KEY")" "$EDAMAME_APK_KEY_SHA256"
# The fingerprints of the keys the embedded keyring holds, primary keys and
# subkeys: a signature counts when one of them made it.
EMBEDDED_FPRS="$(gpg --batch --no-tty --with-colons --import-options show-only --import "$RING" 2>/dev/null | awk -F: '$1 == "fpr" { print $10 }' | tr '\n' ' ')"
if [ -n "${EMBEDDED_FPRS% }" ]; then
    ok "gpg reads the keys of the embedded keyring"
else
    not_ok "gpg reads the keys of the embedded keyring"
fi

# --- APT ---------------------------------------------------------------------
if fetch "$EDAMAME_APT_REPO_URL/public.key" "$WORK/public.key"; then
    ok "the repository serves its APT key"
    gpg --batch --dearmor < "$WORK/public.key" > "$WORK/served.gpg" 2>"$WORK/gpg.err" || true
    assert_eq "the served APT key, through gpg --dearmor, is the embedded keyring" \
        "$(sum_of "$WORK/served.gpg")" "$EDAMAME_APT_KEYRING_SHA256"
else
    unverified "the APT key could not be fetched ($EDAMAME_APT_REPO_URL/public.key)"
fi

if fetch "$EDAMAME_APT_REPO_URL/dists/stable/InRelease" "$WORK/InRelease"; then
    ok "the repository serves InRelease"
    if signed_by_embedded "$WORK/InRelease"; then
        ok "InRelease is signed by a key of the embedded keyring"
    else
        not_ok "InRelease is signed by a key of the embedded keyring"
        sed 's/^/     /' "$WORK/gpgv.out"
    fi
else
    unverified "InRelease could not be fetched ($EDAMAME_APT_REPO_URL/dists/stable/InRelease)"
fi

# The detached form, for the clients that read it: checked when it is served.
# Release and Release.gpg are two requests, and a publication between the two
# gives a pair that does not match: a pair that does not verify is fetched
# once more before it counts.
RELEASE_FETCH=0
fetch_release_pair() {
    RELEASE_FETCH=0
    fetch "$EDAMAME_APT_REPO_URL/dists/stable/Release.gpg" "$WORK/Release.gpg" 2>/dev/null || RELEASE_FETCH=$?
    if [ "$RELEASE_FETCH" -eq 0 ]; then
        fetch "$EDAMAME_APT_REPO_URL/dists/stable/Release" "$WORK/Release" 2>/dev/null || RELEASE_FETCH=$?
    fi
    return "$RELEASE_FETCH"
}
if fetch_release_pair; then
    if signed_by_embedded "$WORK/Release.gpg" "$WORK/Release"; then
        ok "Release.gpg is signed by a key of the embedded keyring"
    elif ! fetch_release_pair; then
        unverified "Release and Release.gpg could not be fetched a second time, after a pair that did not verify"
    elif signed_by_embedded "$WORK/Release.gpg" "$WORK/Release"; then
        ok "Release.gpg is signed by a key of the embedded keyring (second fetch: the first pair did not match)"
    else
        not_ok "Release.gpg is signed by a key of the embedded keyring"
        sed 's/^/     /' "$WORK/gpgv.out"
    fi
elif [ "$RELEASE_FETCH" -eq 22 ]; then
    printf 'note - the repository serves no Release.gpg beside InRelease (not checked)\n'
else
    unverified "Release and Release.gpg could not be fetched ($EDAMAME_APT_REPO_URL/dists/stable/)"
fi

# --- APK ---------------------------------------------------------------------
for _arch in $APK_ARCHITECTURES; do
    if fetch "$EDAMAME_APK_REPO_URL/$_arch/edamame.rsa.pub" "$WORK/served-$_arch.rsa.pub"; then
        assert_eq "the served APK key ($_arch) is the embedded key" \
            "$(sum_of "$WORK/served-$_arch.rsa.pub")" "$EDAMAME_APK_KEY_SHA256"
    else
        unverified "the APK key ($_arch) could not be fetched ($EDAMAME_APK_REPO_URL/$_arch/edamame.rsa.pub)"
    fi
done

printf '\n%s passed, %s failed, %s not verified\n' "$PASS" "$FAIL" "$UNVERIFIED"
if [ "$FAIL" -ne 0 ]; then
    exit 1
fi
if [ "$UNVERIFIED" -ne 0 ]; then
    exit 2
fi
exit 0
