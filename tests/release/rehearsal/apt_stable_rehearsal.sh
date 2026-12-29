#!/usr/bin/env bash
# Rehearsal of the apt stable publish: .github/scripts/apt_stable_publish.sh
# as publish_channels.yml runs it, and the read-back an apt client does, with
# the real deb-s3 against a local S3 (ci/rehearsal_common.sh).
#
#   bash tests/release/rehearsal/apt_stable_rehearsal.sh
#
# Needs deb-s3 (the version publish_channels.yml installs), gpg, dpkg, openssl,
# python3, curl. The same file is in edamame_cli (keep them identical).
set -uo pipefail
# shellcheck source=ci/rehearsal_common.sh
. "$(cd "$(dirname "$0")/../../.." && pwd)/ci/rehearsal_common.sh"
need deb-s3 gpg dpkg dpkg-deb openssl python3 curl

SCRIPT="${APT_PUBLISH_SCRIPT:-$REPO_ROOT/.github/scripts/apt_stable_publish.sh}"
PACKAGE=$(sed -n 's/^name = "\(.*\)"/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1 | tr _ -)
OTHER=edamame-cli
[ "$PACKAGE" != "$OTHER" ] || OTHER=edamame-posture
STABLE="$OBJECTS/edamame/repo/dists/stable"

start_s3
make_gpg_key
export APT_READBACK_ATTEMPTS=1
for arch in amd64 arm64; do
    make_deb "$PACKAGE" 1.2.2-1 "$arch" "$WORK/debs/${PACKAGE}_1.2.2-1_$arch.deb"
    make_deb "$PACKAGE" 1.2.3-1 "$arch" "$WORK/debs/${PACKAGE}_1.2.3-1_$arch.deb"
    make_deb "$OTHER" 1.2.9-1 "$arch" "$WORK/debs/${OTHER}_1.2.9-1_$arch.deb"
done
publish() {  # publish <package> <version>
    run bash "$SCRIPT" "$1" "$2" "$WORK/debs/${1}_$2-1_amd64.deb" "$WORK/debs/${1}_$2-1_arm64.deb"
}
has() {  # has <arch> <package> <version>
    awk -v p="$2" -v v="$3" '/^Package: / {k = $2} /^Version: / && k == p && $2 == v {f = 1} END {exit !f}' \
        "$STABLE/main/binary-$1/Packages"
}

publish "$OTHER" 1.2.9
succeeded "the first package of an empty suite"
publish "$PACKAGE" 1.2.2
succeeded "a second package"
: > "$REQUESTS"
publish "$PACKAGE" 1.2.3
succeeded "a new version over an older one"
check "both architectures were uploaded" grep -q "^arm64=uploaded" "$WORK/out"
check "the suite read back whole" grep -q "^apt-stable=whole" "$WORK/out"
for arch in amd64 arm64; do
    check "$arch lists the new version" has "$arch" "$PACKAGE" 1.2.3-1
    check "$arch keeps the other package" has "$arch" "$OTHER" 1.2.9-1
done
check "no request went to another region" never_requested ' (301|400) '
check "nothing was refused to the publishing account" never_requested '^publisher .* AccessDenied'
check "the lock was taken" requested '^publisher CopyObject edamame/repo/dists/stable/lockfile 200'
check "the lock is released" test ! -e "$STABLE/lockfile" -a ! -e "$STABLE/lockfile.lock"
is "anybody reads the suite" "$(public edamame repo/dists/stable/InRelease)" 200
is "anybody reads the package" "$(public edamame "repo/pool/stable/${PACKAGE:0:1}/${PACKAGE:0:2}/${PACKAGE}_1.2.3-1_arm64.deb")" 200

: > "$REQUESTS"
publish "$PACKAGE" 1.2.3
succeeded "the same publish again"
check "again: unchanged" grep -q "^amd64=unchanged" "$WORK/out"
check "again: nothing is written" never_requested "$WRITES"

: > "$REQUESTS"
publish "$PACKAGE" 1.2.2
is "an older version is refused" "$RC" 1
check "refused: nothing is written" never_requested "$WRITES"

# What an installed host does: apt itself, on the published suite.
if command -v apt-get >/dev/null 2>&1; then
    mkdir -p "$WORK/apt/lists/partial" "$WORK/apt/cache/archives/partial" "$WORK/apt/etc/apt.conf.d" "$WORK/apt/etc/preferences.d"
    gpg --batch --export "$GPG_KEY_ID" > "$WORK/apt/key.gpg"
    touch "$WORK/apt/status"
    chmod -R a+rX "$WORK"
    printf 'deb [arch=amd64 signed-by=%s] https://edamame.s3.eu-west-1.amazonaws.com/repo stable main\n' "$WORK/apt/key.gpg" > "$WORK/apt/sources.list"
    apt_opts=(-o Dir::Etc="$WORK/apt/etc" -o Dir::Etc::SourceList="$WORK/apt/sources.list" -o Dir::Etc::SourceParts=-
        -o Dir::State="$WORK/apt" -o Dir::State::status="$WORK/apt/status" -o Dir::Cache="$WORK/apt/cache"
        -o APT::Architecture=amd64 -o APT::Architectures::=amd64 -o APT::Sandbox::User="$(id -un)"
        -o Acquire::https::CAInfo="$AWS_CA_BUNDLE")
    run apt-get "${apt_opts[@]}" --error-on=any update
    succeeded "apt update reads the suite and its signature"
    is "apt offers the new version" "$(apt-cache "${apt_opts[@]}" policy "$PACKAGE" 2>/dev/null | awk '/Candidate:/ {print $2}')" 1.2.3-1
fi

finish
