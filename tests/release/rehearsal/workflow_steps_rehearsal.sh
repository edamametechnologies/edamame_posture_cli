#!/usr/bin/env bash
# Rehearsal of the publishing steps written in the workflows themselves, each
# run from the workflow's own text (ci/workflow_step.py) with the real aws and
# deb-s3 against a local S3 (ci/rehearsal_common.sh):
#   publish_channels.yml   the apt step, around apt_stable_publish.sh
#   release_debs.yml       the upload to the apt repository
#   attack_simulator.yml   the bundles and their "-latest" keys (edamame_posture)
#
#   bash tests/release/rehearsal/workflow_steps_rehearsal.sh
#
# Needs aws, deb-s3, gpg, dpkg, openssl, python3 with PyYAML, curl. The same
# file is in edamame_cli (keep them identical).
set -uo pipefail
# shellcheck source=ci/rehearsal_common.sh
. "$(cd "$(dirname "$0")/../../.." && pwd)/ci/rehearsal_common.sh"
need aws deb-s3 gpg dpkg dpkg-deb openssl python3 curl
PACKAGE=$(sed -n 's/^name = "\(.*\)"/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1 | tr _ -)

start_s3
make_gpg_key
GPG_PRIVATE_KEY_B64=$(base64 < "$WORK/key.asc" | tr -d '\n')
export GPG_PRIVATE_KEY_B64
export HOME="$WORK/home" RUNNER_TEMP="$WORK/runner" GITHUB_STEP_SUMMARY="$WORK/summary"
mkdir -p "$HOME" "$RUNNER_TEMP/debs" "$WORK/bin"
export PATH="$WORK/bin:$PATH"
# The steps install deb-s3 themselves: here the one on PATH stands for it.
printf '#!/bin/sh\necho "not run in the rehearsal: $*"\n' > "$WORK/bin/sudo"
chmod +x "$WORK/bin/sudo"
STABLE="$OBJECTS/edamame/repo/dists/stable"
lists() { grep -qx "Version: $1" "$STABLE/main/binary-amd64/Packages"; }

# --- release_debs.yml --------------------------------------------------------
cd "$REPO_ROOT" || exit 1
DEB_NAME="${PACKAGE}_1.2.2-1_amd64.deb"
# The step of each repository reads the package the release carries from its
# own directory, named by its own variables.
make_deb "$PACKAGE" 1.2.2-1 amd64 "$RUNNER_TEMP/published-deb/$DEB_NAME"
mkdir -p "$RUNNER_TEMP/published" && cp "$RUNNER_TEMP/published-deb/$DEB_NAME" "$RUNNER_TEMP/published/"
export STEPS_GET_RELEASE_OUTPUTS_VERSION=1.2.2 MATRIX_DEB_ARCH=amd64 STEPS_PUBLISHED_OUTPUTS_DEB=true MATRIX_TARGET=none
export ASSET_DEB_NAME="$DEB_NAME" ASSET_DEB_EXISTS=true
step release_debs.yml "Upload .deb files to S3"
succeeded "release_debs.yml: the upload to the apt repository"
check "release_debs.yml: the suite lists the version" lists 1.2.2-1
is "release_debs.yml: anybody reads the suite" "$(public edamame repo/dists/stable/InRelease)" 200
check "release_debs.yml: the passphrase file is gone" test ! -e "$RUNNER_TEMP/gpg-passphrase"

# --- publish_channels.yml, apt -----------------------------------------------
make_deb "$PACKAGE" 1.2.3-1 amd64 "$RUNNER_TEMP/debs/${PACKAGE}_1.2.3-1_amd64.deb"
: > "$REQUESTS"
VERSION=1.2.3 step publish_channels.yml "Publish to apt stable"
succeeded "publish_channels.yml: the apt publish"
check "publish_channels.yml: the suite lists the version" lists 1.2.3-1
check "publish_channels.yml: the summary says so" grep -q "^apt-stable=whole" "$GITHUB_STEP_SUMMARY"
check "publish_channels.yml: no request went to another region" never_requested ' (301|400) '

# --- attack_simulator.yml ----------------------------------------------------
if [ -f "$REPO_ROOT/.github/workflows/attack_simulator.yml" ]; then
    # GitHub: the latest release is v9.9.9, and carries the three bundles.
    cat > "$WORK/bin/gh" <<'S'
#!/bin/sh
case "$1 $2" in
  "api "*) echo v9.9.9 ;;
  "release download")
    for f in linux-x64-1.0.0.tar.gz macos-universal-1.0.0.zip windows-x64-1.0.0.zip; do
      [ -f "edamame-attack-simulator-$f" ] || echo "bundle $f" > "edamame-attack-simulator-$f"
    done ;;
  *) echo "gh $* is not part of the rehearsal" >&2; exit 2 ;;
esac
S
    chmod +x "$WORK/bin/gh"
    export GH_TOKEN=none TAG=v9.9.9 VERSION=1.0.0 SIMULATOR_REPO=o/r
    S3_STEP="Publish the bundles to S3 (versioned + latest)"
    mkdir -p "$WORK/checkout" && cd "$WORK/checkout" || exit 1
    step attack_simulator.yml "$S3_STEP"
    succeeded "attack_simulator.yml: the bundles"
    for key in linux-x64-1.0.0.tar.gz linux-x64-latest.tar.gz macos-universal-latest.zip.sha256 windows-x64-latest.zip; do
        is "attack_simulator.yml: anybody reads $key" "$(public edamame "attack-simulator/edamame-attack-simulator-$key")" 200
    done
    is "attack_simulator.yml: LATEST" "$(cat "$OBJECTS/edamame/attack-simulator/LATEST")" 1.0.0
    : > "$REQUESTS"
    step attack_simulator.yml "$S3_STEP"
    succeeded "attack_simulator.yml: the same bundles again"
    check "attack_simulator.yml: a published version is never written again" \
        never_requested '^publisher PutObject edamame/attack-simulator/[^ ]*-1\.0\.0\.'
fi

finish
