#!/usr/bin/env bash
# Rehearsal of the Alpine publish: the step "Publish to the Alpine repository"
# of publish_channels.yml, from the workflow's own text (ci/workflow_step.py),
# in the container it names, against a local S3 (ci/rehearsal_common.sh). Then what an
# installed host does: apk update, on the published index.
#
#   bash tests/release/rehearsal/apk_rehearsal.sh
#
# Needs a Linux docker (the container reaches the local S3 through the host's
# network, and the Alpine mirror for its own tools), openssl, python3 with
# PyYAML. The same file is in edamame_cli (keep them identical).
set -uo pipefail
# shellcheck source=ci/rehearsal_common.sh
. "$(cd "$(dirname "$0")/../../.." && pwd)/ci/rehearsal_common.sh"
need docker openssl python3 curl
if ! docker info >/dev/null 2>&1 || [ "$(uname -s)" != Linux ]; then
    echo "no Linux docker here"
    [ "${CI:-}" != true ] || exit 1
    echo "SKIPPED: nothing was rehearsed"
    exit 0
fi

PACKAGE=$(sed -n 's/^name = "\(.*\)"/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1 | tr _ -)
OTHER=edamame-cli
[ "$PACKAGE" != "$OTHER" ] || OTHER=edamame-posture
case "$(uname -m)" in x86_64) ARCH=x86_64 ;; *) ARCH=aarch64 ;; esac
MAIN="repo/alpine/v3.15/main/$ARCH"
DOCKER=$(command -v docker)

# The step's `docker run`, with the way to the local S3 added; the rest of
# its command line is untouched. The Alpine mirror is reached directly.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/docker" <<S
#!/usr/bin/env bash
[ "\$1" = run ] || { echo "docker \$1 is not part of the rehearsal" >&2; exit 2; }
shift
exec "$DOCKER" run --network host \\
    -v "\$AWS_CA_BUNDLE:/s3-ca.pem:ro" -e AWS_CA_BUNDLE=/s3-ca.pem \\
    -e http_proxy -e https_proxy -e no_proxy=dl-cdn.alpinelinux.org \\
    -e AWS_EC2_METADATA_DISABLED=true "\$@"
S
chmod +x "$WORK/bin/docker"

openssl genrsa -out "$WORK/edamame.rsa" 2048 2>/dev/null
openssl rsa -in "$WORK/edamame.rsa" -pubout -out "$WORK/edamame.rsa.pub" 2>/dev/null
ABUILD_PRIVATE_KEY_B64=$(base64 -w0 < "$WORK/edamame.rsa")
ABUILD_PUBLIC_KEY_B64=$(base64 -w0 < "$WORK/edamame.rsa.pub")
APK_KEY_SHA256=$(sha256sum "$WORK/edamame.rsa.pub" | awk '{print $1}')
export ABUILD_PRIVATE_KEY_B64 ABUILD_PUBLIC_KEY_B64 APK_KEY_SHA256

# Packages as abuild makes them, signed with the throwaway key: this package
# in two versions, and the other one, already published.
mkdir -p "$WORK/runner/apk" "$WORK/published"
cat > "$WORK/mkapk.sh" <<'S'
set -eu
apk --wait 300 add --no-cache abuild tar >/dev/null
for spec in "$@"; do
  name=${spec%=*} version=${spec#*=}
  dir=$(mktemp -d); cd "$dir"
  mkdir -p root/usr/share/"$name"; echo "$version" > root/usr/share/"$name"/version
  tar --xattrs -f - -c -C root usr | abuild-tar --hash | gzip -9 > data.tar.gz
  printf 'pkgname = %s\npkgver = %s-r1\npkgdesc = rehearsal\nurl = https://example.invalid\nbuilddate = 1\npackager = Rehearsal\nsize = 1\narch = %s\norigin = %s\nlicense = none\ndatahash = %s\n' \
    "$name" "$version" "$(apk --print-arch)" "$name" "$(sha256sum data.tar.gz | cut -d' ' -f1)" > .PKGINFO
  tar -f - -c .PKGINFO | abuild-tar --cut | gzip -9 > control.tar.gz
  abuild-sign -q -k /work/edamame.rsa control.tar.gz
  cat control.tar.gz data.tar.gz > "/work/$name-$version.apk"
done
S
run "$DOCKER" run --rm -v "$WORK:/work" alpine:3.19 sh /work/mkapk.sh "$PACKAGE=1.2.2" "$PACKAGE=1.2.3" "$OTHER=1.2.9"
if [ "$RC" -ne 0 ]; then
    not_ok "the rehearsal's packages were made"
    cat "$WORK/out"
    finish
    exit 1
fi

start_s3
mkdir -p "$OBJECTS/edamame/$MAIN"
cp "$WORK/$PACKAGE-1.2.2.apk" "$OBJECTS/edamame/$MAIN/$PACKAGE-1.2.2-r1.apk"
cp "$WORK/$OTHER-1.2.9.apk" "$OBJECTS/edamame/$MAIN/$OTHER-1.2.9-r1.apk"
cp "$WORK/$PACKAGE-1.2.3.apk" "$WORK/runner/apk/$PACKAGE-1.2.3-r1-$ARCH.apk"
chmod -R a+rX "$WORK/runner"

export VERSION=1.2.3 APK_ARCH="$ARCH" GITHUB_RUN_ID=1 GITHUB_WORKSPACE="$REPO_ROOT" RUNNER_TEMP="$WORK/runner"
publish() { PATH="$WORK/bin:$PATH" step publish_channels.yml "Publish to the Alpine repository"; }
# The index as a client reads it: name and version of each package.
index() {
    curl -sS "https://edamame.s3.eu-west-1.amazonaws.com/$MAIN/APKINDEX.tar.gz" -o "$WORK/index.tar.gz"
    tar -xzOf "$WORK/index.tar.gz" APKINDEX 2>/dev/null | awk -F: '/^P:/ {p = $2} /^V:/ {print p "=" $2}' | sort | tr '\n' ' '
}

publish
succeeded "the publish of a new version"
check "the lock was read, written and removed" requested "^publisher DeleteObject edamame/$MAIN/.apkindex.lock 204"
check "the lock is released" test ! -e "$OBJECTS/edamame/$MAIN/.apkindex.lock"
check "nothing was refused to the publishing account" never_requested '^publisher .* AccessDenied'
wanted=$(printf '%s\n' "$PACKAGE=1.2.2-r1" "$PACKAGE=1.2.3-r1" "$OTHER=1.2.9-r1" | sort | tr '\n' ' ')
is "the index lists every package" "$(index)" "$wanted"
is "anybody reads the package" "$(public edamame "$MAIN/$PACKAGE-1.2.3-r1.apk")" 200

# An installed host: apk checks the index's signature and picks the version.
run "$DOCKER" run --rm --network host -v "$AWS_CA_BUNDLE:/s3-ca.pem:ro" -v "$WORK/edamame.rsa.pub:/etc/apk/keys/edamame.rsa.pub:ro" \
    -e https_proxy -e http_proxy -e SSL_CERT_FILE=/s3-ca.pem -e no_proxy=dl-cdn.alpinelinux.org alpine:3.19 sh -c \
    "cat /s3-ca.pem >> /etc/ssl/certs/ca-certificates.crt; apk update --repositories-file /dev/null --repository https://edamame.s3.eu-west-1.amazonaws.com/repo/alpine/v3.15/main && apk add --simulate --repositories-file /dev/null --repository https://edamame.s3.eu-west-1.amazonaws.com/repo/alpine/v3.15/main $PACKAGE"
succeeded "apk reads the index and its signature"
check "apk offers the new version" said "Installing $PACKAGE (1.2.3-r1)"

# A lock left by a run that was killed, older than 300 s: broken, not waited for.
echo "$(($(date +%s) - 400))|somebody-1" > "$OBJECTS/edamame/$MAIN/.apkindex.lock"
publish
succeeded "a stale lock is broken"
check "it says so" said "Breaking stale APKINDEX lock"

finish
