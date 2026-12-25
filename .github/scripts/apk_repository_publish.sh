#!/bin/sh
# Adds one .apk to the EDAMAME Alpine repository and rebuilds its signed
# APKINDEX, under the S3 lock edamame_posture and edamame_cli share. Runs in
# an Alpine container (publish_channels.yml: `docker run alpine:3.19`), as
# root. POSIX sh.
#
# Environment:
#   APK_FILE          the package, already checked against its release
#                     (verified_release_assets.sh)
#   APK_OBJECT        its name in the repository (<pkg>-<version>-r1.apk)
#   APK_ARCH          x86_64 or aarch64: repo/alpine/v3.15/main/<arch>/
#   LOCK_OWNER        who takes the lock (<repository>-<run id>)
#   APK_KEY_SHA256    the sha256 of the public key install.sh carries: the
#                     index is signed only with the key it names
#   ABUILD_PRIVATE_KEY_B64, ABUILD_PUBLIC_KEY_B64, AWS_ACCESS_KEY_ID,
#   AWS_SECRET_ACCESS_KEY, AWS_REGION
#
# The lock protocol is the one release_apks.yml uses (keep them in step):
# only a definite "no such key" means nobody holds it, a lock older than
# 300 s is broken, and the index is not rebuilt without the lock. Keep this
# file identical in edamame_posture and edamame_cli.
set -eu

for v in APK_FILE APK_OBJECT APK_ARCH LOCK_OWNER APK_KEY_SHA256 \
         ABUILD_PRIVATE_KEY_B64 ABUILD_PUBLIC_KEY_B64; do
  eval "val=\${$v:-}"
  if [ -z "$val" ]; then
    echo "ERROR: $v is not set" >&2
    exit 1
  fi
done
case "$APK_ARCH" in
  x86_64|aarch64) ;;
  *) echo "ERROR: unknown architecture '$APK_ARCH'" >&2; exit 1 ;;
esac
case "$APK_OBJECT" in
  *-r[0-9]*.apk) ;;
  *) echo "ERROR: '$APK_OBJECT' is not a package file name" >&2; exit 1 ;;
esac
case "$APK_OBJECT" in
  */*) echo "ERROR: '$APK_OBJECT' is not a package file name" >&2; exit 1 ;;
esac
if [ ! -s "$APK_FILE" ]; then
  echo "ERROR: no package at $APK_FILE" >&2
  exit 1
fi

apk --wait 300 add --no-cache aws-cli abuild apk-tools >/dev/null

KEY_DIR="$(mktemp -d)"
trap 'rm -rf "$KEY_DIR"' EXIT
KEY_PATH="$KEY_DIR/edamame.rsa"
printf '%s' "$ABUILD_PRIVATE_KEY_B64" | base64 -d > "$KEY_PATH"
chmod 600 "$KEY_PATH"
printf '%s' "$ABUILD_PUBLIC_KEY_B64" | base64 -d > "${KEY_PATH}.pub"
GOT_KEY=$(sha256sum "${KEY_PATH}.pub" | awk '{print $1}')
if [ "$GOT_KEY" != "$APK_KEY_SHA256" ]; then
  echo "ERROR: the signing key's public half is ${GOT_KEY}, not the ${APK_KEY_SHA256} install.sh carries: not signing the index with it" >&2
  exit 1
fi
install -Dm644 "${KEY_PATH}.pub" /etc/apk/keys/edamame.rsa.pub

# The package itself carries the repository key's signature.
if ! apk verify "$APK_FILE"; then
  echo "ERROR: $APK_FILE is not signed by the repository key" >&2
  exit 1
fi

REPO_MAIN_PATH="repo/alpine/v3.15/main/${APK_ARCH}"
aws s3 cp "$APK_FILE" "s3://edamame/${REPO_MAIN_PATH}/${APK_OBJECT}" --acl public-read

LOCK_S3="s3://edamame/${REPO_MAIN_PATH}/.apkindex.lock"
LOCK_ERR="$(mktemp)"
MAX_WAIT=300
waited=0
acquired=false

# Prints the lock; 1 when there is none (S3 404 / NoSuchKey), 2 when it
# could not be read.
read_lock() {
  if aws s3 cp "$LOCK_S3" - 2>"$LOCK_ERR"; then
    return 0
  fi
  if grep -qE '\((404|NoSuchKey)\)' "$LOCK_ERR"; then
    return 1
  fi
  echo "ERROR: could not read the APKINDEX lock ${LOCK_S3}: $(cat "$LOCK_ERR")" >&2
  return 2
}

while [ "$waited" -lt "$MAX_WAIT" ]; do
  rc=0
  LOCK_CONTENT=$(read_lock) || rc=$?
  if [ "$rc" -eq 2 ]; then
    exit 1
  fi
  if [ "$rc" -eq 0 ]; then
    LOCK_TIME=$(echo "$LOCK_CONTENT" | cut -d'|' -f1)
    LOCK_HOLDER=$(echo "$LOCK_CONTENT" | cut -d'|' -f2-)
    AGE=$(( $(date +%s) - LOCK_TIME ))
    if [ "$AGE" -gt 300 ]; then
      echo "Breaking stale APKINDEX lock (${AGE}s old, owner: ${LOCK_HOLDER})"
      aws s3 rm "$LOCK_S3" 2>/dev/null || true
    else
      SLEEP_TIME=$(( 5 + waited / 30 ))
      [ "$SLEEP_TIME" -gt 30 ] && SLEEP_TIME=30
      echo "APKINDEX locked by ${LOCK_HOLDER} (${AGE}s ago), waiting ${SLEEP_TIME}s..."
      sleep "$SLEEP_TIME"
      waited=$(( waited + SLEEP_TIME ))
      continue
    fi
  fi
  echo "$(date +%s)|${LOCK_OWNER}" | aws s3 cp - "$LOCK_S3"
  sleep 2
  rc=0
  VERIFY=$(read_lock) || rc=$?
  if [ "$rc" -eq 2 ]; then
    exit 1
  fi
  if [ "$rc" -eq 0 ] && echo "$VERIFY" | grep -qF "$LOCK_OWNER"; then
    echo "APKINDEX lock acquired"
    acquired=true
    break
  fi
  echo "Lock race lost, retrying..."
  sleep $(( 3 + waited / 60 ))
  waited=$(( waited + 5 ))
done

if [ "$acquired" != true ]; then
  echo "ERROR: could not acquire the APKINDEX lock after ${MAX_WAIT}s; the index is not rebuilt without it" >&2
  exit 1
fi
trap 'aws s3 rm "$LOCK_S3" 2>/dev/null || true; echo "APKINDEX lock released"; rm -rf "$KEY_DIR"' EXIT

WORK_DIR="$(mktemp -d)"
cd "$WORK_DIR"
# A failed sync fails the step: read as "nothing published", it would
# publish an index without the packages it did not get.
aws s3 sync "s3://edamame/${REPO_MAIN_PATH}/" . --exclude "*" --include "*.apk"
if [ ! -s "$APK_OBJECT" ]; then
  echo "ERROR: ${APK_OBJECT} is not in the repository after its upload" >&2
  exit 1
fi
# shellcheck disable=SC2035 # the directory holds only the synced packages
apk index -o APKINDEX.unsigned.tar.gz *.apk
abuild-sign -k "$KEY_PATH" APKINDEX.unsigned.tar.gz
if [ ! -f APKINDEX.tar.gz ]; then
  # abuild-sign signs in place on Alpine 3.19.
  mv APKINDEX.unsigned.tar.gz APKINDEX.tar.gz
fi
aws s3 cp APKINDEX.tar.gz "s3://edamame/${REPO_MAIN_PATH}/APKINDEX.tar.gz" --acl public-read
aws s3 cp "${KEY_PATH}.pub" "s3://edamame/${REPO_MAIN_PATH}/edamame.rsa.pub" --acl public-read
echo "=== ${APK_OBJECT} is in ${REPO_MAIN_PATH} and its index ==="
