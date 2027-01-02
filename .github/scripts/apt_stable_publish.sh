#!/usr/bin/env bash
# Adds .deb files, already checked against their release
# (verified_release_assets.sh), to the "stable" suite of the EDAMAME apt
# repository (s3://edamame/repo), signed with the repository key.
#
# Usage: apt_stable_publish.sh <package> <version> <deb>...
#
# Environment: GPG_KEY_ID (the imported signing key; two, separated by white
# space, while the repository changes its key) and GPG_PASSPHRASE, the
# AWS credentials deb-s3 reads, and optionally APT_REPO_URL (the public
# repository, read for what the suite holds; the tests point it at files).
#
# Each .deb must be <package> <version>-1 for its architecture. The suite
# never moves backwards and is never rewritten in place: per architecture,
#   - the suite holds the same version with the same sha256: unchanged
#     (a re-run of publish_channels.yml changes nothing);
#   - the same version with another sha256, or a newer version: refused;
#   - an older version, or none: uploaded (deb-s3 replaces the suite's entry).
# Every check runs before the first upload. The upload takes deb-s3's lock
# on the suite (--lock): posture's and the CLI's publish_channels.yml both
# write it, and two unlocked runs can lose an entry or leave a Release whose
# hashes do not match its Packages (release_all.sh also runs the two one
# after the other). A deb-s3 killed while it holds
# the lock leaves s3://edamame/repo/dists/stable/lockfile behind: every
# locked upload then waits about ten minutes and fails until it is deleted.
#
# Then the suite is read back, uploaded or not, and must be whole for every
# architecture given (the checks promote_release.sh makes before it moves
# the app): Release lists the sha256 and size of Packages and Packages.gz,
# Packages.gz is Packages compressed, Packages lists <package> <version>-1
# with the .deb's sha256, MD5 and size, the pool file it names is that .deb
# (size, and MD5 through the ETag of a single-part upload), InRelease
# carries Release's text, and InRelease and Release.gpg verify with gpg (the
# job imported the key it signed with). A suite that is not whole is read
# again APT_READBACK_ATTEMPTS times (default 3), APT_READBACK_DELAY seconds
# apart (default 15), then fails the step.
#
# Prints one "<arch>=<result>" line per file (uploaded / unchanged), then
# "apt-stable=whole". Keep this file identical in edamame_posture and
# edamame_cli.
set -euo pipefail

if [ $# -lt 3 ]; then
  echo "Usage: $0 <package> <version> <deb>..." >&2
  exit 2
fi
PACKAGE="$1"
VERSION="$2"
shift 2
APT_REPO_URL="${APT_REPO_URL:-https://edamame.s3.eu-west-1.amazonaws.com/repo}"
WANT="${VERSION}-1"

fail() { echo "::error::$*" >&2; exit 1; }

# From stdin, never by name: GNU sha256sum escapes a name that holds a
# backslash.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum < "$1" | awk '{print $1}'
  else
    shasum -a 256 < "$1" | awk '{print $1}'
  fi
}
md5_of() {
  if command -v md5sum >/dev/null 2>&1; then
    md5sum < "$1" | awk '{print $1}'
  else
    md5 -q < "$1"
  fi
}
size_of() { wc -c < "$1" | tr -d ' '; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# Copies one file of the repository (a path below APT_REPO_URL) to $2.
# Status 0 when copied, 1 when it is not there (404, or 403: S3 answers it
# for a missing key without list rights), 2 when it cannot be read.
fetch_repo_file() {
  local rel="$1" dest="$2" code
  if [ "${APT_REPO_URL#/}" != "$APT_REPO_URL" ]; then
    # A local copy (the tests).
    cp "${APT_REPO_URL}/${rel}" "$dest" 2>/dev/null && return 0
    rm -f "$dest"
    return 1
  fi
  code=$(curl -sS -o "$dest" -w '%{http_code}' --retry 3 --retry-delay 5 \
    "${APT_REPO_URL}/${rel}") || code="000"
  case "$code" in
    200) return 0 ;;
    403|404) rm -f "$dest"; return 1 ;;
    *) rm -f "$dest"; echo "${rel} answered HTTP ${code}" >&2; return 2 ;;
  esac
}

# "size etag" of one file of the repository, empty when it is not there.
# The local copy's "ETag" is its MD5, as S3's is for a single-part upload.
head_repo_file() {
  local rel="$1" headers
  if [ "${APT_REPO_URL#/}" != "$APT_REPO_URL" ]; then
    [ -f "${APT_REPO_URL}/${rel}" ] || return 0
    echo "$(size_of "${APT_REPO_URL}/${rel}") $(md5_of "${APT_REPO_URL}/${rel}")"
    return 0
  fi
  headers=$(curl -sS -I --retry 3 --retry-delay 5 "${APT_REPO_URL}/${rel}" | tr -d '\r') || return 0
  case "$(head -n 1 <<< "$headers")" in *" 200"*) ;; *) return 0 ;; esac
  awk 'tolower($1) == "content-length:" { size = $2 }
       tolower($1) == "etag:" { etag = $2; gsub(/"/, "", etag) }
       END { print size, etag }' <<< "$headers"
}

# "version sha256" of the package in the suite's index for one architecture;
# empty when the index or the package is not there. Status 1 when the index
# cannot be read (anything but a definite 404/403 from S3).
suite_entry() {
  local arch="$1" tmp rc=0
  tmp="$WORK/entry-${arch}"
  fetch_repo_file "dists/stable/main/binary-${arch}/Packages" "$tmp" || rc=$?
  case "$rc" in
    0) ;;
    1) return 0 ;;
    *) echo "the stable index of ${arch} cannot be read" >&2; return 1 ;;
  esac
  awk -v p="$PACKAGE" '
    /^Package: / { pkg = $2 }
    /^Version: / { ver = $2 }
    /^SHA256: / { sha = $2 }
    /^$/ { if (pkg == p) print ver, sha; pkg = ""; ver = ""; sha = "" }
    END { if (pkg == p) print ver, sha }' "$tmp" | tail -n 1
}

# The sha256 and size Release lists for one file, as "sha256 size".
release_sha256_entry() {
  awk -v f="$2" '
    /^[^ ]/ { insec = ($0 == "SHA256:"); next }
    insec && $3 == f { print $1 " " $2; exit }' "$1"
}

# The signed text of a clearsigned file (InRelease).
clearsigned_text() {
  awk '/^-----BEGIN PGP SIGNED MESSAGE-----$/ { h = 1; next }
       h == 1 && /^$/ { h = 2; next }
       h == 1 { next }
       /^-----BEGIN PGP SIGNATURE-----$/ { exit }
       h == 2 { sub(/^- /, ""); print }' "$1"
}

# The fields of the package's entry at WANT in a Packages file, tab
# separated: Filename, Size, MD5sum, SHA256. Empty when there is none.
package_entry() {
  awk -v p="$PACKAGE" -v w="$WANT" '
    function flush() { if (pkg == p && ver == w) print fn "\t" size "\t" md5 "\t" sha; pkg = ver = fn = size = md5 = sha = "" }
    /^Package: / { pkg = $2 }
    /^Version: / { ver = $2 }
    /^Filename: / { fn = $2 }
    /^Size: / { size = $2 }
    /^MD5sum: / { md5 = $2 }
    /^SHA256: / { sha = $2 }
    /^$/ { flush() }
    END { flush() }' "$1" | tail -n 1
}

# Whether the stable suite is whole for the architectures of DEBS (each
# "<arch> <deb>"). Fills PROBLEMS; status 1 when there is one.
PROBLEMS=()
check_suite() {
  local rel="$WORK/Release" line arch deb f file got listed rc entry fn size md5 sha pool
  PROBLEMS=()
  rm -f "$WORK"/rb-*
  rc=0
  fetch_repo_file dists/stable/Release "$rel" || rc=$?
  if [ "$rc" -ne 0 ]; then
    PROBLEMS+=("Release cannot be read")
    return 1
  fi
  for line in "${DEBS[@]}"; do
    arch="${line%% *}"
    deb="${line#* }"
    for f in Packages Packages.gz; do
      file="$WORK/rb-${arch}-${f}"
      if ! fetch_repo_file "dists/stable/main/binary-${arch}/${f}" "$file"; then
        PROBLEMS+=("main/binary-${arch}/${f} cannot be read")
        continue
      fi
      got="$(sha256_of "$file") $(size_of "$file")"
      listed=$(release_sha256_entry "$rel" "main/binary-${arch}/${f}")
      [ "$listed" = "$got" ] || PROBLEMS+=("Release lists ${listed:-nothing} for main/binary-${arch}/${f}, which is ${got}")
    done
    [ -f "$WORK/rb-${arch}-Packages" ] || continue
    if [ -f "$WORK/rb-${arch}-Packages.gz" ] \
       && ! gzip -dc "$WORK/rb-${arch}-Packages.gz" 2>/dev/null | cmp -s - "$WORK/rb-${arch}-Packages"; then
      PROBLEMS+=("main/binary-${arch}/Packages.gz is not Packages compressed")
    fi
    entry=$(package_entry "$WORK/rb-${arch}-Packages")
    if [ -z "$entry" ]; then
      PROBLEMS+=("main/binary-${arch}/Packages does not list ${PACKAGE} ${WANT}")
      continue
    fi
    IFS=$'\t' read -r fn size md5 sha <<< "$entry"
    if [ "$sha" != "$(sha256_of "$deb")" ] || [ "$md5" != "$(md5_of "$deb")" ] || [ "$size" != "$(size_of "$deb")" ]; then
      PROBLEMS+=("main/binary-${arch}/Packages lists ${PACKAGE} ${WANT} with sha256 ${sha}, MD5 ${md5}, size ${size}: not ${deb}")
      continue
    fi
    pool=$(head_repo_file "$fn")
    if [ -z "$pool" ]; then
      PROBLEMS+=("${fn}, which main/binary-${arch}/Packages names, is not there")
    elif [ "${pool%% *}" != "$size" ]; then
      PROBLEMS+=("${fn} is ${pool%% *} bytes, the ${arch} manifest says ${size}")
    else
      # An ETag with a "-" is a multipart upload's: not an MD5.
      case "${pool#* }" in
        *-*) ;;
        "$md5") ;;
        *) PROBLEMS+=("${fn} is not the deb the ${arch} manifest describes (MD5)") ;;
      esac
    fi
  done
  if fetch_repo_file dists/stable/InRelease "$WORK/InRelease"; then
    clearsigned_text "$WORK/InRelease" > "$WORK/InRelease.text"
    if ! cmp -s "$WORK/InRelease.text" "$rel"; then
      PROBLEMS+=("InRelease does not carry Release's text (apt reads InRelease first)")
    elif ! gpg --batch --verify "$WORK/InRelease" >/dev/null 2>&1; then
      PROBLEMS+=("InRelease does not verify with the signing key")
    fi
  else
    PROBLEMS+=("InRelease cannot be read")
  fi
  if fetch_repo_file dists/stable/Release.gpg "$WORK/Release.gpg"; then
    gpg --batch --verify "$WORK/Release.gpg" "$rel" >/dev/null 2>&1 \
      || PROBLEMS+=("Release.gpg does not verify Release with the signing key")
  else
    PROBLEMS+=("Release.gpg cannot be read")
  fi
  [ "${#PROBLEMS[@]}" -eq 0 ]
}

declare -a UPLOADS=() RESULTS=() DEBS=()
for deb in "$@"; do
  [ -s "$deb" ] || fail "no .deb at ${deb}"
  pkg=$(dpkg-deb -f "$deb" Package)
  ver=$(dpkg-deb -f "$deb" Version)
  arch=$(dpkg-deb -f "$deb" Architecture)
  [ "$pkg" = "$PACKAGE" ] || fail "${deb} is the package '${pkg}', not ${PACKAGE}"
  [ "$ver" = "$WANT" ] || fail "${deb} is version ${ver}, not ${WANT}"
  sha=$(sha256_of "$deb")
  DEBS+=("${arch} ${deb}")
  entry=$(suite_entry "$arch") || fail "cannot read what apt stable holds for ${arch}: nothing uploaded"
  have_ver="${entry%% *}"
  have_sha="${entry#* }"
  if [ -n "$entry" ] && [ "$have_ver" = "$WANT" ]; then
    if [ "$have_sha" = "$sha" ]; then
      RESULTS+=("${arch}=unchanged")
      continue
    fi
    fail "apt stable holds ${PACKAGE} ${WANT} for ${arch} with sha256 ${have_sha}, not the verified ${sha}: not rewriting a published version"
  fi
  if [ -n "$entry" ] && dpkg --compare-versions "$have_ver" gt "$WANT"; then
    fail "apt stable holds ${PACKAGE} ${have_ver} for ${arch}, newer than ${WANT}: the suite never moves backwards"
  fi
  UPLOADS+=("$deb")
  RESULTS+=("${arch}=uploaded")
done

SIGN=()
for id in $GPG_KEY_ID; do
  SIGN+=("--sign=$id")
done
# The passphrase comes from a file only this account can read.
if [ "${#UPLOADS[@]}" -gt 0 ]; then
  (umask 077 && printf '%s' "${GPG_PASSPHRASE:-}" > "$WORK/gpg-passphrase")
fi
for deb in ${UPLOADS[@]+"${UPLOADS[@]}"}; do
  echo "Uploading to apt stable: ${deb} (sha256 $(sha256_of "$deb"))" >&2
  # --s3-region: deb-s3 assumes us-east-1 (it does not read AWS_REGION), and the
  # HEAD request --lock starts with is not redirected: it fails as BadRequest.
  if ! deb-s3 upload --bucket edamame --prefix repo --s3-region eu-west-1 \
      "$deb" \
      --lock \
      "${SIGN[@]}" \
      --gpg-options="--batch --pinentry-mode loopback --passphrase-file $WORK/gpg-passphrase" \
      --suite stable \
      --origin edamame.tech >&2; then
    # deb-s3 waits about ten minutes for the lock, then gives up.
    fail "deb-s3 upload of ${deb} failed (above). 'Unable to obtain a lock' means another upload held s3://edamame/repo/dists/stable/lockfile all along: a run still writing, or a deb-s3 killed while it held the lock, whose lockfile stays until it is deleted."
  fi
done
printf '%s\n' "${RESULTS[@]}"

attempts="${APT_READBACK_ATTEMPTS:-3}"
attempt=1
until check_suite; do
  if [ "$attempt" -ge "$attempts" ]; then
    for problem in "${PROBLEMS[@]}"; do
      echo "::error::apt stable: ${problem}" >&2
    done
    fail "the apt stable suite is not whole after the publish of ${PACKAGE} ${WANT} (above). A re-run of publish_channels.yml uploads again and rewrites the suite; 'deb-s3 verify --sign=<key> --codename stable' repairs a manifest whose deb is missing."
  fi
  echo "apt stable is not whole yet (${PROBLEMS[0]}); reading it again in ${APT_READBACK_DELAY:-15}s" >&2
  sleep "${APT_READBACK_DELAY:-15}"
  attempt=$((attempt + 1))
done
echo "apt-stable=whole"
