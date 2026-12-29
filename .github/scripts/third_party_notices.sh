#!/usr/bin/env bash
# The third-party notices and the SBOM of a released build.
#
# Usage:
#   third_party_notices.sh generate <product> <version> <label> [option...]
#       Reads the dependency graph of the build in the current directory and
#       writes, under target/notices (NOTICES_DIR):
#         third-party-notices.txt   for people: every third-party component of
#                                   the build with its licence text
#         sbom.cdx.json             for scanners: CycloneDX 1.6 JSON
#         release/third-party-notices-<product>-<version>-<label>.txt
#         release/sbom-<product>-<version>-<label>.cdx.json
#                                   the same two files under the names they
#                                   have on the GitHub release
#       <label> names the build: a Rust target or a platform. The options are
#       those of the generator's `generate` command (--target, --with, ...).
#       It fails when a component has no licence text or an unknown licence.
#   third_party_notices.sh upload <owner/repo> <tag>
#       Uploads the files of target/notices/release to the release. A file the
#       release already carries keeps its first upload: its checksum may be
#       published. Any failed lookup fails the step; it is never read as "not
#       published yet".
#
# The generator is tools/notices/notices.py of the edamame_foundation that the
# build itself resolves, so the notices follow the release's own sources. Run
# `generate` in the job that builds, after the build, with the same toolchain
# and lock file. NOTICES_CRATE is the directory of the crate that is built (.),
# empty when the build compiles none of ours; NOTICES_TOOLS then names the crate
# whose edamame_foundation has the generator.
#
# Requirements: python3 (3.8 or later) and cargo for generate; gh with GH_TOKEN
# (contents: write on the repository) for upload.
#
# This file is kept identical in edamame_posture, edamame_cli, edamame_helper
# and edamame_app (.github/scripts/third_party_notices.sh).
set -euo pipefail

DIR="${NOTICES_DIR:-target/notices}"
CRATE="${NOTICES_CRATE-.}"
TOOLS="${NOTICES_TOOLS:-${CRATE:-.}}"

usage() {
  sed -n '4,17p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

# Windows machines have python, the others python3.
find_python() {
  local name
  for name in python3 python; do
    if "$name" -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
      echo "$name"
      return 0
    fi
  done
  echo "ERROR: the notices need Python 3.8 or later" >&2
  return 1
}

generate() {
  [ $# -ge 3 ] || usage
  local product="$1" version="$2" label="$3" name python foundation generator
  local -a crate
  shift 3
  for name in "$product" "$version" "$label"; do
    if ! printf '%s' "$name" | grep -Eq '^[A-Za-z0-9._+-]+$'; then
      echo "ERROR: '$name' cannot be part of a file name" >&2
      exit 2
    fi
  done
  python="$(find_python)"
  # Filtered: without it cargo downloads the crates of every platform.
  foundation="$(cd "$TOOLS" && host="$(rustc -vV | sed -n 's/^host: //p')" \
    && cargo metadata --format-version 1 --locked --filter-platform "$host" \
    | "$python" -I -c 'import json, os, sys
found = [p for p in json.load(sys.stdin)["packages"] if p["name"] == "edamame_foundation"]
print(os.path.dirname(found[0]["manifest_path"]) if found else "")' | tr -d '\r')"
  generator="$foundation/tools/notices/notices.py"
  if [ -z "$foundation" ] || [ ! -f "$generator" ]; then
    echo "ERROR: no tools/notices/notices.py in the edamame_foundation this build resolves" >&2
    exit 1
  fi
  crate=()
  if [ -n "$CRATE" ]; then
    crate=(--crate "$CRATE")
  fi
  rm -rf "${DIR:?}/release"
  mkdir -p "$DIR/release"
  "$python" -I "$generator" generate --product "$product" --version "$version" \
    ${crate[@]+"${crate[@]}"} --notices "$DIR/third-party-notices.txt" --sbom "$DIR/sbom.cdx.json" "$@"
  cp "$DIR/third-party-notices.txt" "$DIR/release/third-party-notices-$product-$version-$label.txt"
  cp "$DIR/sbom.cdx.json" "$DIR/release/sbom-$product-$version-$label.cdx.json"
}

upload() {
  [ $# -eq 2 ] || usage
  local repo="$1" tag="$2" id assets file name state
  local -a clobber
  id="$(gh api "repos/$repo/releases/tags/$tag" --jq '.id')"
  if ! printf '%s' "$id" | grep -Eq '^[0-9]+$'; then
    echo "ERROR: unexpected release id '$id' for $tag of $repo" >&2
    exit 1
  fi
  assets="$(gh api --paginate "repos/$repo/releases/$id/assets?per_page=100" --jq '.[] | "\(.name) \(.state)"')"
  for file in "$DIR"/release/third-party-notices-*.txt "$DIR"/release/sbom-*.cdx.json; do
    if [ ! -s "$file" ]; then
      echo "ERROR: no $file to publish: did 'generate' run in this job?" >&2
      exit 1
    fi
    name="${file##*/}"
    state="$(awk -v n="$name" '$1 == n { print $2 }' <<<"$assets")"
    clobber=()
    case "$state" in
      uploaded)
        echo "$name is already on $repo $tag: its published file stays"
        continue
        ;;
      "") ;;
      # An upload that broke off leaves an asset without content.
      *) clobber=(--clobber) ;;
    esac
    gh release upload "$tag" "$file" --repo "$repo" ${clobber[@]+"${clobber[@]}"}
    echo "Uploaded $name to $repo $tag"
  done
}

[ $# -ge 1 ] || usage
command="$1"
shift
case "$command" in
  generate) generate "$@" ;;
  upload) upload "$@" ;;
  *) usage ;;
esac
