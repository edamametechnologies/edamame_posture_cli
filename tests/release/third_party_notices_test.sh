#!/usr/bin/env bash
# Offline test of .github/scripts/third_party_notices.sh: the files it writes,
# what stops it, and that a published file is never replaced. Stand-ins for
# cargo, the generator and gh: no network, no secret.
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")/../.." && pwd)/.github/scripts/third_party_notices.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PASS=0
FAIL=0

check() { # <name> <condition's status>
  if [ "$2" -eq 0 ]; then
    PASS=$((PASS + 1))
    echo "ok   $1"
  else
    FAIL=$((FAIL + 1))
    echo "FAIL $1"
  fi
}

holds() { # <name> <command...>
  local name="$1" rc=0
  shift
  "$@" >/dev/null 2>&1 || rc=$?
  check "$name" "$rc"
}

refused() { # <name> <text the message holds> <command...>
  local name="$1" text="$2" out rc=0
  shift 2
  out="$("$@" 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ] && grep -qF -- "$text" <<<"$out"; then
    check "$name" 0
  else
    echo "$out"
    check "$name" 1
  fi
}

# --- stand-ins ---------------------------------------------------------------
mkdir -p "$WORK/bin" "$WORK/foundation/tools/notices" "$WORK/product"
cat > "$WORK/bin/cargo" <<'STUB'
#!/usr/bin/env bash
printf 'cargo %s (in %s)\n' "$*" "${PWD##*/}" >> "$CALLS"
[ "${CARGO_FAILS:-}" != 1 ] || { echo "error: the lock file needs to be updated" >&2; exit 101; }
printf '{"packages": [{"name": "other", "manifest_path": "/x/Cargo.toml"}'
[ "${NO_FOUNDATION:-}" = 1 ] || printf ', {"name": "edamame_foundation", "manifest_path": "%s/Cargo.toml"}' "$FOUNDATION"
printf ']}\n'
STUB
printf '#!/bin/sh\nprintf "rustc 1.0.0\\nhost: x-host\\n"\n' > "$WORK/bin/rustc"
cat > "$WORK/foundation/tools/notices/notices.py" <<'STUB'
import sys
if "--refuse" in sys.argv:
    sys.exit("notices: a component has no licence text")
for option, text in (("--notices", "notices"), ("--sbom", "sbom")):
    with open(sys.argv[sys.argv.index(option) + 1], "w") as handle:
        handle.write(text + " of " + " ".join(sys.argv[1:]) + "\n")
STUB
# gh: the release has the assets listed in $ASSETS ("name state" lines).
cat > "$WORK/bin/gh" <<'STUB'
#!/usr/bin/env bash
printf 'gh %s\n' "$*" >> "$CALLS"
case "$*" in
  *"releases/tags/"*)
    [ "${GH_FAILS:-}" != tag ] || { echo "gh: HTTP 403" >&2; exit 1; }
    echo 4242
    ;;
  *"releases/4242/assets"*)
    [ "${GH_FAILS:-}" != list ] || { echo "gh: HTTP 502" >&2; exit 1; }
    cat "$ASSETS"
    ;;
  "release upload "*) [ "${GH_FAILS:-}" != upload ] || { echo "gh: HTTP 500" >&2; exit 1; } ;;
  *) echo "unexpected gh $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$WORK/bin/cargo" "$WORK/bin/gh" "$WORK/bin/rustc"
export PATH="$WORK/bin:$PATH" CALLS="$WORK/calls" ASSETS="$WORK/assets" FOUNDATION="$WORK/foundation"
: > "$CALLS"
: > "$ASSETS"
cd "$WORK/product"

# --- generate ----------------------------------------------------------------
bash "$SCRIPT" generate edamame_x 1.2.3 x86_64-unknown-linux-gnu --target x86_64-unknown-linux-gnu --with a=1 >/dev/null
N=target/notices/release/third-party-notices-edamame_x-1.2.3-x86_64-unknown-linux-gnu.txt
S=target/notices/release/sbom-edamame_x-1.2.3-x86_64-unknown-linux-gnu.cdx.json
holds "the notices are written for the package" test -s target/notices/third-party-notices.txt
holds "the SBOM is written for the package" test -s target/notices/sbom.cdx.json
holds "the notices have their release name" cmp target/notices/third-party-notices.txt "$N"
holds "the SBOM has its release name" cmp target/notices/sbom.cdx.json "$S"
holds "the options reach the generator" grep -qF -- "--target x86_64-unknown-linux-gnu --with a=1" "$N"
holds "the product and version reach the generator" grep -qF -- "generate --product edamame_x --version 1.2.3 --crate ." "$N"
holds "the lock file is not changed" grep -qF -- "cargo metadata --format-version 1 --locked --filter-platform x-host" "$CALLS"

bash "$SCRIPT" generate edamame_x 1.2.4 linux >/dev/null
holds "a second run leaves only its own files" test "$(find target/notices/release -type f | wc -l | tr -d ' ')" = 2

mkdir -p ../app
(cd ../app && NOTICES_DIR=notices NOTICES_CRATE=../product bash "$SCRIPT" generate edamame_x 1.2.3 macos >/dev/null)
holds "another directory and another crate" test -s ../app/notices/release/sbom-edamame_x-1.2.3-macos.cdx.json
holds "cargo reads the crate that is built" grep -qF "(in product)" "$CALLS"

: > "$CALLS"
(cd ../app && NOTICES_CRATE='' NOTICES_TOOLS=../product bash "$SCRIPT" generate edamame_x 1.2.3 linux --flutter . >/dev/null)
holds "a build without a crate of ours names none" \
  grep -qF -- "generate --product edamame_x --version 1.2.3 --notices" ../app/target/notices/sbom.cdx.json
holds "its generator comes from the crate named for it" grep -qF "(in product)" "$CALLS"

refused "a failing generator stops the job" "no licence text" bash "$SCRIPT" generate edamame_x 1.2.3 linux --refuse
refused "a failing cargo stops the job" "lock file" env CARGO_FAILS=1 bash "$SCRIPT" generate edamame_x 1.2.3 linux
refused "a build without the foundation stops the job" "no tools/notices/notices.py" \
  env NO_FOUNDATION=1 bash "$SCRIPT" generate edamame_x 1.2.3 linux
refused "an older foundation stops the job" "no tools/notices/notices.py" \
  env FOUNDATION="$WORK/none" bash "$SCRIPT" generate edamame_x 1.2.3 linux
refused "a name that leaves the directory is refused" "cannot be part of a file name" \
  bash "$SCRIPT" generate edamame_x 1.2.3 ../linux
refused "a missing argument is refused" "Usage" bash "$SCRIPT" generate edamame_x 1.2.3

# --- upload ------------------------------------------------------------------
bash "$SCRIPT" generate edamame_x 1.2.3 x86_64-unknown-linux-gnu >/dev/null
uploads() { grep -c '^gh release upload' "$CALLS" || true; }

: > "$CALLS"
bash "$SCRIPT" upload org/x v1.2.3 >/dev/null
holds "both files are uploaded" test "$(uploads)" = 2
holds "nothing is replaced" test "$(grep -c clobber "$CALLS" || true)" = 0

: > "$CALLS"
printf '%s uploaded\n%s uploaded\n' "${N##*/}" "${S##*/}" > "$ASSETS"
bash "$SCRIPT" upload org/x v1.2.3 >/dev/null
holds "a published file is not uploaded again" test "$(uploads)" = 0

: > "$CALLS"
printf 'x-%s uploaded\n%s starter\n' "${N##*/}" "${S##*/}" > "$ASSETS"
bash "$SCRIPT" upload org/x v1.2.3 >/dev/null
holds "another file's name is not this one's" grep -qF "gh release upload v1.2.3 $N --repo org/x" "$CALLS"
holds "an upload that broke off is replaced" grep -qF "gh release upload v1.2.3 $S --repo org/x --clobber" "$CALLS"

: > "$ASSETS"
refused "a failed release lookup stops the job" "403" env GH_FAILS=tag bash "$SCRIPT" upload org/x v1.2.3
refused "a failed listing stops the job" "502" env GH_FAILS=list bash "$SCRIPT" upload org/x v1.2.3
refused "a failed upload stops the job" "500" env GH_FAILS=upload bash "$SCRIPT" upload org/x v1.2.3
rm -rf target
refused "an upload without generated files stops the job" "did 'generate' run" bash "$SCRIPT" upload org/x v1.2.3

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
