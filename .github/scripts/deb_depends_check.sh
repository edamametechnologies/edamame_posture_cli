#!/usr/bin/env bash
# Checks that a .deb asks for the libraries its programs load.
#
# Usage: deb_depends_check.sh <package.deb>...
#
# Cargo.toml names those packages (`depends`), because cargo-deb's own list
# ($auto) comes from the machine that makes the package: it names the packages
# of that machine's Ubuntu release, and for a 32-bit program its 64-bit
# machine's compatibility packages, or nothing. This check keeps the names and
# the version of the C library in step with what was built.
# Needs dpkg-deb and readelf (binutils), which reads every architecture.
# The same file is in edamame_posture and edamame_cli (keep them identical).
set -euo pipefail

[ $# -ge 1 ] || { sed -n '4p' "$0" | sed 's/^# //' >&2; exit 2; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAIL=0
problem() {
  echo "ERROR: $1" >&2
  FAIL=1
}

# The package of a library, by the name that every Debian and Ubuntu release up
# to the 64-bit time_t change has; later ones provide it or add "t64" to it.
package_of() {
  case "$1" in
    libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*|ld-linux*) echo libc6 ;;
    libgcc_s.so.1) echo libgcc-s1 ;;
    libpcap.so.0.8) echo libpcap0.8 ;;
  esac
}

for deb in "$@"; do
  name="$(basename "$deb")"
  tree="$WORK/$name"
  mkdir "$tree"
  dpkg-deb -x "$deb" "$tree"
  depends="$(dpkg-deb -f "$deb" Depends)"
  packages="$(printf '%s\n' "$depends" | sed 's/([^)]*)//g; s/[[:space:]]//g' | tr ',|' '\n')"
  asked="$(printf '%s\n' "$depends" | sed -n 's/.*libc6 (>= \([0-9.]*\)).*/\1/p')"
  programs=0
  for program in "$tree"/usr/bin/*; do
    libraries="$({ readelf -d "$program" 2>/dev/null || true; } | sed -n 's/.*(NEEDED).*\[\(.*\)\].*/\1/p')"
    [ -n "$libraries" ] || continue # a script
    programs=$((programs + 1))
    for library in $libraries; do
      package="$(package_of "$library")"
      if [ -z "$package" ]; then
        problem "$name: $(basename "$program") loads $library: add its package to \`depends\` of Cargo.toml, and to $(basename "$0")"
      elif ! printf '%s\n' "$packages" | grep -qx "$package"; then
        problem "$name: $(basename "$program") loads $library and the package does not depend on $package: $depends"
      fi
    done
    needed="$(readelf -V "$program" | sed -n 's/.*Name: GLIBC_\([0-9][0-9.]*\).*/\1/p' | sort -V | tail -n 1)"
    if [ "$(printf '%s\n%s\n' "$needed" "${asked:-0}" | sort -V | tail -n 1)" != "${asked:-0}" ]; then
      problem "$name: $(basename "$program") needs version $needed of the C library and the package asks for ${asked:-none}"
    fi
  done
  [ "$programs" -gt 0 ] || problem "$name has no program in /usr/bin"
  [ "$FAIL" -ne 0 ] || echo "$name: $depends"
done
exit "$FAIL"
