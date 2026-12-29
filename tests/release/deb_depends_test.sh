#!/usr/bin/env bash
# deb_depends_check.sh, with stand-ins for dpkg-deb and readelf: what a .deb
# asks for must cover what its programs load.
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")/../.." && pwd)/.github/scripts/deb_depends_check.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PASS=0
FAIL=0
mkdir "$WORK/bin"

# A .deb is a text file, its Depends line; it holds one program and one script.
cat > "$WORK/bin/dpkg-deb" <<'S'
#!/bin/sh
case "$1" in
  -f) cat "$2" ;;
  -x) mkdir -p "$3/usr/bin" && echo program > "$3/usr/bin/tool" && echo script > "$3/usr/bin/tool.sh" ;;
esac
S
cat > "$WORK/bin/readelf" <<'S'
#!/bin/sh
grep -q program "$2" || exit 1
case "$1" in
  -d) for one in $LIBRARIES; do echo " 0x0000000000000001 (NEEDED)             Shared library: [$one]"; done ;;
  -V) printf '  0x0010:   Name: GLIBC_2.4  Flags: none\n  0x0020:   Name: GLIBC_2.30  Flags: none\n  0x0030:   Name: GLIBC_2.9  Flags: none\n' ;;
esac
S
chmod +x "$WORK/bin/dpkg-deb" "$WORK/bin/readelf"

expect() { # <what> <status> <text in the output> <libraries> <Depends>
  local status=0 out
  printf '%s\n' "$5" > "$WORK/tool_1.0_i386.deb"
  out="$(PATH="$WORK/bin:$PATH" LIBRARIES="$4" bash "$SCRIPT" "$WORK/tool_1.0_i386.deb" 2>&1)" || status=$?
  if [ "$status" -eq "$2" ] && printf '%s\n' "$out" | grep -qF -- "$3"; then
    echo "ok   $1"
    PASS=$((PASS + 1))
  else
    echo "FAIL $1 (status $status): $out"
    FAIL=$((FAIL + 1))
  fi
}

LOADS="libpcap.so.0.8 libgcc_s.so.1 libpthread.so.0 libm.so.6 libdl.so.2 libc.so.6 ld-linux.so.2"
expect "every library has its package" 0 "tool_1.0_i386.deb: libc6" "$LOADS" \
  "libc6 (>= 2.31), libgcc-s1, libpcap0.8 | libpcap0.8t64, systemd"
expect "no dependency at all" 1 "does not depend on libpcap0.8" "$LOADS" "systemd"
expect "the packages of one Ubuntu release only" 1 "does not depend on libpcap0.8" "$LOADS" \
  "libc6 (>= 2.34), libgcc-s1, libpcap0.8t64 (>= 1.5.1), systemd"
expect "the compatibility packages of a 64-bit machine" 1 "does not depend on libc6" "libc.so.6" \
  "lib32gcc-s1 (>= 4.2), libc6-i386 (>= 2.34)"
expect "a C library older than the program needs" 1 "needs version 2.30 of the C library and the package asks for 2.4" \
  "libc.so.6" "libc6 (>= 2.4)"
expect "a C library without a version" 1 "asks for none" "libc.so.6" "libc6"
expect "a library that nobody named" 1 "loads libssl.so.3: add its package" "libc.so.6 libssl.so.3" "libc6 (>= 2.31)"
expect "a package without a program" 1 "has no program" "" "libc6 (>= 2.31)"

# Every package that release_debs.yml makes goes through the check.
# shellcheck disable=SC2016  # the text of the workflow, not our variable
CHECKED='deb_depends_check.sh "target/${MATRIX_TARGET}/debian"'
WORKFLOW="$(dirname "$SCRIPT")/../workflows/release_debs.yml"
if [ "$(grep -c 'cargo deb --no-build' "$WORKFLOW")" -eq 1 ] && grep -qF "$CHECKED" "$WORKFLOW"; then
  echo "ok   release_debs.yml checks the package it makes"
  PASS=$((PASS + 1))
else
  echo "FAIL release_debs.yml does not check the package it makes"
  FAIL=$((FAIL + 1))
fi

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
