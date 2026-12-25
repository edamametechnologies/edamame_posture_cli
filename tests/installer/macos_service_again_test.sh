#!/bin/bash
# Installs the macOS service three times in a row, then removes it. Each
# installation must leave a new, running service: launchd still removes the
# old one when `launchctl bootout` returns, and a start in that time fails.
#   sudo bash macos_service_again_test.sh <edamame_posture>
# The program must lie where only root can write. For a machine without the
# service and without another running edamame_posture.
set -u
BIN="${1:?the path of edamame_posture}"
TARGET=system/com.edamametechnologies.edamame-posture
FAILS=0

fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
known() { /bin/launchctl print "$TARGET" >/dev/null 2>&1; }
running_pid() {
    /bin/launchctl print "$TARGET" 2>/dev/null |
        awk '/^\tstate = running/ { up = 1 } /^\tpid = / { pid = $3 } END { if (up) print pid }'
}

[ "$(uname -s)" = Darwin ] || { echo "macOS only"; exit 3; }
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 3; }
if known; then echo "the service is installed on this machine"; exit 3; fi
if pgrep -x edamame_posture >/dev/null; then echo "edamame_posture is running"; exit 3; fi

DIR="$(mktemp -d)"
CONF="$DIR/edamame_posture.conf"
trap '"$BIN" uninstall-service --conf "$CONF" --purge >/dev/null 2>&1; rm -rf "$DIR"' EXIT

old=
for n in 1 2 3; do
    SECONDS=0
    "$BIN" install-service --conf "$CONF" || fail "installation $n: install-service ended with $?"
    took=$SECONDS
    sleep 5
    pid="$(running_pid)"
    if [ -z "$pid" ]; then
        fail "installation $n: the service does not run"
    elif [ "$pid" = "$old" ]; then
        fail "installation $n: still the program of the installation before ($pid)"
    else
        echo "ok:   installation $n: running as $pid, after $took s"
    fi
    old="$pid"
done

"$BIN" uninstall-service --conf "$CONF" --purge || fail "uninstall-service ended with $?"
if known; then fail "launchd still knows the service"; else echo "ok:   removed"; fi
if pgrep -x edamame_posture >/dev/null; then fail "the program still runs"; else echo "ok:   the program ended"; fi

echo "$FAILS failure(s)"
[ "$FAILS" -eq 0 ]
