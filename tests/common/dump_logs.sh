#!/usr/bin/env bash
# dump_logs.sh DIR...
#
# Prints the EDAMAME rolling log files (`edamame_*.YYYY-MM-DD`) found under
# each DIR to the job log, each through sanitize_logs.py. Without a Python 3
# interpreter a file is named, not printed.
#
# The files are read with sudo where it exists and this is not root (the
# daemon's /var/log/edamame is root's); never on Windows.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
py="$(bash "$here/python3.sh" || true)"
SUDO=""
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) ;;
  *)
    if [ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
      SUDO="sudo -n"
    fi
    ;;
esac
for dir in "$@"; do
  if [ ! -d "$dir" ]; then
    continue
  fi
  echo "--- Dumping $dir ---"
  found=0
  while IFS= read -r -d '' file; do
    found=1
    echo "--- $file ---"
    if [ -n "$py" ]; then
      $SUDO cat "$file" | "$py" "$here/sanitize_logs.py" -
    else
      echo "(no Python 3 interpreter to sanitize it: not printed)"
    fi
  done < <($SUDO find "$dir" -name 'edamame_*.2*-*-*' -type f -print0 2>/dev/null)
  if [ "$found" = 0 ]; then
    echo "No logs found in $dir"
  fi
done
exit 0
