#!/usr/bin/env bash
# Prints the first Python 3 interpreter that runs (python3, then python: on
# a Windows runner `python3` can be the Store's alias, which does not run).
# Prints nothing and exits 1 when there is none. Sourced or run by
# dump_logs.sh and sanitize_logs.sh.
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 \
    && "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
    command -v "$candidate"
    exit 0
  fi
done
exit 1
