#!/usr/bin/env bash
# sanitize_logs.sh PATH...
#
# sanitize_logs.py over each file or directory, with the first Python 3 that
# runs. Exits non-zero when there is no interpreter or when a file could not
# be read or rewritten (sanitize_logs.py names it in an `::error::`): the
# results must then not be uploaded as they are, and the upload steps of the
# workflows run only after this one succeeded.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ! py="$(bash "$here/python3.sh")"; then
  echo "::error::sanitize_logs: no Python 3 interpreter on this runner; the logs are not sanitized"
  exit 1
fi
exec "$py" "$here/sanitize_logs.py" "$@"
