#!/usr/bin/env bash
# The Chocolatey package carries the third-party notices of the binary it
# installs (chocolatey/publish.ps1), offline: chocolatey_notices_tests.ps1
# under pwsh (preinstalled on the GitHub runners; set PWSH elsewhere). The
# same two files are in edamame_posture and edamame_cli.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PWSH="${PWSH:-pwsh}"
if ! command -v "$PWSH" >/dev/null 2>&1; then
  echo "FAIL: pwsh not found (set PWSH): the Chocolatey notices tests did not run" >&2
  exit 1
fi
exec "$PWSH" -NoProfile -File "$HERE/chocolatey_notices_tests.ps1"
