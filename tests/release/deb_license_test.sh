#!/usr/bin/env bash
# The deb states one licence, however it is built: `make linux_publish` and
# release_debs.yml give the notices generator the same licence file and name.
set -euo pipefail

cd "$(dirname "$0")/../.."
FAIL=0

for file in Makefile .github/workflows/release_debs.yml; do
  if grep -qF -- '--deb-license-file debian/license.txt ' "$file" \
    && grep -qF -- '--deb-license-name "Apache-2.0 and LicenseRef-EDAMAME"' "$file" \
    && [ "$(grep -c -- '--deb-license-file ' "$file")" -eq 1 ] \
    && [ "$(grep -c -- '--deb-license-name ' "$file")" -eq 1 ]; then
    echo "ok   $file: the licence of the binary package"
  else
    echo "FAIL $file: --deb-license-file or --deb-license-name differs"
    FAIL=1
  fi
done

if [ -s debian/license.txt ]; then
  echo "ok   debian/license.txt is there"
else
  echo "FAIL debian/license.txt is missing or empty"
  FAIL=1
fi
exit "$FAIL"
