#!/usr/bin/env bash
# Makes the script the Debian and the APK package run on a host to keep the
# signing keys of the EDAMAME package repositories up to date.
#
#   bash .github/scripts/repository_keys_file.sh <output file>
#
# It is the repository block of install.sh, taken as it is between its two
# marker lines, and a call of its two repairs. On a host whose source is one
# an EDAMAME installer wrote, a keyring that is missing or that an earlier
# installer wrote is replaced by the one the block carries, and a key the
# repository is about to change to is added. A keyring or a source of the
# administrator's own is left as it is, and nothing is asked of the package
# manager, which is running at that moment.
#
# When the repositories change their signing key, an installed host learns the
# new one from the package upgrade that comes before the change: see the
# comment in the block.
#
# The file is the same in the edamame_posture and edamame_cli repositories.
set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 <output file>" >&2
    exit 2
fi
root="$(cd "$(dirname "$0")/../.." && pwd)"
installer="$root/install.sh"
start_mark='# >>> EDAMAME package repositories (APT, APK) >>>'
end_mark='# <<< EDAMAME package repositories (APT, APK) <<<'

for mark in "$start_mark" "$end_mark"; do
    if [ "$(grep -c -x -F -e "$mark" "$installer")" != "1" ]; then
        echo "error: $installer does not carry the line '$mark' once" >&2
        exit 1
    fi
done

mkdir -p "$(dirname "$1")"
{
    cat <<'HEAD'
#!/bin/sh
# Keeps the signing keys of the EDAMAME package repositories of this host up
# to date. Run by the package when it is installed and upgraded; made from
# install.sh when the package is built.
SUDO=""
info() { printf '%s\n' "$1"; }
warn() { printf '%s\n' "$1" >&2; }

HEAD
    sed -n "/^$start_mark\$/,/^$end_mark\$/p" "$installer"
    cat <<'TAIL'

repair_edamame_apt_repository || true
repair_edamame_apk_repository || true
exit 0
TAIL
} > "$1"
sh -n "$1"
