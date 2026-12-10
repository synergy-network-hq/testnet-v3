#!/bin/sh
set -eu
echo "Legacy single-binary upgrade is retired; use the authenticated platform master lifecycle" >&2
exit 1
release_dir=${1:?release directory required}
# This historical single-binary installer is not the platform native lifecycle.
[ ! -e "$release_dir/package.json" ] || {
    echo "platform packages require the authenticated platform native lifecycle" >&2
    exit 1
}
"$(dirname "$0")/verify-release.sh" "$release_dir"
systemctl stop synergy-node.service
install -m 0755 "$release_dir/synergy-node" /usr/local/bin/synergy-node
systemctl start synergy-node.service
