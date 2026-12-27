#!/usr/bin/env bash
set -euo pipefail
/usr/local/bin/aegis-connect down || true
rm -f /usr/share/applications/aegis-connect.desktop
rm -f /usr/local/bin/aegis-connect
echo "AEGIS Connect uninstalled and network state restored."
