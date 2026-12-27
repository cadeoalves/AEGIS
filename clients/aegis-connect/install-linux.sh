#!/usr/bin/env bash
set -euo pipefail
BIN_SRC="${1:-/usr/local/bin/aegis-connect}"
install -d -m 0750 /var/lib/aegis/connect
install -m 0755 "$BIN_SRC" /usr/local/bin/aegis-connect
cat <<'EOF' > /usr/share/applications/aegis-connect.desktop
[Desktop Entry]
Name=AEGIS Connect
Comment=AEGIS Secure Tunnel (AST) Client
Exec=/usr/local/bin/aegis-connect gui 17880
Terminal=false
Type=Application
Categories=Network;Security;
EOF
echo "AEGIS Connect installed: /usr/local/bin/aegis-connect"
