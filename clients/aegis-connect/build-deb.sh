#!/usr/bin/env bash
set -euo pipefail
VER="${1:-0.8.0-rc.5}"
BIN="${2:-/opt/projects/aegis/dist/bin-080-rc5/aegis-connect}"
OUT="${3:-/opt/projects/aegis/dist/aegis-connect_${VER}_amd64.deb}"
WORK=$(mktemp -d)
mkdir -p "$WORK/DEBIAN" "$WORK/usr/local/bin" "$WORK/usr/share/applications" "$WORK/var/lib/aegis/connect"
cat <<EOF > "$WORK/DEBIAN/control"
Package: aegis-connect
Version: ${VER}
Section: net
Priority: optional
Architecture: amd64
Maintainer: InManager <aegis@inmg.com.br>
Depends: wireguard-tools, iproute2, nftables
Description: AEGIS Connect (AST) VPN Client CLI & Loopback GUI
EOF
cp "$BIN" "$WORK/usr/local/bin/aegis-connect"
chmod 755 "$WORK/usr/local/bin/aegis-connect"
cat <<'EOF' > "$WORK/usr/share/applications/aegis-connect.desktop"
[Desktop Entry]
Name=AEGIS Connect
Comment=AEGIS Secure Tunnel (AST) Client
Exec=/usr/local/bin/aegis-connect gui 17880
Terminal=false
Type=Application
Categories=Network;Security;
EOF
dpkg-deb --build "$WORK" "$OUT"
rm -rf "$WORK"
echo "DEB_BUILT: $OUT"
