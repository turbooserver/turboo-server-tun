#!/bin/sh
# Turboo Server Tun installer - https://github.com/turbooserver/turboo-server-tun
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/turbooserver/turboo-server-tun/main/scripts/install.sh | sh
#   sh install.sh [--version 1.0.0] [--prefix /usr/local/bin] [--service]
# Based on the MIT ir_spoof reconstruction: https://t.me/ir_spoof
set -eu

VERSION="1.0.0"
PREFIX="/usr/local/bin"
SERVICE=0
REPO="turbooserver/turboo-server-tun"
SHA256="248ba54d1af8f0de13b8e0c0f9a54bc4d7c33e133068dd8307ca185c1fd55ea7"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --prefix)  PREFIX="$2"; shift 2 ;;
        --service) SERVICE=1; shift ;;
        *) printf 'unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" = "0" ] || { echo "Please run as root (sudo sh install.sh)" >&2; exit 1; }
[ "$(uname -s)" = "Linux" ] || { echo "Linux only." >&2; exit 1; }
case "$(uname -m)" in
    x86_64|amd64) ASSET="turboo-tun-linux-amd64" ;;
    *) echo "No prebuilt binary for $(uname -m); build from source with scripts/build.sh (Go >= 1.26)." >&2; exit 1 ;;
esac

URL="https://github.com/$REPO/releases/download/v$VERSION/$ASSET"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "Downloading Turboo Server Tun v$VERSION ..."
if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$TMP/turboo-tun" "$URL"
elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TMP/turboo-tun" "$URL"
else
    echo "curl or wget is required." >&2; exit 1
fi

if [ "$VERSION" = "1.0.0" ]; then
    GOT=$(sha256sum "$TMP/turboo-tun" | cut -d' ' -f1)
    [ "$GOT" = "$SHA256" ] || { echo "SHA256 mismatch! Expected $SHA256 got $GOT" >&2; exit 1; }
    echo "SHA256 verified."
fi

install -m 0755 "$TMP/turboo-tun" "$PREFIX/turboo-tun"
echo "Installed: $PREFIX/turboo-tun"
"$PREFIX/turboo-tun" -version

if [ "$SERVICE" = "1" ]; then
    command -v systemctl >/dev/null 2>&1 || { echo "systemd not found; skipping service." >&2; exit 0; }
    if [ ! -f /etc/turboo-tun/config.toml ]; then
        mkdir -p /etc/turboo-tun
        cat > /etc/turboo-tun/config.toml <<'EOF'
# Edit this config, then: systemctl enable --now turboo-tun
# Server (entry) example:
[listener]
bind_addr = "0.0.0.0:443"

[transport]
type = "tcpmux"

[security]
token = "CHANGE-ME-long-random-secret-at-least-16-chars"

[ports]
mapping = ["8080=8080"]
EOF
        echo "Sample config written to /etc/turboo-tun/config.toml - EDIT IT before starting."
    fi
    cat > /etc/systemd/system/turboo-tun.service <<EOF
[Unit]
Description=Turboo Server Tun
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$PREFIX/turboo-tun -c /etc/turboo-tun/config.toml
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    echo "Service installed: turboo-tun.service (not started)."
    echo "Next: edit /etc/turboo-tun/config.toml then 'systemctl enable --now turboo-tun'"
else
    echo "Next: turboo-tun -c config.toml  (add --service to install a systemd unit)"
fi