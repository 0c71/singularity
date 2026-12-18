#!/usr/bin/env bash
set -euo pipefail

REPO="https://github.com/0c71/singularity.git"
INSTALL_DIR="/opt/singularity"
BIN_PATH="/usr/local/bin/singularity"
SERVICE_PATH="/etc/systemd/system/singularity.service"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: curl -fsSL https://raw.githubusercontent.com/0c71/singularity/main/install.sh | sudo bash"
  exit 1
fi

echo "==> Installing singularity into ${INSTALL_DIR}..."

# 1. Install Bun if missing
if ! command -v bun >/dev/null 2>&1; then
  echo "==> Installing Bun..."
  export BUN_INSTALL="/usr/local"
  curl -fsSL https://bun.sh/install | bash
fi
BUN_BIN="$(command -v bun)"

# 2. Clone or update repo
if [[ -d "${INSTALL_DIR}/.git" ]]; then
  echo "==> Updating existing installation..."
  git -C "${INSTALL_DIR}" pull --ff-only
else
  git clone --depth 1 "${REPO}" "${INSTALL_DIR}"
fi

(cd "${INSTALL_DIR}" && "${BUN_BIN}" install --frozen-lockfile --production)

# 3. Install global CLI wrapper
cat > "${BIN_PATH}" <<EOF
#!/usr/bin/env bash
cd "${INSTALL_DIR}" && exec "${BUN_BIN}" run src/cli.ts "\$@"
EOF
chmod +x "${BIN_PATH}"

# 4. Free port 53 if systemd-resolved stub listener is holding it
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  if ss -tulnp 2>/dev/null | grep -q '127\.0\.0\.53:53'; then
    echo "==> Disabling systemd-resolved stub listener on port 53..."
    mkdir -p /etc/systemd/resolved.conf.d
    cat > /etc/systemd/resolved.conf.d/singularity.conf <<'EOF'
[Resolve]
DNSStubListener=no
EOF
    systemctl restart systemd-resolved
  fi
fi

# 5. Create and start systemd service
cat > "${SERVICE_PATH}" <<EOF
[Unit]
Description=Singularity DNS Ad Blocker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
ExecStart=${BUN_BIN} run src/cli.ts start
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now singularity

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo ""
echo "🕳️  singularity is running!"
echo "    Point your router's LAN DNS to: ${LAN_IP:-<this machine's IP>}"
echo "    Logs:   journalctl -u singularity -f"
echo "    Test:   singularity test ads.doubleclick.net"
echo "    Allow:  singularity allow example.com"
