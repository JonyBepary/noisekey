#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[1/4] Installing udev rules + Polkit OS-auth policy (auth_self fingerprint/password)..."
INSTALL_SYS_CMD="cp '$SCRIPT_DIR/99-opensk-ble.rules' /etc/udev/rules.d/99-opensk-ble.rules && \
  cp '$SCRIPT_DIR/org.opensk-ble.companion.policy' /usr/share/polkit-1/actions/org.opensk-ble.companion.policy && \
  udevadm control --reload-rules && \
  udevadm trigger --subsystem-match=misc --attr-match=dev=10:239 && \
  udevadm trigger --subsystem-match=hidraw"

if command -v pkexec >/dev/null 2>&1 && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
  pkexec sh -c "$INSTALL_SYS_CMD"
else
  sudo sh -c "$INSTALL_SYS_CMD"
fi

echo "[2/4] Installing systemd user service (opensk-bled)..."
mkdir -p "$HOME/.config/systemd/user"
sed "s|ExecStart=.*|ExecStart=$REPO_DIR/target/release/opensk-bled --idle-release-secs 20|" \
  "$SCRIPT_DIR/opensk-ble-bridge.service" \
  > "$HOME/.config/systemd/user/opensk-ble-bridge.service"
systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS || true
systemctl --user daemon-reload

echo "[3/4] Installing desktop launcher (opensk-ble-hub.desktop)..."
mkdir -p "$HOME/.local/share/applications"
install -Dm644 "$REPO_DIR/crates/companion-gui/assets/noise-key-logo.png" \
  "$HOME/.local/share/icons/hicolor/256x256/apps/opensk-ble-hub.png"
sed "s|Exec=.*|Exec=$REPO_DIR/target/release-desktop/opensk-ble-hub|" \
  "$SCRIPT_DIR/opensk-ble-hub.desktop" \
  > "$HOME/.local/share/applications/opensk-ble-hub.desktop"

echo "[4/4] Enabling and restarting opensk-ble-bridge.service..."
systemctl --user enable opensk-ble-bridge.service
systemctl --user restart opensk-ble-bridge.service
systemctl --user status --no-pager opensk-ble-bridge.service || true

echo ""
echo "Done! Launch GUI with: $REPO_DIR/target/release-desktop/opensk-ble-hub"
echo "Check daemon status with: companion-bridge status"
