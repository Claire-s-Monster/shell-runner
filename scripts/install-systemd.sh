#!/usr/bin/env bash
#
# Install shell-runner as a systemd user service.
#
# This script copies the service unit to ~/.config/systemd/user/ and reloads
# the systemd user daemon. It does NOT enable or start the service — that is
# left to the operator.
#
# Usage:
#   ./scripts/install-systemd.sh
#
# Post-install:
#   systemctl --user enable --now shell-runner
#   journalctl --user -u shell-runner -f

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_FILE="${SCRIPT_DIR}/shell-runner.service"
OVERRIDE_DIR="${SCRIPT_DIR}/shell-runner.service.d"
SYSTEMD_USER_DIR="${HOME}/.config/systemd/user"
TARGET="${SYSTEMD_USER_DIR}/shell-runner.service"
OVERRIDE_TARGET="${SYSTEMD_USER_DIR}/shell-runner.service.d"

if [ ! -f "$SERVICE_FILE" ]; then
    echo "ERROR: Service file not found: $SERVICE_FILE"
    exit 1
fi

if [ ! -d "$OVERRIDE_DIR" ]; then
    echo "ERROR: Override directory not found: $OVERRIDE_DIR"
    exit 1
fi

echo "Installing shell-runner systemd user service..."
mkdir -p "$SYSTEMD_USER_DIR"
cp "$SERVICE_FILE" "$TARGET"
echo "  Copied: $TARGET"

mkdir -p "$OVERRIDE_TARGET"
cp -r "$OVERRIDE_DIR"/* "$OVERRIDE_TARGET"
echo "  Copied: $OVERRIDE_TARGET/*"

echo "Reloading systemd user daemon..."
systemctl --user daemon-reload
echo "  Done."

echo ""
echo "Service installed. Next steps:"
echo ""
echo "  # Enable and start immediately:"
echo "  systemctl --user enable --now shell-runner"
echo ""
echo "  # Or enable at login only (start manually now):"
echo "  systemctl --user enable shell-runner"
echo "  systemctl --user start shell-runner"
echo ""
echo "  # Check status:"
echo "  systemctl --user status shell-runner"
echo ""
echo "  # Follow logs:"
echo "  journalctl --user -u shell-runner -f"
echo ""
echo "  # Web UI (human-only decisions + Revoke page) is a separate unit; install it by hand:"
echo "  pixi install -e ui"
echo "  cp ${SCRIPT_DIR}/shell-runner-ui.service.example ${SYSTEMD_USER_DIR}/shell-runner-ui.service"
echo "  systemctl --user daemon-reload"
echo "  systemctl --user enable --now shell-runner-ui"
