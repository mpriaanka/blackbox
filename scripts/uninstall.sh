#!/usr/bin/env bash
# Remove the BlackBox service. Recordings in /var/lib/blackbox are kept unless --purge is given.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
systemctl disable --now blackbox.service 2>/dev/null || true
rm -f /etc/systemd/system/blackbox.service /usr/local/bin/blackbox
rm -rf /opt/blackbox
systemctl daemon-reload
[ "${1:-}" = "--purge" ] && rm -rf /var/lib/blackbox /etc/blackbox.toml && echo "data purged"
echo "uninstalled"
