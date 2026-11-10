#!/usr/bin/env bash
# Install BlackBox as a boot-time service (needs root). Usage: sudo scripts/install.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")/.." && pwd)"
command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || { echo "Python >= 3.10 required" >&2; exit 1; }

install -d -m 0755 /opt/blackbox
rm -rf /opt/blackbox/src && cp -r "$HERE/src" /opt/blackbox/src
cp "$HERE/README.md" /opt/blackbox/ 2>/dev/null || true
find /opt/blackbox/src -name __pycache__ -prune -exec rm -rf {} +
[ -f /etc/blackbox.toml ] || install -m 0640 "$HERE/blackbox.toml.example" /etc/blackbox.toml
# the service must write to the system data dir
sed -i 's|^data_dir .*|data_dir        = "/var/lib/blackbox"|' /etc/blackbox.toml
install -d -m 0700 /var/lib/blackbox

cat > /usr/local/bin/blackbox <<'WRAP'
#!/bin/sh
PYTHONPATH=/opt/blackbox/src exec python3 -m blackbox "$@"
WRAP
chmod 0755 /usr/local/bin/blackbox

install -m 0644 "$HERE/packaging/blackbox.service" /etc/systemd/system/blackbox.service
systemctl daemon-reload
systemctl enable --now blackbox.service
sleep 2
systemctl --no-pager --lines=5 status blackbox.service || true
cat <<MSG

BlackBox installed. Recording starts at every boot.
  sudo blackbox doctor        what this machine supports
  sudo blackbox snapshot      capture an incident right now
  sudo blackbox list          saved incidents
  sudo blackbox report latest
  sudo systemctl status|stop|start blackbox
MSG
