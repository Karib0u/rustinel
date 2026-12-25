#!/usr/bin/env bash
set -euo pipefail

workspace="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${1:-}" == "--version" ]]; then
  exec "$workspace/target/release/rustinel" --version
fi

# The atomic harness starts this wrapper in its prepared engine directory.
# Install its configuration and run the engine through the generated unit.
cleanup() {
  systemctl stop rustinel.service || true
  /opt/rustinel/rustinel service uninstall || true
}
trap cleanup EXIT
trap 'exit 0' TERM INT

install -D -m 755 "$workspace/target/release/rustinel" /opt/rustinel/rustinel
install -d -m 755 /etc/rustinel
sed -E \
  -e 's# = "([^"]+/[^"]+)"# = "/opt/rustinel/\1"#' \
  -e 's#directory = "logs"#directory = "/opt/rustinel/logs"#' \
  config.toml > /etc/rustinel/config.toml
chmod 600 /etc/rustinel/config.toml

/opt/rustinel/rustinel service install
if ! systemctl start rustinel.service; then
  journalctl -u rustinel.service --no-pager -n 80
  exit 1
fi
sleep 3
if grep -E 'Failed to load (Sigma|YARA|IOC)' /opt/rustinel/logs/rustinel.log*; then
  exit 1
fi
restarts=0
max_clean_restarts=3
while true; do
  if systemctl is-active --quiet rustinel.service; then
    sleep 0.5
    continue
  fi
  result="$(systemctl show -p Result --value rustinel.service || true)"
  # The tamper atomic test invokes `systemctl stop rustinel.service`, which
  # stops the managed unit cleanly (`Result=success`). Bring it back so the
  # remaining atomic tests keep running against a live sensor.
  if [[ "$result" == "success" && "$restarts" -lt "$max_clean_restarts" ]]; then
    restarts=$((restarts + 1))
    systemctl start rustinel.service
    continue
  fi
  journalctl -u rustinel.service --no-pager -n 80
  exit 1
done
