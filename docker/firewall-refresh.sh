#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════════════
# Telclaude Firewall DNS Refresh Daemon
#
# Periodically re-resolves whitelisted domains and updates iptables rules.
# This handles the case where CDN/cloud providers change IP addresses during
# container lifetime. The first refresh runs a few seconds after the start. While a
# name does not resolve, it tries again with growing pauses (at most 5 minutes) and
# gives up after 30 tries until the next regular refresh.
#
# Usage:
#   ./firewall-refresh.sh &
#
# Environment variables:
#   FIREWALL_REFRESH_INTERVAL - Refresh interval in seconds (default: 3600 = 1 hour)
#   TELCLAUDE_FIREWALL - Must be "1" for daemon to run
# ═══════════════════════════════════════════════════════════════════════════════

set -e

REFRESH_INTERVAL="${FIREWALL_REFRESH_INTERVAL:-3600}"

echo "[firewall-refresh] daemon started (interval: ${REFRESH_INTERVAL}s)"

tries=0
delay=5
while true; do
    sleep "$delay"

    if [ "${TELCLAUDE_FIREWALL:-0}" != "1" ] || "$(dirname "$0")/init-firewall.sh" --refresh-only 2>&1; then
        tries=0
        delay="$REFRESH_INTERVAL"
    elif [ "$tries" -lt 30 ]; then
        tries=$((tries + 1))
        delay=$((tries < 6 ? 5 << tries : 300))
        echo "[firewall-refresh] WARNING: refresh not complete, next try in ${delay}s"
    else
        delay="$REFRESH_INTERVAL"
        echo "[firewall-refresh] ERROR: refresh not complete, next try in ${delay}s"
    fi
done
