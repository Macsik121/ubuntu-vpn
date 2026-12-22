#!/bin/sh
# Boot-time kill-switch hook for runit (/etc/runit/core-services/devinfra-vpn-killswitch.sh).
# Safe whether executed directly or sourced by /etc/runit/1 (never calls 'exit').
if [ -x /usr/local/bin/vpn-ctl ]; then
    /usr/local/bin/vpn-ctl init || echo "[devinfra-vpn-killswitch] ERROR: vpn-ctl init failed; check firewall state before bringing up network." >&2
else
    echo "[devinfra-vpn-killswitch] ERROR: /usr/local/bin/vpn-ctl not executable; kill-switch not armed." >&2
fi
