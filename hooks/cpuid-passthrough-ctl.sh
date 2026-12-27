#!/usr/bin/env bash
# Manual helper to toggle or inspect BarelyMetal AMD SVM runtime `cpuid_passthrough`.
# Useful before an in-guest Windows Restart ("Start -> Restart") or for A/B testing.
#
# Usage:
#   ./hooks/cpuid-passthrough-ctl.sh status
#   sudo ./hooks/cpuid-passthrough-ctl.sh on
#   sudo ./hooks/cpuid-passthrough-ctl.sh off

set -euo pipefail

SYSFS_PARAM="/sys/module/kvm_amd/parameters/cpuid_passthrough"

if [[ ! -e "$SYSFS_PARAM" ]]; then
    echo "cpuid_passthrough parameter not found ($SYSFS_PARAM)." >&2
    echo "Ensure you are on an AMD host running the BarelyMetal Pass 2 kvm_amd module." >&2
    exit 1
fi

case "${1:-status}" in
    on|1)
        printf '1\n' > "$SYSFS_PARAM"
        echo "cpuid_passthrough = $(cat "$SYSFS_PARAM")"
        ;;
    off|0)
        # Also cancel any pending libvirt hook auto-enable timers.
        for pidfile in /run/barelymetal-cpuid-passthrough-*.pid; do
            [[ -f "$pidfile" ]] || continue
            pid="$(cat "$pidfile" 2>/dev/null || true)"
            rm -f "$pidfile"
            if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
                kill "$pid" 2>/dev/null || true
            fi
        done
        printf '0\n' > "$SYSFS_PARAM"
        echo "cpuid_passthrough = $(cat "$SYSFS_PARAM")"
        ;;
    status)
        echo "cpuid_passthrough = $(cat "$SYSFS_PARAM")"
        ;;
    *)
        echo "Usage: $0 {on|off|status}" >&2
        exit 2
        ;;
esac
