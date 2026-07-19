#!/usr/bin/env bash
# IR - Linux Host Network Isolation
# Blocks ALL traffic via iptables except management IP.
# Usage: sudo bash isolate_host.sh <management-ip> <incident-id>
# Undo:  sudo bash isolate_host.sh --undo

set -euo pipefail
MANAGEMENT_IP="${1:-}"
INCIDENT_ID="${2:-UNKNOWN}"
LOG_FILE="/tmp/ir_isolation_${INCIDENT_ID}.log"

log() { local msg="[$(date +'%H:%M:%S')] $1"; echo "${msg}"; echo "${msg}" >> "${LOG_FILE}"; }

if [[ "${MANAGEMENT_IP}" == "--undo" ]]; then
    log "REMOVING ISOLATION RULES..."
    iptables -F; iptables -X
    iptables -P INPUT ACCEPT; iptables -P OUTPUT ACCEPT; iptables -P FORWARD ACCEPT
    log "All rules flushed. Network access restored."
    log "Verify with security lead before reconnecting to production network."
    exit 0
fi

[[ -z "${MANAGEMENT_IP}" ]] && { echo "Usage: sudo bash isolate_host.sh <mgmt-ip> <incident-id>"; exit 1; }
[[ $EUID -ne 0 ]] && { echo "ERROR: Run as root (sudo)"; exit 1; }

log "================================================"
log "HOST ISOLATION INITIATED"
log "Incident      : ${INCIDENT_ID}"
log "Management IP : ${MANAGEMENT_IP}"
log "Host          : $(hostname)"
log "================================================"
log "ALL TRAFFIC WILL BE BLOCKED EXCEPT ${MANAGEMENT_IP}"
log "Proceeding in 10 seconds - Ctrl+C to abort..."
sleep 10

# Flush existing rules
iptables -F; iptables -X; iptables -Z

# Allow loopback
iptables -A INPUT  -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# Allow established connections (keeps existing sessions)
iptables -A INPUT  -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Management IP - full access
iptables -A INPUT  -s "${MANAGEMENT_IP}" -j ACCEPT
iptables -A OUTPUT -d "${MANAGEMENT_IP}" -j ACCEPT
log "Management exception: ${MANAGEMENT_IP} retains full access"

# Block everything else
iptables -P INPUT   DROP
iptables -P OUTPUT  DROP
iptables -P FORWARD DROP
log "Default policy: DROP for INPUT, OUTPUT, FORWARD"

# Save rules
command -v iptables-save &>/dev/null && \
    iptables-save > /tmp/ir_iptables_${INCIDENT_ID}.rules 2>/dev/null && \
    log "Rules saved to /tmp/ir_iptables_${INCIDENT_ID}.rules"

log "================================================"
log "ISOLATION COMPLETE"
log "$(hostname) is isolated. Only ${MANAGEMENT_IP} has access."
log "TO UNDO: sudo bash isolate_host.sh --undo"
log "DO NOT undo without security lead approval."
log "Log: ${LOG_FILE}"
log "================================================"
