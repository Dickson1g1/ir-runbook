#!/usr/bin/env bash
# IR - Linux Volatile Evidence Collection
# Usage: sudo bash collect_evidence.sh /tmp/ir-evidence/ INC-001
# Follows NIST SP 800-86 order of volatility

set -euo pipefail
OUTPUT_DIR="${1:-/tmp/ir-evidence}"
INCIDENT_ID="${2:-UNKNOWN}"
HOSTNAME_VAR=$(hostname)
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
EVIDENCE_DIR="${OUTPUT_DIR}/${INCIDENT_ID}_${HOSTNAME_VAR}_${TIMESTAMP}"
LOG_FILE="${EVIDENCE_DIR}/collection_log.txt"
mkdir -p "${EVIDENCE_DIR}"

log() { local msg="[$(date +'%H:%M:%S')] $1"; echo "${msg}"; echo "${msg}" >> "${LOG_FILE}"; }
save() { local f="${EVIDENCE_DIR}/$1"; shift; "$@" > "${f}" 2>&1 && log "Collected: $1" || log "PARTIAL: $1 WARN"; }

log "================================================"
log "IR EVIDENCE COLLECTION STARTED"
log "Incident : ${INCIDENT_ID} | Host: ${HOSTNAME_VAR} | Analyst: $(whoami)"
log "================================================"

# 1. System info
save "01_system_info.txt" bash -c "uname -a; uptime; cat /etc/os-release 2>/dev/null; timedatectl 2>/dev/null || date"

# 2. Network (most volatile)
log "--- Network state ---"
save "02_netstat.txt"       bash -c "ss -antpou 2>/dev/null || netstat -antpu 2>/dev/null"
save "03_established.txt"   bash -c "ss -antp state established 2>/dev/null"
save "04_listening.txt"     bash -c "ss -antpl 2>/dev/null"
save "05_arp.txt"           bash -c "arp -n 2>/dev/null; ip neigh 2>/dev/null"
save "06_routes.txt"        bash -c "route -n 2>/dev/null; ip route 2>/dev/null"
save "07_interfaces.txt"    bash -c "ip addr 2>/dev/null || ifconfig -a 2>/dev/null"
save "08_dns.txt"           bash -c "cat /etc/resolv.conf; cat /etc/hosts"
save "09_firewall.txt"      bash -c "iptables -L -n -v 2>/dev/null || true"

# 3. Processes
log "--- Running processes ---"
save "10_processes.txt"     bash -c "ps auxf 2>/dev/null"
save "11_process_tree.txt"  bash -c "pstree -p 2>/dev/null || ps -ejH 2>/dev/null"
save "12_open_files.txt"    bash -c "lsof -nPi 2>/dev/null | head -500"

# 4. Users
log "--- User sessions ---"
save "13_users.txt"         bash -c "who; echo; last | head -50; echo; lastb 2>/dev/null | head -30 || echo 'lastb not available'"

# 5. Persistence
log "--- Persistence/autoruns ---"
save "14_crontabs.txt"      bash -c "crontab -l 2>/dev/null; ls -la /etc/cron* 2>/dev/null; for u in \$(cut -d: -f1 /etc/passwd); do crontab -u \"\$u\" -l 2>/dev/null && echo \"-- \$u --\"; done"
save "15_services.txt"      bash -c "systemctl list-units --type=service --all 2>/dev/null | head -200"
save "16_startup.txt"       bash -c "cat /etc/rc.local 2>/dev/null; ls /etc/init.d/ 2>/dev/null; cat /root/.bashrc 2>/dev/null"

# 6. User accounts
log "--- User accounts ---"
save "17_accounts.txt"      bash -c "cat /etc/passwd; echo; grep -v '/nologin\|/false' /etc/passwd; echo; cat /etc/sudoers 2>/dev/null; find /home /root -name 'authorized_keys' -exec cat {} \; 2>/dev/null"

# 7. Recent files
log "--- Recent file activity ---"
save "18_recent_files.txt"  bash -c "find / -xdev -type f -newer /proc/1 -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null | head -300"
save "19_suid_files.txt"    bash -c "find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null"
save "20_tmp_files.txt"     bash -c "ls -laR /tmp /var/tmp 2>/dev/null | head -300; find /tmp /var/tmp -type f -executable 2>/dev/null"

# 8. Bash history
log "--- Bash history ---"
save "21_bash_history.txt"  bash -c "cat /root/.bash_history 2>/dev/null; for f in /home/*/.bash_history; do echo \"--- \$f ---\"; cat \"\$f\" 2>/dev/null; done"

# 9. Logs
log "--- System logs ---"
save "22_auth_log.txt"      bash -c "cat /var/log/auth.log 2>/dev/null || journalctl -u sshd 2>/dev/null | tail -1000"
save "23_syslog.txt"        bash -c "tail -2000 /var/log/syslog 2>/dev/null || journalctl --since '24 hours ago' 2>/dev/null | tail -2000"

# Hash manifest
log "--- Generating hash manifest ---"
HASH_FILE="${EVIDENCE_DIR}/00_hashes.txt"
{ echo "IR Hash Manifest | Incident: ${INCIDENT_ID} | $(date -u)"; echo; } > "${HASH_FILE}"
find "${EVIDENCE_DIR}" -type f -not -name "00_hashes.txt" | sort | while read -r f; do
    sha256sum "${f}" | sed "s|${EVIDENCE_DIR}/||"
done >> "${HASH_FILE}"

log "================================================"
log "COLLECTION COMPLETE: ${EVIDENCE_DIR}"
log "Files: $(find "${EVIDENCE_DIR}" -type f | wc -l)"
log "NEXT: Run isolate_host.sh"
log "================================================"
