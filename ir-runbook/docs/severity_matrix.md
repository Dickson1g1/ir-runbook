# Severity Classification Matrix

When in doubt, go higher — it is easier to downgrade than to escalate late.

## Severity Levels
| Level | Response | Escalation | Example |
|-------|----------|------------|---------|
| **CRITICAL** | Immediate 24x7 | SOC Lead → CISO → Executive | Ransomware, confirmed breach, active attacker |
| **HIGH** | Within 1 hour | SOC Lead + IT Director | Confirmed compromise, malware execution, C2 |
| **MEDIUM** | Within 4 hours | SOC Lead awareness | Phishing clicked (no malware), brute force in progress |
| **LOW** | Next business day | Ticket only | Phishing reported (no click), failed scan |

## Decision Tree
```
Active attacker in environment right now?           → CRITICAL
Confirmed data exfiltration or encryption?          → CRITICAL
Confirmed malware execution or C2?                  → HIGH
Confirmed account compromise (attacker logged in)?  → HIGH
User clicked phishing link or opened attachment?
  → No malware detected                             → MEDIUM
  → Malware detected                                → HIGH
Phishing email, no user interaction?
  → IOCs flagged malicious                          → MEDIUM
  → IOCs clean / false positive                     → LOW
Brute force in progress?                            → MEDIUM
  → Successful login found                          → HIGH (upgrade immediately)
```

## Auto-Upgrade Triggers
| Discovery | Upgrade to |
|-----------|-----------|
| Successful login after brute force | HIGH |
| Malware execution confirmed | HIGH → CRITICAL |
| Lateral movement detected | CRITICAL |
| Privileged account compromised | CRITICAL |
| Security log cleared (EventCode 1102) | CRITICAL |
| Data exfiltration confirmed | CRITICAL |
| Multiple systems affected | +1 level |
| Executive / VIP targeted | +1 level |
