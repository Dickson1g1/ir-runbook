# Incident Ticket — [INC-XXXX]

## Header
| Field | Value |
|-------|-------|
| **Ticket ID** | INC-XXXX |
| **Title** | [Brief description] |
| **Severity** | LOW / MEDIUM / HIGH / CRITICAL |
| **Status** | NEW / IN PROGRESS / CONTAINED / ERADICATED / CLOSED |
| **Type** | Phishing / Brute Force / Ransomware / Malware / Account Compromise |
| **Runbook** | runbooks/0X_name.md |
| **Opened** | YYYY-MM-DD HH:MM UTC |
| **Closed** | YYYY-MM-DD HH:MM UTC |
| **Lead analyst** | [Name] |
| **Escalated to** | [Tier 2 / CISO / Legal / None] |

## Detection
| Field | Value |
|-------|-------|
| **How detected** | Splunk alert / User report / EDR / Email gateway |
| **Alert name** | |
| **Detection time** | YYYY-MM-DD HH:MM UTC |
| **Time to triage** | XX minutes |

## Affected Assets
| Asset | Type | Owner | IP | Impact |
|-------|------|-------|----|--------|
| | Workstation/Server/Account | | | |

## IOCs
| IOC | Type | VirusTotal | Blocked? |
|-----|------|------------|---------|
| | IP/Domain/URL/Hash/Email | Score | Yes/No |

## Timeline
| Time (UTC) | Who | Action |
|------------|-----|--------|
| HH:MM | | Alert received |
| HH:MM | | Triage started |
| HH:MM | | [Fill as you work] |

## User Impact
- **Users affected:** 
- **Clicked link?** Yes / No
- **Opened attachment?** Yes / No
- **Entered credentials?** Yes / No
- **Device:** [Hostname, OS]

## Containment Actions
```
[ ] Blocked sender IP at perimeter firewall
[ ] Blocked malicious domain at DNS/proxy
[ ] Quarantined email from all inboxes
[ ] Disabled compromised user account
[ ] Isolated affected host
[ ] Revoked active sessions
[ ] Forced password reset
[ ] Notified IT admin
[ ] Notified user manager
[ ] Notified CISO
[ ] Notified Legal/Compliance
```

## Evidence Collected
| File | Description | SHA-256 |
|------|-------------|---------|
| | | |

## Root Cause
```
[Fill after investigation]
```

## MITRE ATT&CK
| Technique | ID |
|-----------|----|
| | |

## Stakeholder Notifications
| Stakeholder | Notified | Method | Time |
|-------------|----------|--------|------|
| User manager | Yes/No | | |
| IT Director | Yes/No | | |
| CISO | Yes/No | | |
| Legal | Yes/No | | |

## Lessons Learned
1. What detection worked?
2. What was slow or missed?
3. What control would have prevented this?

**Action items:**
| Action | Owner | Due date |
|--------|-------|----------|
| | | |
