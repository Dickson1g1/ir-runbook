# Runbook 02 — Brute Force / Account Compromise Response

**Version:** 1.0 | **Severity:** High → Critical | **Owner:** SOC Tier 1 / Tier 2

## MITRE ATT&CK Mapping
| Technique | ID |
|-----------|----|
| Brute Force | T1110 |
| Password Spraying | T1110.003 |
| Credential Stuffing | T1110.004 |
| Valid Accounts | T1078 |
| Account Manipulation | T1098 |
| Log Clearing | T1562.002 |

## NIST Lifecycle
PREPARE → IDENTIFY → CONTAIN → ERADICATE → RECOVER → LESSONS LEARNED

---

## Phase 1 — PREPARE
| Control | Owner | Done |
|---------|-------|------|
| Account lockout policy (5 failures / 30 min) | IT | ☐ |
| MFA on all privileged accounts | IT/Security | ☐ |
| Splunk brute force alert (Rule 01) active | SOC | ☐ |
| Splunk off-hours login alert (Rule 03) active | SOC | ☐ |
| External RDP/SSH restricted to VPN only | IT | ☐ |

---

## Phase 2 — IDENTIFY

### Trigger conditions
- Splunk brute force alert fires (5+ failures in 10 min)
- Account lockout alert fires
- User reports being unable to log in
- Off-hours admin login alert fires

### Step 2.1 — Confirm the attack (target: 15 min)
```spl
-- Scope the attack
index=windows_events EventCode=4625 src_ip="<attacker-ip>"
| stats count AS failures, values(user) AS targets, min(_time) AS start, max(_time) AS end
| eval duration_min = round((end-start)/60,1)

-- Did any login succeed?
index=windows_events (EventCode=4625 OR EventCode=4624) src_ip="<attacker-ip>"
| eval outcome=if(EventCode="4624","SUCCESS","FAIL")
| stats count BY outcome, user
```

Brute force vs Password spray:
| Pattern | Signal | Risk |
|---------|--------|------|
| Many failures on ONE account | Brute force | Single account compromise |
| Few failures across MANY accounts | Password spray | Widespread compromise |
| Failures then SUCCESS | Confirmed compromise | CRITICAL — act immediately |

### Step 2.2 — Check post-compromise activity (if login succeeded)
```spl
index=windows_events user="<compromised-user>" earliest=<time-of-success>
| eval event_name=case(
    EventCode="4728" OR EventCode="4732","Group membership change",
    EventCode="4720","New user created",
    EventCode="1102","Log cleared - CRITICAL",
    EventCode="4624","Logon",
    true(),"EventCode=".EventCode)
| table _time, event_name, ComputerName | sort _time
```

Red flags indicating active attacker:
```
[ ] New user account created
[ ] User added to Administrators or Domain Admins
[ ] Security log cleared (EventCode 1102) — CRITICAL
[ ] RDP to internal hosts (lateral movement)
[ ] Scheduled task created
```

### Step 2.3 — Scope: password spray check
```spl
index=windows_events EventCode=4625 earliest=-24h
| stats count AS failures, dc(src_ip) AS source_ips BY user
| where failures >= 3 | sort -failures
```

---

## Phase 3 — CONTAIN

### Step 3.1 — Lock compromised account (IMMEDIATE)
```powershell
Disable-ADAccount -Identity "jsmith"
# Revoke M365 sessions:
Revoke-AzureADUserAllRefreshToken -ObjectId (Get-AzureADUser -ObjectId "jsmith@company.com").ObjectId
```

### Step 3.2 — Block attacker IP
```bash
python scripts/network/ioc_block.py \
  --ips "185.220.101.45,194.165.16.72" \
  --incident INC-002 --output reports/
```

### Step 3.3 — Collect evidence
```powershell
.\scripts\windows\collect_evidence.ps1 -OutputPath "C:\IR\INC-002\" -IncidentID "INC-002"
```

### Step 3.4 — Isolate if lateral movement suspected
```powershell
.\scripts\windows\isolate_host.ps1 -ManagementIP "10.0.0.100" -IncidentID "INC-002"
```

---

## Phase 4 — ERADICATE

### Step 4.1 — Audit all account changes
```powershell
.\scripts\windows\user_account_audit.ps1 -Username "jsmith" -IncidentID "INC-002"
```

Remove attacker persistence:
```
[ ] New accounts created
[ ] Group membership changes reversed
[ ] Scheduled tasks removed
[ ] New services removed
[ ] Registry persistence keys removed
[ ] New OAuth app authorizations revoked
[ ] New MFA devices removed
[ ] Inbox forwarding rules removed
```

### Step 4.2 — Check for credential dumping
```spl
index=windows_events EventCode=4656 ObjectName="*lsass*"
| table _time, user, ProcessName, ComputerName
```
If LSASS was accessed — assume ALL credentials on that host are compromised.
Force password reset for every user who logged in to that machine in the last 90 days.

### Step 4.3 — Rotate ALL credentials
```
[ ] Windows domain password reset
[ ] M365 / Azure AD password reset
[ ] MFA re-enrollment
[ ] Service accounts sharing the password
[ ] API keys and tokens
[ ] SSH keys
```

---

## Phase 5 — RECOVER
Re-enable account only after:
- All attacker persistence confirmed removed
- Password reset + MFA re-enrolled
- Manager approval received

72-hour enhanced monitoring:
```spl
index=windows_events user="jsmith" earliest=-72h
| stats count BY EventCode, ComputerName | sort -count
```

---

## Phase 6 — LESSONS LEARNED
```
1. Was MFA enabled on the compromised account?
2. Was account lockout policy correctly configured?
3. How long was attacker in environment before detection?
4. Was the attacking IP from a known threat feed?
5. Was password spraying used to bypass lockout?
```

## SLA Targets
| Metric | Target |
|--------|--------|
| Detect brute force | 10 min (Splunk alert) |
| Confirm compromise | 30 minutes |
| Lock account | 15 min from confirmation |
| Block attacker IP | 30 minutes |
| Notify stakeholders | 1 hour (Critical) |
