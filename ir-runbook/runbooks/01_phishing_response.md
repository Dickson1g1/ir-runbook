# Runbook 01 — Phishing Email Response

**Version:** 1.0 | **Severity:** Medium → Critical | **Owner:** SOC Tier 1 / Tier 2

## MITRE ATT&CK Mapping
| Technique | ID |
|-----------|----|
| Phishing | T1566 |
| Spearphishing Link | T1566.002 |
| Spearphishing Attachment | T1566.001 |
| User Execution - Malicious Link | T1204.001 |
| User Execution - Malicious File | T1204.002 |

## NIST Lifecycle
PREPARE → IDENTIFY → CONTAIN → ERADICATE → RECOVER → LESSONS LEARNED

---

## Phase 1 — PREPARE
| Control | Owner | Done |
|---------|-------|------|
| Email gateway anti-phishing filters active | IT/Security | ☐ |
| SPF, DKIM, DMARC published | IT | ☐ |
| MFA on all email accounts | IT | ☐ |
| Phishing training within 90 days | HR/Security | ☐ |
| Phishing report button in Outlook | IT | ☐ |

---

## Phase 2 — IDENTIFY

### Trigger conditions
- User reports suspicious email
- Email gateway quarantine alert
- Splunk phishing IOC alert fires
- User reports clicking link or opening attachment

### Step 2.1 — Triage (target: 15 min)
Header red flags:
```
[ ] From domain != Reply-To domain
[ ] SPF = FAIL or SOFTFAIL
[ ] DKIM = FAIL or NONE
[ ] DMARC = FAIL
[ ] Received chain from unexpected IP/country
[ ] Display name spoofs known brand
[ ] Subject: "urgent","suspended","verify","invoice","act now"
```

Run phishing analyzer:
```bash
python phishing-analyzer/analyze.py <email.eml> --output reports/
```

### Step 2.2 — User impact interview (target: 30 min)
```
1. When did you receive the email?
2. Did you click any links? Which URL?
3. Did you open any attachments? Which filename?
4. Did you enter credentials on any website?
5. Did you notice anything unusual after?
6. Did you forward the email to anyone?
7. What device and network were you on?
```

Search for other recipients:
```spl
index=email_logs sender_domain="<attacker-domain>"
| stats count BY recipient | sort -count
```

### Step 2.3 — Severity Classification
| Criteria | Severity |
|----------|----------|
| Email received, no interaction, IOCs blocked | Low |
| Link clicked, no credentials, no malware | Medium |
| Credentials entered on phishing page | High |
| Attachment opened, malware suspected | Critical |
| Multiple users or executive targeted | Critical |

---

## Phase 3 — CONTAIN

### Step 3.1 — Block at email gateway (target: 15 min)
1. Add sender domain to email gateway blocklist
2. Quarantine all copies in other inboxes
3. Block phishing URL at web proxy / DNS filter
4. Block sending IP at perimeter firewall

```bash
python scripts/network/ioc_block.py \
  --ips "185.220.101.45" \
  --domains "evil-domain.com" \
  --incident INC-001 --output reports/
```

### Step 3.2 — Isolate host (if malware suspected)
> WARNING: DO NOT POWER OFF. Collect evidence first, then isolate.

```powershell
# Windows — run as Administrator
.\scripts\windows\collect_evidence.ps1 -OutputPath "C:\IR\" -IncidentID "INC-001"
.\scripts\windows\isolate_host.ps1 -ManagementIP "10.0.0.100" -IncidentID "INC-001"
```
```bash
# Linux — run as root
sudo bash scripts/linux/collect_evidence.sh /tmp/ir/ INC-001
sudo bash scripts/linux/isolate_host.sh 10.0.0.100 INC-001
```

### Step 3.3 — Lock compromised account
```powershell
.\scripts\windows\user_account_audit.ps1 -Username "jsmith" -IncidentID "INC-001"
```
Also: revoke active sessions, check new MFA devices, check inbox forwarding rules.

---

## Phase 4 — ERADICATE
```
[ ] All email copies quarantined/deleted
[ ] Block rules confirmed active
[ ] Full EDR/AV scan on affected host
[ ] Persistence removed: scheduled tasks, run keys, browser extensions, forwarding rules
```

---

## Phase 5 — RECOVER
1. Confirm malware remediated before restoring access
2. Re-enable account with new password + MFA re-enrollment
3. Monitor account 72 hours with enhanced logging

| Stakeholder | When | Method |
|-------------|------|--------|
| User manager | High/Critical | Email + call |
| IT Director | High/Critical | Email |
| Legal/Compliance | If PII accessed | Email + ticket |
| CISO | Critical | Direct call |

---

## Phase 6 — LESSONS LEARNED
```
1. How did phishing bypass email gateway?
2. Was detection within SLA? (Target: <1 hour from report)
3. Was containment within SLA? (Target: <2 hours)
4. What control would have prevented this?
5. What detection rule should be added?
```

## SLA Targets
| Metric | Target |
|--------|--------|
| Acknowledge report | 15 minutes |
| Triage and classify | 1 hour |
| Contain (block IOCs) | 2 hours |
| Notify stakeholders | 4 hours (Critical) |
| Close ticket | 5 business days |
