
                        ██╗███╗   ██╗ ██████╗██╗██████╗ ███████╗███╗   ██╗████████╗
                        ██║████╗  ██║██╔════╝██║██╔══██╗██╔════╝████╗  ██║╚══██╔══╝
                        ██║██╔██╗ ██║██║     ██║██║  ██║█████╗  ██╔██╗ ██║   ██║
                        ██║██║╚██╗██║██║     ██║██║  ██║██╔══╝  ██║╚██╗██║   ██║
                        ██║██║ ╚████║╚██████╗██║██████╔╝███████╗██║ ╚████║   ██║
                        ╚═╝╚═╝  ╚═══╝ ╚═════╝╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝
      
      ██████╗ ███████╗███████╗██████╗  ██████╗ ███╗   ██╗███████╗███████╗
      ██╔══██╗██╔════╝██╔════╝██╔══██╗██╔═══██╗████╗  ██║██╔════╝██╔════╝
      ██████╔╝█████╗  ███████╗██████╔╝██║   ██║██╔██╗ ██║███████╗█████╗
      ██╔══██╗██╔══╝  ╚════██║██╔═══╝ ██║   ██║██║╚██╗██║╚════██║██╔══╝
      ██║  ██║███████╗███████║██║     ╚██████╔╝██║ ╚████║███████║███████╗
      ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝      ╚═════╝ ╚═╝  ╚═══╝╚══════╝╚══════╝
      
                          ██████╗ ██╗   ██╗███╗   ██╗██████╗  ██████╗  ██████╗ ██╗  ██╗
                          ██╔══██╗██║   ██║████╗  ██║██╔══██╗██╔═══██╗██╔═══██╗██║ ██╔╝
                          ██████╔╝██║   ██║██╔██╗ ██║██████╔╝██║   ██║██║   ██║█████╔╝
                          ██╔══██╗██║   ██║██║╚██╗██║██╔══██╗██║   ██║██║   ██║██╔═██╗
                          ██║  ██║╚██████╔╝██║ ╚████║██████╔╝╚██████╔╝╚██████╔╝██║  ██╗
                          ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚═════╝  ╚═════╝  ╚═════╝ ╚═╝  ╚═╝
      
      ██╗     ██╗██████╗ ██████╗  █████╗ ██████╗ ██╗   ██╗
      ██║     ██║██╔══██╗██╔══██╗██╔══██╗██╔══██╗╚██╗ ██╔╝
      ██║     ██║██████╔╝██████╔╝███████║██████╔╝ ╚████╔╝
      ██║     ██║██╔══██╗██╔══██╗██╔══██║██╔══██╗  ╚██╔╝
      ███████╗██║██████╔╝██║  ██║██║  ██║██║  ██║   ██║
      ╚══════╝╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝

         Built by Dickson Boakye | github.com/Dickson1g1
      NIST SP 800-61 | MITRE ATT&CK | Python | PowerShell

# Incident Response Runbook Library

> Professional SOC incident response procedures with automation scripts,
> mapped to NIST SP 800-61 and MITRE ATT&CK. Built for Tier 1 and Tier 2 analysts.

![NIST](https://img.shields.io/badge/Framework-NIST%20SP%20800--61-blue?style=flat-square)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK%20Mapped-red?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1+-blue?style=flat-square&logo=powershell)

---

## Runbooks included

| # | Incident Type | Severity | MITRE Techniques |
|---|--------------|----------|-----------------|
| 01 | Phishing Email | Medium → Critical | T1566, T1204 |
| 02 | Brute Force / Account Compromise | High | T1110, T1078 |
| 03 | Ransomware / Malware Execution | Critical | T1486, T1059, T1547 |

Each runbook follows the NIST IR lifecycle:
**Prepare → Identify → Contain → Eradicate → Recover → Lessons Learned**

---

## Automation scripts

| Script | Language | Purpose |
|--------|----------|---------|
| `scripts/windows/collect_evidence.ps1` | PowerShell | Collect volatile evidence from Windows host |
| `scripts/windows/isolate_host.ps1` | PowerShell | Network isolation without losing RDP |
| `scripts/windows/user_account_audit.ps1` | PowerShell | Audit user accounts and group memberships |
| `scripts/linux/collect_evidence.sh` | Bash | Collect volatile evidence from Linux host |
| `scripts/linux/isolate_host.sh` | Bash | Block all traffic except management IP |
| `scripts/network/ioc_block.py` | Python | Generate firewall block rules from IOC list |

---

## Project structure

```
ir-runbook/
├── README.md
├── runbooks/
│   ├── 01_phishing_response.md
│   ├── 02_brute_force_account_compromise.md
│   └── 03_ransomware_malware.md
├── scripts/
│   ├── windows/
│   │   ├── collect_evidence.ps1
│   │   ├── isolate_host.ps1
│   │   └── user_account_audit.ps1
│   ├── linux/
│   │   ├── collect_evidence.sh
│   │   └── isolate_host.sh
│   └── network/
│       └── ioc_block.py
├── templates/
│   ├── incident_ticket.md
│   └── post_incident_review.md
└── docs/
    └── severity_matrix.md
```

---

## Author

**Dickson Boakye** — Cybersecurity Analyst | SOC | Incident Response

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue?style=flat-square&logo=linkedin)](https://www.linkedin.com/in/dickson-boakye-7aa14732a/)
[![GitHub](https://img.shields.io/badge/GitHub-Dickson1g1-black?style=flat-square&logo=github)](https://github.com/Dickson1g1)
