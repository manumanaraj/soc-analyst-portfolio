# Manaraj | SOC Analyst Portfolio

**Security Operations • Alert Triage • Incident Investigation • Threat Intelligence**

MCA graduate (2025), based in Bengaluru, with six months of SOC academy training and practical exercises in security monitoring, log analysis, phishing investigation, and incident reporting. Seeking an entry-level SOC Analyst (L1) opportunity.

## Featured investigations

### PHISH-001 — Phishing & Microsoft 365 Account Compromise

| Classification | Severity | Recommended disposition |
|---|---|---|
| True positive — credential phishing | High | Escalate to SOC L2 |

A guided case study that follows an incident from credential phishing through anomalous authentication and potential account compromise to containment recommendations.

- [**Read the full investigation**](01-Phishing-Investigation/README.md)
- [**View the professional incident report (PDF)**](01-Phishing-Investigation/incident-report.pdf)
- [Authentication logs](01-Phishing-Investigation/evidence/authentication-logs.csv) · [Audit logs](01-Phishing-Investigation/evidence/audit-logs.csv) · [IOC register](01-Phishing-Investigation/ioc-analysis.csv)

### BRUTE-001 — Windows RDP Authentication Investigation

| Classification | Severity | Recommended disposition |
|---|---|---|
| True-positive suspicious access (simulated) | High | Escalate to SOC L2 |

A guided investigation of a privileged Windows account after five failed logons and a subsequent successful remote logon. Includes Windows event correlation, authorized containment recommendations, MITRE ATT&CK mapping, example KQL, and a reproducible offline detection test.

- [**Read the full investigation**](02-Brute-Force-Investigation/README.md)
- [**View the incident report (PDF)**](02-Brute-Force-Investigation/incident-report.pdf)
- [Synthetic Windows events](02-Brute-Force-Investigation/evidence/windows-security-events.csv) · [Detection logic and tests](02-Brute-Force-Investigation/detection/README.md) · [Test results](02-Brute-Force-Investigation/detection/test-results.json)

### EDR-003 — Endpoint Malware Alert Investigation

| Classification | Severity | Recommended disposition |
|---|---|---|
| Likely true positive — suspicious execution (simulated) | High | Escalate to SOC L2 |

A guided investigation of suspicious Office-to-PowerShell execution on a fictional finance workstation, with artifact and behavioral indicator analysis, Defender XDR hunting examples, MITRE ATT&CK mapping, incident response recommendations and a reproducible offline detection test (one candidate alert; nine checks passed).

- [**Read the full investigation**](03-EDR-Malware-Investigation/README.md)
- [**View the incident report (PDF)**](03-EDR-Malware-Investigation/incident-report.pdf)
- [Synthetic endpoint events](03-EDR-Malware-Investigation/evidence/endpoint-events.csv) · [Indicator register](03-EDR-Malware-Investigation/evidence/indicator-register.csv) · [Hunting examples](03-EDR-Malware-Investigation/hunting/README.md) · [L2 handover](03-EDR-Malware-Investigation/l2-handover.md) · [Offline detection and tests](03-EDR-Malware-Investigation/detection/README.md) · [Test results](03-EDR-Malware-Investigation/detection/test-results.json)

## Hands-on SOC academy training

| Competency | Practical activities performed during training |
|---|---|
| **Security monitoring & SIEM** | Microsoft Sentinel alert monitoring; Windows security log and firewall log analysis |
| **Email security** | Email header analysis and phishing email investigation |
| **Threat intelligence** | VirusTotal URL and file analysis, AbuseIPDB IP reputation analysis, URLScan investigation |
| **Threat detection** | Brute-force investigation, EDR alert investigation, IDS/IPS alert analysis |
| **Incident response** | MITRE ATT&CK mapping, incident reporting and escalation |

## Investigation approach

1. **Triage** — review the alert, affected identity and severity.
2. **Investigate** — identify indicators, examine available evidence and correlate events.
3. **Assess** — distinguish observations from hypotheses; evaluate scope and impact.
4. **Respond** — recommend authorized containment, document findings and escalate as appropriate.

## Technical foundation

Microsoft Sentinel, IBM QRadar (course exposure), Splunk fundamentals, KQL/SPL fundamentals, EDR, IDS/IPS, Windows security events, firewall logs, MITRE ATT&CK, IOC analysis, incident response, and networking fundamentals.

## Scope of evidence

The academy skills listed above reflect hands-on training that I personally completed. PHISH-001, BRUTE-001 and EDR-003 are separate guided case studies constructed from synthetic evidence, not production records or actual academy tool exports. They demonstrate investigation reasoning and reporting. BRUTE-001 also includes an assisted, reproducible offline detection test; no live SIEM query or production response was performed. EDR-003 includes assisted, illustrative Defender hunting queries not executed in a live tenant, and an assisted, locally executed Python detection and harmless-file hashing test over synthetic evidence.

