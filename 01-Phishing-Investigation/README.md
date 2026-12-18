# PHISH-001 | Phishing & Microsoft 365 Account Compromise

**Guided simulated case study | High severity | True-positive phishing | Open / escalate to L2**

[Incident report (PDF)](incident-report.pdf) · [Evidence](evidence/) · [IOC register](ioc-analysis.csv) · [Lessons learned](lessons-learned.md)

## Executive summary
A simulated Microsoft 365 credential phishing email prompted a user to submit a password. Subsequent authentication and audit events indicate suspected unauthorized account access and possible information exposure. Classify the phishing incident as a true positive and assign High severity under an illustrative severity model. Escalate to SOC L2; keep the incident open pending validation and containment.

## Email and indicator analysis
The sender micros0ft-security.example substitutes zero for the letter o. The destination office365-verify.example is a lookalike domain. The message uses urgency and threatens suspension. Scenario-provided SPF, DKIM and DMARC results are Fail; the fictional URL reputation result is 12/95 detections. A valid TLS certificate does not establish trust. These are supplied exercise facts, not independently measured results.

## Authentication analysis
Two normal sign-ins from Bengaluru precede two failed and two successful sign-ins from a different IP with a simulated Russia location. The successful sign-ins at 09:15 and 09:22 are seven minutes apart, suggesting potential impossible travel for the same account. Validate VPN, proxy, device, MFA and session context. Two failures alone do not establish brute force; credential misuse is more consistent with the phishing context.

## Evidence and timeline

| Exercise time | Observed event | Relevance |
|---|---|---|
| 09:00, 09:15 | Successful sign-ins from Bengaluru | Establish the supplied baseline |
| 09:20–09:21 | Two failed sign-ins from an unusual source | Authentication anomaly |
| 09:22, 09:25 | Successful sign-ins from the same unusual source | Suspected credential misuse; potential impossible travel |
| 09:26 | Mailbox access recorded | Review possible email exposure |
| 09:28 | 15 confidential documents downloaded | Assess possible data exposure |
| 09:30 | External forwarding rule created | Investigate possible unauthorized forwarding |
| 09:35 | Unfamiliar authentication method registered | Investigate possible persistence |

| Evidence | Description |
|---|---|
| [E01: Email sample](evidence/phishing-email.txt) | Reconstructed email and supplied authentication verdicts |
| [E02: Authentication log](evidence/authentication-logs.csv) | Six supplied sign-in events |
| [E03: Audit log](evidence/audit-logs.csv) | Four supplied account activity events |
| [E04: IOC register](ioc-analysis.csv) | Three suspicious scenario indicators |
| [E05: Learning reflection](lessons-learned.md) | Investigation feedback and lessons |

## Post-compromise analysis
Mailbox access, 15 confidential document downloads, an external forwarding rule and an unfamiliar authentication method are supplied scenario events. Correlate account, session, timestamps and source IP before attributing them to an attacker. File downloads indicate possible exposure, not confirmed external exfiltration. No ransomware evidence is present.

## Containment and escalation
Recommend authorized account restriction, password reset, session revocation and review of MFA methods. Preserve evidence; investigate and remove unauthorized forwarding rules and authentication methods after validation. Search for related recipients and sign-ins, quarantine matching messages and block validated indicators under the playbook. Endpoint isolation is conditional on evidence of endpoint compromise. Escalate to L2 with timeline, evidence, severity rationale and open questions. No response actions were executed.

## MITRE ATT&CK mapping
T1566.002 Spearphishing Link: supported by the simulated phishing link. T1078.004 Cloud Accounts: suspected use of compromised cloud credentials. T1114.003 Email Forwarding Rule: potential collection mechanism, subject to validation. Mappings describe scenario behavior, not independently verified detections.

## Limitations and next steps
All logs and indicators are synthetic. Example domains and reserved IPs are not live malicious infrastructure. No raw email headers, real SIEM output, actual tool scans or session identifiers were supplied. Next: independently analyze a public lab dataset, validate correlation and add reproducible query results.
