# BRUTE-001 | Windows RDP Authentication Investigation

**Guided simulation · High severity · True-positive suspicious access · Open / escalate to SOC L2**

[Incident report (PDF)](incident-report.pdf) · [Windows security events](evidence/windows-security-events.csv) · [Context validation](evidence/context-validation.csv) · [Detection & test results](detection/README.md) · [Learning reflection](lessons-learned.md)

## Executive summary

A Windows security-monitoring alert identified five unsuccessful remote interactive logons followed by a successful logon to a business-critical application server. The same source IP, account and host occur throughout the suspicious sequence. The account owner denies the login, and the exercise supplies no authorized VPN session for the activity. A sensitive-privilege event follows the successful login in the same illustrative session.

Treat the alert as a true positive for suspected unauthorized privileged access and assign High severity in the exercise. A specific password-guessing method and the full compromise scope are not independently proven. Keep the case open for SOC L2 investigation and authorized containment.

## Incident scope

| Field | Value |
|---|---|
| Case ID | BRUTE-001 |
| Target | LAB-WIN-01 (synthetic business-critical application server) |
| Account | admin.user (illustrative privileged administrator) |
| Suspicious source | 203.0.113.77 (reserved documentation IP) |
| Baseline source | 192.168.1.20 (scenario internal IP) |
| Logon type | 10 (remote interactive) |
| Severity | High (illustrative SOC severity model) |
| Status | Open; escalate to SOC L2 |

## Authentication timeline

| Exercise time | Event | Finding |
|---|---|---|
| 21:00 | 4624 | Supplied earlier successful sign-in from the baseline source |
| 22:10–22:14 | 4625 × 5 | Five failed attempts from the unusual source against the same account and host |
| 22:15 | 4624 | Successful logon from the unusual source, five minutes after the first failure |
| 22:15:01 | 4672 | Sensitive privileges assigned to illustrative logon ID 0xB001; event time and ID reconstructed for correlation |

Event 4624 represents a successful Windows logon; 4625 represents a failed attempt. Logon Type 10 means RemoteInteractive (RDP). Event 4672 indicates a new logon session with sensitive privileges; it may be routine for an administrator and must be assessed with the account, logon ID, host and surrounding evidence.

## Validation and risk

The scenario's account owner denies performing the remote login. The firewall permits a remote desktop connection, and no authorized VPN session is supplied for this activity. The correlated privileged logon and critical host raise urgency. A different IP address alone does not demonstrate malicious activity. A correct password and successful authentication do not establish authorization.

Potential impact includes sensitive application or data access, unauthorized configuration changes, persistence, lateral movement and disruption. These are possibilities, not observed outcomes. No malware execution, data exfiltration or lateral movement is established by the supplied evidence.

## Detection engineering

The [KQL investigation example](detection/investigation.kql) filters relevant Windows authentication events. The [rolling-window KQL example](detection/brute-force-detection.kql) correlates a successful logon with at least five prior failures from the same host, account and source in the preceding five minutes, including the lower boundary.

The [offline detection script](detection/detect_brute_force.py) implements this illustrative rule over the synthetic CSV. A local automated verification produced one alert for the scenario and passed seven test cases, including a legitimate-user lookalike, exact threshold boundary, no subsequent success and mismatched correlation keys. See [the recorded test results](detection/test-results.json). This is a local simulation test, not a live Sentinel run or independently performed candidate lab.

A genuine user who mistypes a password can trigger the rule. It does not prove malicious activity; validate the account owner, source, remote access policy, VPN context and other logs before disposition.

## MITRE ATT&CK mapping

| Technique | Mapping rationale |
|---|---|
| [T1110.001 – Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | Suspected repeated password guessing against one account; specific mechanism unproven |
| [T1078 – Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Suspected unauthorized use of valid credentials following failed attempts |
| [T1021.001 – Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/) | RDP access is present in the scenario; lateral movement is not established |

The third mapping is contextual, not evidence that lateral movement occurred. Password spraying (T1110.003) would instead involve attempts with a common password across multiple accounts; this case only supplies a single targeted account.

## Containment and escalation

1. Preserve Windows, firewall, VPN and relevant identity/EDR records, including time, account, host, source and Logon ID.
2. Escalate to SOC L2 urgently with evidence, severity rationale and outstanding questions.
3. Recommend authorized account restriction, credential reset, and termination of the suspicious remote session.
4. Review other login sources, RDP activity and subsequent processes or account changes; identify any additional affected assets.
5. Review network restrictions and recommend selective isolation or other authorized containment if further evidence warrants it; coordinate with system owners to avoid unnecessary disruption.
6. Document decisions, actions and shift handover. Do not alter source logs.

## Evidence limitations

All evidence is synthetic. No actual Windows event export, SIEM integration, external IP scan, real firewall/VPN data, production response or endpoint remediation occurred. The reserved IP must not be treated as a real malicious infrastructure indicator. The candidate participated in guided triage and response reasoning; the accompanying script and tests are reproducible documentation prepared with assistance.

### References

- [Microsoft: Audit logon events](https://learn.microsoft.com/windows/security/threat-protection/auditing/basic-audit-logon-events)
- [Microsoft: Event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft: Event 4672](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672)
- [Microsoft: SecurityEvent table schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
