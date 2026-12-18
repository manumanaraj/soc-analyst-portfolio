# Detection logic and reproducible verification

**Rule (illustrative):** flag a 4624 success with at least five 4625 failures from the same host, account and source IP in the inclusive five-minute period before that success. Failures must occur strictly before success. The exercise filters Logon Type 10. A real environment may record RDP authentication differently: validate with actual telemetry before deployment.

## Example SIEM queries

- [Investigation KQL](investigation.kql) — inspect the source's authentication timeline.
- [Detection KQL](brute-force-detection.kql) — correlate failures and success in a rolling window.

These are schema-based examples, not live Sentinel queries. In production, use validated data, tune the threshold, check missing fields, normalize account names, deduplicate records, and account for ingestion latency. A rule match is not a confirmed malicious incident.

## Local verification

No external packages or network access are required. From this directory, run:

```sh
python3 detect_brute_force.py
python3 detect_brute_force.py --self-test
```

The script reads the reconstructed case CSV and tests the rule independently of KQL. [Recorded output](test-results.json) shows one candidate alert with five failures and seven passing synthetic test cases. These automated tests were executed during portfolio preparation with assistance; they do not demonstrate a candidate-operated live SIEM.

The benign-user lookalike produces the same alert pattern. An analyst must validate user intent, access authorization, asset criticality and follow-on evidence. Password spraying would require a different pattern across accounts.
