"""A local, non-networked demonstration using synthetic Windows security records."""
import argparse
import csv
import json
from datetime import datetime, timedelta
from pathlib import Path

WINDOW = timedelta(minutes=5)
THRESHOLD = 5
DEFAULT_DATA = Path(__file__).resolve().parents[1] / "evidence" / "windows-security-events.csv"

def load_events(path):
    with open(path, newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))

def timestamp(row):
    return datetime.fromisoformat(row["time_simulated_utc"].replace("Z", "+00:00"))

def detect(rows):
    # Only the illustrative RDP pattern is evaluated; contextual case facts are separate.
    eligible = [
        row for row in rows if row["event_id"] in {"4624", "4625"}
        and row["logon_type"] == "10"
        and all(row[k] for k in ("computer", "account", "source_ip"))
    ]
    key = lambda row: (row["computer"], row["account"], row["source_ip"])
    failures = [r for r in eligible if r["event_id"] == "4625"]
    successes = [r for r in eligible if r["event_id"] == "4624"]
    alerts = []
    for success in sorted(successes, key=timestamp):
        t = timestamp(success)
        matched = [r for r in failures if key(r) == key(success)
                   and t - WINDOW <= timestamp(r) < t]
        if len(matched) >= THRESHOLD:
            alerts.append({
                "computer": success["computer"], "account": success["account"],
                "source_ip": success["source_ip"], "failure_count": len(matched),
                "first_failure": min(matched, key=timestamp)["time_simulated_utc"],
                "success_time": success["time_simulated_utc"],
                "success_record_id": success["record_id"],
                "verdict": "pattern detected; validate context"
            })
    return alerts

def self_test(case):
    case_alerts = detect(case)
    results = []
    def check(name, rows, expected):
        actual = len(detect(rows))
        assert actual == expected, (name, actual, expected)
        results.append({"test": name, "expected_alerts": expected, "actual_alerts": actual, "status": "PASS"})
    check("case: five failures + success at exact five-minute boundary", case, 1)
    assert case_alerts[0]["failure_count"] == 5
    check("legitimate-user lookalike: same pattern still alerts", [dict(r, account="genuine.user") for r in case], 1)
    check("no subsequent success", [r for r in case if r["record_id"] != "007"], 0)
    check("only four failures", [r for r in case if r["record_id"] != "002"], 0)
    check("success outside window", [dict(r, time_simulated_utc="2026-12-18T22:15:01Z") if r["record_id"] == "007" else r for r in case], 0)
    check("different source IP on success", [dict(r, source_ip="192.0.2.44") if r["record_id"] == "007" else r for r in case], 0)
    check("different account on success", [dict(r, account="different.user") if r["record_id"] == "007" else r for r in case], 0)
    return {"scope": "synthetic CSV, local Python verification; no live SIEM", "case_alerts": case_alerts, "tests": results,
            "passed": len(results), "total": len(results)}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    events = load_events(args.csv)
    print(json.dumps(self_test(events) if args.self_test else detect(events), indent=2))
