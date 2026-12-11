#!/usr/bin/env python3
"""Golden evals: run the audit on the pinned synthetic fixture and compare
every headline number against evals/golden.json. Writes eval_report.json
with sorted keys and no timestamps, so it is byte-stable across runs.
Usage: python3 run_evals.py  (exit 0 = all checks pass)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from workload_grant_audit.audit import audit  # noqa: E402
from workload_grant_audit.sample_data import sample_grants, sample_usage  # noqa: E402


def main() -> int:
    golden = json.loads((ROOT / "evals" / "golden.json").read_text(encoding="utf-8"))
    report = audit(sample_grants(), sample_usage())
    checks = []

    def check(name, actual, expected):
        checks.append({"name": name, "actual": actual, "expected": expected,
                       "passed": actual == expected})

    s = report["summary"]
    check("summary", s, golden["summary"])
    beyond = {f["event_id"]: f["reason"] for f in report["findings"]
              if f["type"] == "used_beyond_grant"}
    check("beyond_grant_reasons", beyond, golden["beyond_grant_reasons"])
    proposed = {d["workload_id"]: d["proposed_scopes"] for d in report["least_privilege_diff"]}
    check("proposed_scopes_by_workload", proposed, golden["proposed_scopes_by_workload"])
    removed = {d["workload_id"]: [r["scope"] for r in d["removed"]]
               for d in report["least_privilege_diff"]}
    check("removed_scopes_by_workload", removed, golden["removed_scopes_by_workload"])
    check("finding_types_present",
          sorted({f["type"] for f in report["findings"]}), golden["finding_types_present"])
    check("deterministic_rerun",
          json.dumps(audit(sample_grants(), sample_usage()), sort_keys=True),
          json.dumps(report, sort_keys=True))

    out = {
        "checks": checks,
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "checks_total": len(checks),
        "fixture": "sample_data: 3 workloads, 5 grants, 13 usage events",
        "passed": all(c["passed"] for c in checks),
        "summary": s,
    }
    (ROOT / "eval_report.json").write_text(
        json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"evals: {out['checks_passed']}/{out['checks_total']} passed")
    for c in checks:
        print(f"  {'PASS' if c['passed'] else 'FAIL'} {c['name']}")
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
