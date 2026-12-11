"""CLI: demo | audit | check. Stdlib only."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import audit
from .models import Grant, UsageEvent
from .sample_data import sample_grants, sample_usage

EXPECTED = {
    "findings_by_type": {"over_broad_grant": 3, "unused_grant": 1, "used_beyond_grant": 3},
    "total_findings": 7, "grants": 5, "usage_events": 13, "workloads": 3,
    "scopes_kept": 7, "scopes_removed": 3,
}


def _load(path: str, cls):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return [cls.from_dict(d) for d in data]


def render_text(report: dict) -> str:
    s = report["summary"]
    lines = [
        "Workload grant audit — least-privilege diff (headline)",
        f"workloads={s['workloads']} grants={s['grants']} usage_events={s['usage_events']}",
        f"findings: unused_grant={s['findings_by_type']['unused_grant']} "
        f"over_broad_grant={s['findings_by_type']['over_broad_grant']} "
        f"used_beyond_grant={s['findings_by_type']['used_beyond_grant']} "
        f"total={s['total_findings']}",
        "",
    ]
    for d in report["least_privilege_diff"]:
        lines.append(f"{d['workload_id']}:")
        lines.append(f"  current : {', '.join(d['current_scopes']) or '(none)'}")
        lines.append(f"  proposed: {', '.join(d['proposed_scopes']) or '(none)'}")
        for k in d["kept"]:
            e = k["evidence"]
            lines.append(f"  KEEP   {k['scope']} — {e['valid_use_count']} valid use(s), "
                         f"{e['first_used']}..{e['last_used']}, via {','.join(e['covering_grants'])}")
        for r in d["removed"]:
            lines.append(f"  REMOVE {r['scope']} — never used validly, "
                         f"via {','.join(r['evidence']['covering_grants'])}")
        if d["requires_review"]:
            lines.append(f"  REVIEW (also used beyond a grant — that use alone grants nothing): "
                         f"{', '.join(d['requires_review'])}")
    lines.append("")
    lines.append("Used beyond grant:")
    for f in report["findings"]:
        if f["type"] == "used_beyond_grant":
            lines.append(f"  {f['event_id']} {f['workload_id']} {f['scope']} "
                         f"at {f['occurred_at']} — {f['reason']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="workload-grant-audit")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    a = sub.add_parser("audit")
    a.add_argument("--grants"); a.add_argument("--usage"); a.add_argument("--json", action="store_true")
    sub.add_parser("check")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        print(render_text(audit(sample_grants(), sample_usage())))
        return 0
    if args.cmd == "audit":
        grants = _load(args.grants, Grant) if args.grants else sample_grants()
        usage = _load(args.usage, UsageEvent) if args.usage else sample_usage()
        report = audit(grants, usage)
        print(json.dumps(report, indent=2, sort_keys=True) if args.json else render_text(report))
        return 0
    if args.cmd == "check":
        report = audit(sample_grants(), sample_usage())
        ok = report["summary"] == EXPECTED
        # determinism: re-run and compare serialised bytes
        again = json.dumps(audit(sample_grants(), sample_usage()), sort_keys=True)
        ok = ok and again == json.dumps(report, sort_keys=True)
        ok = ok and {f["type"] for f in report["findings"]} <= {
            "unused_grant", "over_broad_grant", "used_beyond_grant"}
        print("check: PASS" if ok else f"check: FAIL summary={report['summary']}")
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
