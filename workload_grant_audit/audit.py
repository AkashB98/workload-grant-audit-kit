"""Core audit: exactly three finding types, plus the headline diff.

Finding types (and only these):
  1. unused_grant        — a grant none of whose scopes were used validly
                           during its validity window.
  2. over_broad_grant    — one finding per (workload, scope) where the scope
                           was granted but never used validly.
  3. used_beyond_grant   — one finding per usage event not covered by a
                           valid grant at the time it occurred, with reason
                           out-of-scope | expired | revoked.

Headline output: least_privilege_diff — per workload, the smallest grant
set justified by valid use, with evidence for every kept and removed scope.
Scopes used only beyond a grant are NOT added to the proposal; they are
listed under requires_review, because need must be approved, not inferred
from a violation.
"""
from __future__ import annotations

from collections import defaultdict

from .models import Grant, UsageEvent, fmt_ts

REASONS = ("expired", "out-of-scope", "revoked")


def _classify(event: UsageEvent, grants: list[Grant]) -> str:
    """Best verdict across the workload's grants for one event.

    Valid wins. Otherwise revoked beats expired beats out-of-scope: if any
    grant ever held the scope, the reason is about that grant's state, not
    about the scope never existing.
    """
    verdicts = [g.covers_at(event.scope, event.when) for g in grants]
    for pref in ("valid", "revoked", "expired"):
        if pref in verdicts:
            return pref
    return "out-of-scope"


def _valid_uses(grants: list[Grant], usage: list[UsageEvent]):
    """Map (workload, scope) -> list of valid events, and classify all events."""
    by_workload: dict[str, list[Grant]] = defaultdict(list)
    for g in grants:
        by_workload[g.workload_id].append(g)
    valid: dict[tuple[str, str], list[UsageEvent]] = defaultdict(list)
    verdicts: dict[str, str] = {}
    for ev in sorted(usage, key=lambda e: (e.workload_id, e.occurred_at, e.event_id)):
        verdict = _classify(ev, by_workload.get(ev.workload_id, []))
        verdicts[ev.event_id] = verdict
        if verdict == "valid":
            valid[(ev.workload_id, ev.scope)].append(ev)
    return valid, verdicts, by_workload


def least_privilege_diff(grants: list[Grant], usage: list[UsageEvent]) -> list[dict]:
    valid, verdicts, by_workload = _valid_uses(grants, usage)
    diffs = []
    workloads = sorted({g.workload_id for g in grants} | {u.workload_id for u in usage})
    for wl in workloads:
        wl_grants = sorted(by_workload.get(wl, []), key=lambda g: g.grant_id)
        granted = sorted({s for g in wl_grants for s in g.scopes})
        kept, removed = [], []
        for scope in granted:
            events = valid.get((wl, scope), [])
            covering = [g.grant_id for g in wl_grants if scope in g.scopes]
            if events:
                kept.append({
                    "scope": scope,
                    "evidence": {
                        "covering_grants": covering,
                        "first_used": fmt_ts(events[0].when),
                        "last_used": fmt_ts(events[-1].when),
                        "valid_use_count": len(events),
                    },
                })
            else:
                removed.append({
                    "scope": scope,
                    "evidence": {
                        "covering_grants": covering,
                        "reason": "never_used_validly",
                        "valid_use_count": 0,
                    },
                })
        beyond = sorted({u.scope for u in usage
                         if u.workload_id == wl and verdicts[u.event_id] != "valid"})
        diffs.append({
            "workload_id": wl,
            "current_scopes": granted,
            "proposed_scopes": [k["scope"] for k in kept],
            "kept": kept,
            "removed": removed,
            "requires_review": beyond,
        })
    return diffs


def audit(grants: list[Grant], usage: list[UsageEvent]) -> dict:
    valid, verdicts, by_workload = _valid_uses(grants, usage)
    findings: list[dict] = []

    # 1. unused grants
    for g in sorted(grants, key=lambda x: (x.workload_id, x.grant_id)):
        if not any(valid.get((g.workload_id, s)) for s in g.scopes):
            findings.append({
                "type": "unused_grant",
                "workload_id": g.workload_id,
                "grant_id": g.grant_id,
                "scopes": list(g.scopes),
                "evidence": "no scope on this grant was used validly in its window",
            })

    # 2. over-broad grants: granted scope minus used scope, per scope
    for wl in sorted(by_workload):
        granted = sorted({s for g in by_workload[wl] for s in g.scopes})
        for scope in granted:
            if not valid.get((wl, scope)):
                findings.append({
                    "type": "over_broad_grant",
                    "workload_id": wl,
                    "scope": scope,
                    "evidence": "granted but never used validly",
                })

    # 3. used beyond grant
    for ev in sorted(usage, key=lambda e: (e.workload_id, e.occurred_at, e.event_id)):
        verdict = verdicts[ev.event_id]
        if verdict != "valid":
            assert verdict in REASONS, verdict
            findings.append({
                "type": "used_beyond_grant",
                "workload_id": ev.workload_id,
                "scope": ev.scope,
                "event_id": ev.event_id,
                "occurred_at": ev.occurred_at,
                "reason": verdict,
            })

    findings.sort(key=lambda f: (f["type"], f["workload_id"],
                                 f.get("scope", ""), f.get("grant_id", ""),
                                 f.get("event_id", "")))
    counts = {t: 0 for t in ("unused_grant", "over_broad_grant", "used_beyond_grant")}
    for f in findings:
        counts[f["type"]] += 1
    diff = least_privilege_diff(grants, usage)
    return {
        "summary": {
            "findings_by_type": counts,
            "total_findings": len(findings),
            "grants": len(grants),
            "usage_events": len(usage),
            "workloads": len(diff),
            "scopes_kept": sum(len(d["kept"]) for d in diff),
            "scopes_removed": sum(len(d["removed"]) for d in diff),
        },
        "findings": findings,
        "least_privilege_diff": diff,
    }
