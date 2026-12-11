"""Deterministic synthetic data. No real workloads, people, or secrets.

Three workloads, five grants, thirteen usage events — hand-built so every
finding type and every used-beyond-grant reason occurs exactly as the
golden evals pin them. See README for the expected counts.
"""
from __future__ import annotations

from .models import Grant, UsageEvent

_GRANTS = [
    {"grant_id": "g-support-main", "workload_id": "support-agent",
     "scopes": ["ticket:read", "ticket:comment", "customer:read"],
     "issued_at": "2026-11-01T00:00:00Z", "expires_at": "2027-01-31T00:00:00Z", "revoked_at": None},
    {"grant_id": "g-support-export", "workload_id": "support-agent",
     "scopes": ["customer:export"],
     "issued_at": "2026-11-01T00:00:00Z", "expires_at": "2026-12-31T00:00:00Z",
     "revoked_at": "2026-11-15T00:00:00Z"},
    {"grant_id": "g-billing-main", "workload_id": "billing-agent",
     "scopes": ["invoice:read", "invoice:refund", "payment:charge"],
     "issued_at": "2026-11-01T00:00:00Z", "expires_at": "2026-11-30T00:00:00Z", "revoked_at": None},
    {"grant_id": "g-research-main", "workload_id": "research-agent",
     "scopes": ["web:search", "docs:read"],
     "issued_at": "2026-11-01T00:00:00Z", "expires_at": "2027-01-31T00:00:00Z", "revoked_at": None},
    {"grant_id": "g-research-code", "workload_id": "research-agent",
     "scopes": ["code:execute"],
     "issued_at": "2026-11-01T00:00:00Z", "expires_at": "2027-01-31T00:00:00Z", "revoked_at": None},
]

_USAGE = [
    {"event_id": "s1", "workload_id": "support-agent", "scope": "ticket:read", "occurred_at": "2026-11-05T00:00:00Z"},
    {"event_id": "s2", "workload_id": "support-agent", "scope": "ticket:read", "occurred_at": "2026-11-06T00:00:00Z"},
    {"event_id": "s3", "workload_id": "support-agent", "scope": "ticket:comment", "occurred_at": "2026-11-07T00:00:00Z"},
    {"event_id": "s4", "workload_id": "support-agent", "scope": "customer:export", "occurred_at": "2026-11-10T00:00:00Z"},
    {"event_id": "s5", "workload_id": "support-agent", "scope": "customer:export", "occurred_at": "2026-11-20T00:00:00Z"},
    {"event_id": "s6", "workload_id": "support-agent", "scope": "ticket:delete", "occurred_at": "2026-11-08T00:00:00Z"},
    {"event_id": "b1", "workload_id": "billing-agent", "scope": "invoice:read", "occurred_at": "2026-11-05T00:00:00Z"},
    {"event_id": "b2", "workload_id": "billing-agent", "scope": "invoice:read", "occurred_at": "2026-11-06T00:00:00Z"},
    {"event_id": "b3", "workload_id": "billing-agent", "scope": "invoice:refund", "occurred_at": "2026-11-07T00:00:00Z"},
    {"event_id": "b4", "workload_id": "billing-agent", "scope": "invoice:read", "occurred_at": "2026-12-05T00:00:00Z"},
    {"event_id": "r1", "workload_id": "research-agent", "scope": "web:search", "occurred_at": "2026-11-05T00:00:00Z"},
    {"event_id": "r2", "workload_id": "research-agent", "scope": "web:search", "occurred_at": "2026-11-06T00:00:00Z"},
    {"event_id": "r3", "workload_id": "research-agent", "scope": "docs:read", "occurred_at": "2026-11-07T00:00:00Z"},
]


def sample_grants() -> list[Grant]:
    return [Grant.from_dict(d) for d in _GRANTS]


def sample_usage() -> list[UsageEvent]:
    return [UsageEvent.from_dict(d) for d in _USAGE]


def sample_dicts() -> tuple[list[dict], list[dict]]:
    return ([g.to_dict() for g in sample_grants()],
            [u.to_dict() for u in sample_usage()])
