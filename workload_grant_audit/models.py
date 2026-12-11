"""Data model. Schema is *modeled on* the Anthropic Workload Authorization
Grants beta (Dec 8, 2026) — it is NOT compatible with that beta. Field names
and semantics here are a simplified, local invention for an audit POC.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


def parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def fmt_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Grant:
    grant_id: str
    workload_id: str
    scopes: tuple[str, ...]
    issued_at: str
    expires_at: str
    revoked_at: str | None = None

    @classmethod
    def from_dict(cls, d: dict) -> "Grant":
        return cls(
            grant_id=str(d["grant_id"]),
            workload_id=str(d["workload_id"]),
            scopes=tuple(sorted(str(s) for s in d["scopes"])),
            issued_at=str(d["issued_at"]),
            expires_at=str(d["expires_at"]),
            revoked_at=(str(d["revoked_at"]) if d.get("revoked_at") else None),
        )

    def covers_at(self, scope: str, when: datetime) -> str:
        """Return 'valid', 'revoked', 'expired', or 'out-of-scope' for a use."""
        if scope not in self.scopes:
            return "out-of-scope"
        if when < parse_ts(self.issued_at):
            return "out-of-scope"
        if self.revoked_at is not None and when >= parse_ts(self.revoked_at):
            return "revoked"
        if when >= parse_ts(self.expires_at):
            return "expired"
        return "valid"

    def to_dict(self) -> dict:
        return {
            "expires_at": self.expires_at,
            "grant_id": self.grant_id,
            "issued_at": self.issued_at,
            "revoked_at": self.revoked_at,
            "scopes": list(self.scopes),
            "workload_id": self.workload_id,
        }


@dataclass(frozen=True)
class UsageEvent:
    event_id: str
    workload_id: str
    scope: str
    occurred_at: str

    @classmethod
    def from_dict(cls, d: dict) -> "UsageEvent":
        return cls(
            event_id=str(d["event_id"]),
            workload_id=str(d["workload_id"]),
            scope=str(d["scope"]),
            occurred_at=str(d["occurred_at"]),
        )

    @property
    def when(self) -> datetime:
        return parse_ts(self.occurred_at)

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "occurred_at": self.occurred_at,
            "scope": self.scope,
            "workload_id": self.workload_id,
        }
