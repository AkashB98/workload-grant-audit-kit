# workload-grant-audit-kit

**Compare what each agent workload was authorized to do with what it actually did — and output the smallest grant set the evidence justifies.**

> The grant schema in this kit is **modeled on** the Anthropic Workload Authorization Grants beta (announced Dec 8, 2026). It is **NOT compatible with** that beta: field names, scope syntax, and semantics here are a simplified local invention. Do not feed these files to any real Anthropic API, and do not expect real grant exports to parse unchanged.
>
> This is a proof of concept (POC) on synthetic, deterministic data. It audits records you give it; it does not issue, revoke, or enforce any grant.

## Why this exists

Per-workload authorization grants are only least-privilege if someone checks them against reality. Grants get issued generously ("give the agent what it might need"), workloads change, grants expire or get revoked — and usage quietly drifts in both directions: scopes held and never used, and scopes used after they stopped being held. This kit is the audit pass: grants in, recorded use in, findings and a defensible shrink proposal out.

## What it proves

About the builder: forward-deployed / applied-AI authorization hygiene as a working system — a validity model that reasons about scope, issue/expiry windows, and revocation at the moment of each use (not just "was this scope ever granted"), a deliberately closed set of three finding types, and a headline least-privilege proposal where every kept and removed scope carries its own evidence. Golden evals pin every headline number, so any drift in the classification logic fails loudly.

## The headline output: least-privilege grant diff

For each workload, the diff proposes the smallest grant set justified by **valid** use only:

- **KEEP** — scope was used at least once while a grant covering it was valid. Evidence: valid-use count, first/last use, covering grant IDs.
- **REMOVE** — scope was granted but never used validly. Evidence: zero valid uses, covering grant IDs.
- **REVIEW** — scope was also used beyond a grant. That use alone grants nothing: a scope used only in violation (e.g. `ticket:delete`) is never added to the proposal — need has to be approved, not inferred from a violation.

## Exactly three finding types

| Type | Meaning |
|---|---|
| `unused_grant` | A grant none of whose scopes were used validly during its validity window. |
| `over_broad_grant` | One finding per (workload, scope): granted scope minus used scope — held, never used validly. |
| `used_beyond_grant` | One finding per usage event not covered by a valid grant at the time, with reason `out-of-scope` (never granted / before issue), `expired` (after expiry), or `revoked` (after revocation; revoked takes precedence over expired). |

Deliberately out of scope: no grant-creep-over-time analysis, and no catalog/role mapping — this kit answers "granted vs. used, per workload," nothing else.

## Headline numbers (from the actual eval run)

Fixture: 3 workloads, 5 grants, 13 usage events (`data/grants.json`, `data/usage.json`).

> **7 findings — 1 unused grant, 3 over-broad scopes, 3 used-beyond-grant events (one per reason: revoked, expired, out-of-scope). Least-privilege diff: keep 7 scopes, remove 3.**

| Workload | Current | Proposed | Removed |
|---|---|---|---|
| support-agent | customer:export, customer:read, ticket:comment, ticket:read | customer:export, ticket:comment, ticket:read | customer:read |
| billing-agent | invoice:read, invoice:refund, payment:charge | invoice:read, invoice:refund | payment:charge |
| research-agent | code:execute, docs:read, web:search | docs:read, web:search | code:execute |

The one unused grant is `g-research-code` (`code:execute` — granted, never used; it is also research-agent's over-broad scope, which is correct: the two findings look at different units, grants vs. scopes).

## Run it

```bash
python3 demo.py                                   # headline diff on the sample fixture, exit 0
python3 -m workload_grant_audit demo              # same, via the package
python3 -m workload_grant_audit check             # invariant + golden self-check, exit 0/1
python3 -m workload_grant_audit audit --json      # full report as JSON
python3 -m workload_grant_audit audit --grants data/grants.json --usage data/usage.json
python3 run_evals.py                              # writes byte-stable eval_report.json
python3 -m unittest discover -s tests -v          # 18 tests
```

No dependencies — Python 3.10+ standard library only.

Input format: two JSON lists. Grants: `grant_id`, `workload_id`, `scopes`, `issued_at`, `expires_at`, `revoked_at` (nullable). Usage: `event_id`, `workload_id`, `scope`, `occurred_at`. All timestamps ISO-8601 UTC.

## Honest limits

- **Beta caveat:** the schema is modeled on a beta announcement, not a stable spec — it will not match the real thing, and that mismatch is stated, not hidden.
- **Records in, verdicts out.** The audit trusts the usage log completely. Missing, delayed, or misattributed events produce confidently wrong findings; log completeness is an upstream problem this kit does not solve.
- **"Never used validly" ≠ "safe to remove" in production.** A scope used once a quarter (incident response, year-end close) looks identical to a dead scope in a short window. The diff is a proposal for a human to approve, with evidence attached — not an automatic revocation.
- **Point-in-time validity only.** Each use is judged against the grants as recorded; there is no history reconstruction, no delegation chains, no per-action context (amounts, targets, approvals).
- **Synthetic fixture.** The sample data is hand-built so each finding type and each reason occurs; real fleets will be messier and mostly boring, which is the point of automating the check.

## Layout

```
workload_grant_audit/   models, validity classification, audit, diff, CLI, sample fixture
data/                   the same fixture as grants.json / usage.json
tests/                  18 unittest tests (findings, classification precedence, diff, edges)
evals/golden.json       pinned expected results
run_evals.py            golden eval runner -> eval_report.json (byte-stable)
demo.py                 one-command demo
```
