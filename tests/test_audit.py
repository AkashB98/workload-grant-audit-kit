import json
import unittest

from workload_grant_audit.audit import audit, least_privilege_diff, _classify
from workload_grant_audit.models import Grant, UsageEvent
from workload_grant_audit.sample_data import sample_grants, sample_usage


def report():
    return audit(sample_grants(), sample_usage())


class TestSampleFindings(unittest.TestCase):
    def test_summary_counts(self):
        s = report()["summary"]
        self.assertEqual(s["findings_by_type"],
                         {"unused_grant": 1, "over_broad_grant": 3, "used_beyond_grant": 3})
        self.assertEqual(s["total_findings"], 7)
        self.assertEqual((s["grants"], s["usage_events"], s["workloads"]), (5, 13, 3))

    def test_only_three_finding_types(self):
        types = {f["type"] for f in report()["findings"]}
        self.assertEqual(types, {"unused_grant", "over_broad_grant", "used_beyond_grant"})

    def test_unused_grant_is_research_code(self):
        unused = [f for f in report()["findings"] if f["type"] == "unused_grant"]
        self.assertEqual(len(unused), 1)
        self.assertEqual(unused[0]["grant_id"], "g-research-code")
        self.assertEqual(unused[0]["scopes"], ["code:execute"])

    def test_over_broad_scopes_exact(self):
        got = {(f["workload_id"], f["scope"]) for f in report()["findings"]
               if f["type"] == "over_broad_grant"}
        self.assertEqual(got, {("support-agent", "customer:read"),
                               ("billing-agent", "payment:charge"),
                               ("research-agent", "code:execute")})

    def test_beyond_grant_reasons_cover_all_three(self):
        got = {f["event_id"]: f["reason"] for f in report()["findings"]
               if f["type"] == "used_beyond_grant"}
        self.assertEqual(got, {"s5": "revoked", "s6": "out-of-scope", "b4": "expired"})


class TestClassify(unittest.TestCase):
    def setUp(self):
        self.grants = sample_grants()

    def ev(self, wl, scope, ts, eid="x"):
        return UsageEvent(eid, wl, scope, ts)

    def test_valid_before_revocation(self):
        wl = [g for g in self.grants if g.workload_id == "support-agent"]
        self.assertEqual(_classify(self.ev("support-agent", "customer:export",
                                           "2026-11-10T00:00:00Z"), wl), "valid")

    def test_revoked_beats_expired(self):
        g = Grant.from_dict({"grant_id": "g", "workload_id": "w", "scopes": ["a:b"],
                             "issued_at": "2026-01-01T00:00:00Z",
                             "expires_at": "2026-02-01T00:00:00Z",
                             "revoked_at": "2026-01-15T00:00:00Z"})
        self.assertEqual(_classify(self.ev("w", "a:b", "2026-03-01T00:00:00Z"), [g]), "revoked")

    def test_expired_and_out_of_scope(self):
        wl = [g for g in self.grants if g.workload_id == "billing-agent"]
        self.assertEqual(_classify(self.ev("billing-agent", "invoice:read",
                                           "2026-12-05T00:00:00Z"), wl), "expired")
        self.assertEqual(_classify(self.ev("billing-agent", "invoice:delete",
                                           "2026-11-05T00:00:00Z"), wl), "out-of-scope")

    def test_use_before_issue_is_out_of_scope(self):
        wl = [g for g in self.grants if g.workload_id == "support-agent"]
        self.assertEqual(_classify(self.ev("support-agent", "ticket:read",
                                           "2026-10-01T00:00:00Z"), wl), "out-of-scope")


class TestLeastPrivilegeDiff(unittest.TestCase):
    def setUp(self):
        self.diff = {d["workload_id"]: d
                     for d in least_privilege_diff(sample_grants(), sample_usage())}

    def test_proposed_scopes_exact(self):
        self.assertEqual(self.diff["support-agent"]["proposed_scopes"],
                         ["customer:export", "ticket:comment", "ticket:read"])
        self.assertEqual(self.diff["billing-agent"]["proposed_scopes"],
                         ["invoice:read", "invoice:refund"])
        self.assertEqual(self.diff["research-agent"]["proposed_scopes"],
                         ["docs:read", "web:search"])

    def test_kept_plus_removed_equals_current(self):
        for d in self.diff.values():
            self.assertEqual(sorted([k["scope"] for k in d["kept"]] +
                                    [r["scope"] for r in d["removed"]]),
                             d["current_scopes"])
            self.assertEqual([k["scope"] for k in d["kept"]], d["proposed_scopes"])

    def test_kept_evidence_has_counts_and_window(self):
        kept = {k["scope"]: k["evidence"] for k in self.diff["support-agent"]["kept"]}
        self.assertEqual(kept["ticket:read"]["valid_use_count"], 2)
        self.assertEqual(kept["ticket:read"]["first_used"], "2026-11-05T00:00:00Z")
        self.assertEqual(kept["ticket:read"]["last_used"], "2026-11-06T00:00:00Z")
        self.assertEqual(kept["customer:export"]["covering_grants"], ["g-support-export"])

    def test_removed_evidence_is_zero_valid_uses(self):
        for d in self.diff.values():
            for r in d["removed"]:
                self.assertEqual(r["evidence"]["valid_use_count"], 0)
                self.assertEqual(r["evidence"]["reason"], "never_used_validly")

    def test_beyond_grant_scopes_are_not_proposed(self):
        # ticket:delete was only ever used without a grant: review, don't grant.
        self.assertNotIn("ticket:delete", self.diff["support-agent"]["proposed_scopes"])
        self.assertIn("ticket:delete", self.diff["support-agent"]["requires_review"])
        # customer:export has a valid use, so it IS proposed despite a later revoked use.
        self.assertIn("customer:export", self.diff["support-agent"]["proposed_scopes"])
        self.assertIn("customer:export", self.diff["support-agent"]["requires_review"])


class TestDeterminismAndEdges(unittest.TestCase):
    def test_byte_stable_serialisation(self):
        a = json.dumps(report(), sort_keys=True)
        b = json.dumps(report(), sort_keys=True)
        self.assertEqual(a, b)

    def test_empty_inputs(self):
        r = audit([], [])
        self.assertEqual(r["summary"]["total_findings"], 0)
        self.assertEqual(r["least_privilege_diff"], [])

    def test_usage_for_ungranted_workload_is_out_of_scope(self):
        ev = UsageEvent("e1", "ghost-agent", "db:read", "2026-11-05T00:00:00Z")
        r = audit([], [ev])
        self.assertEqual(r["findings"][0]["reason"], "out-of-scope")
        self.assertEqual(r["least_privilege_diff"][0]["proposed_scopes"], [])

    def test_partially_used_grant_is_not_unused(self):
        # g-support-main: ticket:read/comment used, customer:read not — grant is used.
        unused_ids = [f["grant_id"] for f in report()["findings"] if f["type"] == "unused_grant"]
        self.assertNotIn("g-support-main", unused_ids)


if __name__ == "__main__":
    unittest.main()
