"""v0.5 slice 5: discovered requests that look state-changing get no session.

An IDOR probe sends one account's session with another account's object id, so
on ``/item/2/delete`` a successful probe would delete somebody's object.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fixtures.idor_app import make_app

from paratz.audit import AuditLog
from paratz.coordinator import Coordinator
from paratz.http import InProcessHttpClient
from paratz.plan import build_plan, discover_for_plan, selectable_ids
from paratz.report import to_markdown
from paratz.roe import RulesOfEngagement

ROOT = "http://localhost/"
PAGE = """
<a href="/api/profile/1">profile</a>
<a href="/api/profile/1/delete">delete</a>
<form method="post" action="/orders/cancel"><input name="order" value="1"></form>
<form method="post" action="/orders"><input name="ref" value="1">
  <input type="hidden" name="action" value="delete"></form>
<form method="post" action="/api/remove" enctype="application/json">
  <input name="record" value="1"></form>
<form method="post" action="/api/profile-lookup"><input name="record" value="1"></form>
"""
CHANGING = {"/orders/cancel", "/orders", "/api/remove"}


class TestStateChanging(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = Path(tmp.name) / "audit.jsonl"
        self.with_session: set[str] = set()
        inner = make_app()

        def app(method, path, query, headers=None, body=None):
            if (headers or {}).get("X-Session"):
                self.with_session.add(path)
            return (200, PAGE) if path == "/" else inner(method, path, query, headers, body)

        self.http = InProcessHttpClient(app)
        self.roe = RulesOfEngagement.from_dict(
            {
                "authorized_by": "test-suite",
                "scope": {"allowed_hosts": ["localhost"]},
                "accounts": [
                    {"name": n, "headers": {"X-Session": f"{n}-sid"}, "owned_object_ids": [i]}
                    for n, i in (("alice", "1"), ("bob", "2"))
                ],
            }
        )

    def assert_not_sent(self):
        self.assertFalse(self.with_session & CHANGING)
        self.assertFalse([p for p in self.with_session if p.endswith("/delete")])

    def test_scan_skips_and_lists_them(self):
        result = Coordinator(roe=self.roe, audit_path=self.audit, http=self.http).scan(ROOT)
        self.assert_not_sent()
        # The ordinary endpoints next to them are still tested and proven.
        self.assertEqual(
            {f.target for f in result.findings},
            {f"{ROOT}api/profile/1", f"{ROOT}api/profile-lookup"},
        )
        report = to_markdown(result)
        for url in ("api/profile/1/delete", "orders/cancel", "orders", "api/remove"):
            self.assertIn(f"of {ROOT}{url}: not tested for IDOR", report)

    def test_plan_does_not_offer_them(self):
        crawl = discover_for_plan(ROOT, self.roe, self.http, AuditLog(self.audit))
        plan = build_plan(ROOT, self.roe, False, crawl)
        offered = {t.url for t in plan if t.vuln_class == "idor" and t.id}
        self.assertEqual(offered, {f"{ROOT}api/profile/1", f"{ROOT}api/profile-lookup"})
        self.assertEqual(sum("changes data or logs out" in t.why for t in plan), 5)
        ids = set(selectable_ids(plan))
        Coordinator(
            roe=self.roe, audit_path=self.audit, http=self.http, approved=ids, discovery=crawl
        ).scan(ROOT)
        self.assert_not_sent()


if __name__ == "__main__":
    unittest.main()
