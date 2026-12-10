"""Tests for v0.4 discovery: the HTML crawler and its coordinator wiring.

All offline and deterministic: an in-process app (tests/fixtures/crawl_app.py)
stands in for a real site with links and forms, exactly as the SQLi fixture
stands in for a networked target. The properties under test:

- the crawler follows in-scope links and reads forms, breadth-first and bounded;
- it NEVER leaves authorized scope (a denied path and a foreign host are refused
  and never fetched), and it only sends GET;
- discovered inputs become injection points, so a scan that starts at a
  parameter-less page can now reach and PROVE a vulnerability behind a link —
  coverage a non-crawling scan could not reach;
- a POST form's fields become request-body injection points, so a flaw reachable
  only through a form body is proven too;
- under a reviewed plan the crawl does not run (nothing is attacked that the
  user did not see).
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.crawl_app import make_app

from paratz.audit import AuditLog
from paratz.coordinator import Coordinator
from paratz.discovery import Crawler, DiscoveredForm
from paratz.findings import Status
from paratz.http import InProcessHttpClient
from paratz.roe import RulesOfEngagement
from paratz.scope import Scope

BASE = "http://localhost"


def _scope() -> Scope:
    return Scope(allowed_hosts=["localhost"], denied_paths=["/admin*"])


def _roe(**extra) -> RulesOfEngagement:
    return RulesOfEngagement.from_dict(
        {
            "authorized_by": "test-suite",
            "scope": {"allowed_hosts": ["localhost"], "denied_paths": ["/admin*"]},
            **extra,
        }
    )


class TestCrawler(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = AuditLog(os.path.join(self.tmp.name, "a.jsonl"))
        self.scope = _scope()
        self.crawler = Crawler(
            http=InProcessHttpClient(make_app()),
            authorize=self.scope.is_authorized,
            audit=self.audit,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _paths(self, urls: list[str]) -> set[str]:
        return {u.replace(BASE, "") for u in urls}

    def test_follows_in_scope_links_and_reads_forms(self):
        r = self.crawler.crawl([f"{BASE}/"])
        pages = self._paths(r.pages)
        self.assertIn("/", pages)
        self.assertIn("/item?id=1", pages)  # reached by following the index link
        self.assertIn("/about", pages)
        # Forms: a GET search form and a POST comment form, both found.
        by_action = {(f.action.replace(BASE, ""), f.method): f for f in r.forms}
        self.assertIn(("/search", "GET"), by_action)
        self.assertIn(("/comment", "POST"), by_action)
        self.assertEqual(by_action[("/search", "GET")].fields, {"name": "widget"})

    def test_never_leaves_authorized_scope(self):
        r = self.crawler.crawl([f"{BASE}/"])
        skipped = r.skipped_out_of_scope
        # A foreign host and a denied path are refused and never fetched.
        self.assertTrue(any("evil.test" in u for u in skipped))
        self.assertTrue(any(u.endswith("/admin") for u in skipped))
        self.assertFalse(any("evil.test" in u for u in r.pages))
        self.assertFalse(any(u.endswith("/admin") for u in r.pages))
        # A non-HTTP scheme (mailto:) is ignored entirely, not recorded as a link.
        self.assertFalse(any("mailto" in u for u in r.links))

    def test_input_points_cover_links_get_forms_and_post_bodies(self):
        r = self.crawler.crawl([f"{BASE}/"])
        points = {(p.url.replace(BASE, ""), p.param, p.location) for p in r.input_points()}
        self.assertIn(("/item", "id", "query"), points)  # from the link /item?id=1
        self.assertIn(("/search", "name", "query"), points)  # from the GET form
        # The POST form's field is now a request-body injection point.
        self.assertIn(("/comment", "author", "form"), points)
        comment = next(p for p in r.input_points() if p.param == "author")
        self.assertEqual(comment.method, "POST")
        self.assertEqual(comment.value, "widget")

    def test_same_endpoint_shape_fetched_once_but_values_recorded(self):
        # /item?id=1 and /item?id=2 are the same shape: fetched once, and both
        # collapse to a single (/item, id) injection point.
        r = self.crawler.crawl([f"{BASE}/"])
        item_fetches = [u for u in r.pages if u.startswith(f"{BASE}/item")]
        self.assertEqual(len(item_fetches), 1)
        item_points = [p for p in r.input_points() if "/item" in p.url and p.param == "id"]
        self.assertEqual(len(item_points), 1)

    def test_only_get_requests_are_sent(self):
        class RecordingClient(InProcessHttpClient):
            def __init__(self, app):
                super().__init__(app)
                self.methods: list[str] = []

            def request(self, method, url, params=None, headers=None):
                self.methods.append(method)
                return super().request(method, url, params, headers)

        client = RecordingClient(make_app())
        Crawler(http=client, authorize=self.scope.is_authorized, audit=self.audit).crawl(
            [f"{BASE}/"]
        )
        self.assertTrue(client.methods)
        self.assertTrue(all(m == "GET" for m in client.methods))

    def test_page_budget_is_respected(self):
        crawler = Crawler(
            http=InProcessHttpClient(make_app()),
            authorize=self.scope.is_authorized,
            audit=self.audit,
            max_pages=1,
        )
        r = crawler.crawl([f"{BASE}/"])
        self.assertEqual(r.requests, 1)

    def test_should_stop_halts_the_crawl(self):
        crawler = Crawler(
            http=InProcessHttpClient(make_app()),
            authorize=self.scope.is_authorized,
            audit=self.audit,
            should_stop=lambda: True,
        )
        r = crawler.crawl([f"{BASE}/"])
        self.assertEqual(r.pages, [])


class TestDiscoveredFormInputPoints(unittest.TestCase):
    def test_get_form_keeps_sibling_fields_in_the_baseline(self):
        from paratz.discovery import CrawlResult

        r = CrawlResult(
            forms=[
                DiscoveredForm(
                    action="http://localhost/t", method="GET", fields={"a": "1", "b": "2"}
                )
            ]
        )
        points = r.input_points()
        self.assertEqual({p.param for p in points}, {"a", "b"})
        # While 'a' is the tested param, its sibling 'b' stays in the URL.
        url_for_a = next(p.url for p in points if p.param == "a")
        self.assertIn("b=2", url_for_a)
        self.assertNotIn("a=1", url_for_a)


class TestCrawlExpandsCoverage(unittest.TestCase):
    """The headline property: crawling reaches a vuln a flat scan cannot."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = os.path.join(self.tmp.name, "a.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def _coord(self, **roe_extra) -> Coordinator:
        return Coordinator(
            roe=_roe(**roe_extra),
            audit_path=self.audit,
            http=InProcessHttpClient(make_app()),
        )

    def test_scan_of_parameterless_page_proves_vuln_behind_a_link(self):
        result = self._coord().scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertGreater(result.crawled_pages, 0)
        self.assertEqual(result.discovered_forms, 2)  # the GET and the POST form
        # The index page has no parameters of its own; crawling found /item?id,
        # /search?name (query) and the /comment POST form (body), so all three
        # are now tested.
        self.assertEqual(result.injection_points_tested, 3)
        reportable = [f for f in result.findings if f.is_reportable]
        self.assertTrue(reportable)
        self.assertTrue(all(f.status is Status.EXPLOITED for f in reportable))
        self.assertEqual(result.highest_severity, "high")

    def test_scan_proves_a_vuln_reachable_only_through_a_post_body(self):
        # /comment is vulnerable only via its POST body field 'author'; a scan
        # that never sends a body could not reach it. The crawler discovers the
        # form and the request-body injection stage proves the flaw.
        result = self._coord().scan(f"{BASE}/")
        body_findings = [
            f
            for f in result.findings
            if f.is_reportable and "/comment" in f.target and "author" in f.title
        ]
        self.assertEqual(len(body_findings), 1)
        finding = body_findings[0]
        self.assertIs(finding.status, Status.EXPLOITED)
        self.assertIn("body field", finding.title)
        # The evidence replays a POST with a body, not a GET query.
        self.assertTrue(any("form body" in e.request for e in finding.evidence))

    def test_without_crawl_a_flat_scan_finds_nothing_on_the_index(self):
        # An empty approved plan disables the crawl (nothing the user did not
        # review is attacked); the index page alone has no injection points.
        coord = self._coord()
        coord.approved = set()
        result = coord.scan(f"{BASE}/")
        self.assertEqual(result.crawled_pages, 0)
        self.assertEqual(result.injection_points_tested, 0)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])

    def test_impact_off_sends_no_crawl_traffic(self):
        result = self._coord(impact_level="off").scan(f"{BASE}/")
        self.assertEqual(result.crawled_pages, 0)
        self.assertEqual(result.injection_points_tested, 0)


if __name__ == "__main__":
    unittest.main()
