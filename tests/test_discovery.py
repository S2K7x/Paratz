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
- a GET form's fields become query injection points and a POST form's fields
  become request-body injection points (v0.4), so a flaw reachable only through
  a POST body is discovered by crawling and proven;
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

    def test_input_points_cover_links_and_get_forms_only(self):
        r = self.crawler.crawl([f"{BASE}/"])
        points = {(u.replace(BASE, ""), p) for u, p, _ in r.input_points()}
        self.assertIn(("/item", "id"), points)  # from the link /item?id=1
        self.assertIn(("/search", "name"), points)  # from the GET form
        # The POST form's field is a *body* input, not a query input, so it does
        # not appear here (it is returned by body_input_points instead).
        self.assertNotIn(("/comment", "body"), points)

    def test_post_form_fields_are_body_input_points(self):
        r = self.crawler.crawl([f"{BASE}/"])
        body_points = {(u.replace(BASE, ""), p) for u, p, _, _ in r.body_input_points()}
        self.assertIn(("/comment", "body"), body_points)
        # A POST field is never surfaced as a query input point.
        query_points = {(u.replace(BASE, ""), p) for u, p, _ in r.input_points()}
        self.assertNotIn(("/comment", "body"), query_points)

    def test_same_endpoint_shape_fetched_once_but_values_recorded(self):
        # /item?id=1 and /item?id=2 are the same shape: fetched once, and both
        # collapse to a single (/item, id) injection point.
        r = self.crawler.crawl([f"{BASE}/"])
        item_fetches = [u for u in r.pages if u.startswith(f"{BASE}/item")]
        self.assertEqual(len(item_fetches), 1)
        item_points = [(u, p) for u, p, _ in r.input_points() if "/item" in u and p == "id"]
        self.assertEqual(len(item_points), 1)

    def test_only_get_requests_are_sent(self):
        class RecordingClient(InProcessHttpClient):
            def __init__(self, app):
                super().__init__(app)
                self.methods: list[str] = []

            def request(self, method, url, params=None, headers=None, data=None):
                self.methods.append(method)
                return super().request(method, url, params, headers, data)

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
        points = {(p, u) for u, p, _ in r.input_points()}
        self.assertEqual({p for p, _ in points}, {"a", "b"})
        # While 'a' is the tested param, its sibling 'b' stays in the URL.
        url_for_a = next(u for u, p, _ in r.input_points() if p == "a")
        self.assertIn("b=2", url_for_a)
        self.assertNotIn("a=1", url_for_a)

    def test_post_form_keeps_sibling_fields_in_the_body_baseline(self):
        from paratz.discovery import CrawlResult

        r = CrawlResult(
            forms=[
                DiscoveredForm(
                    action="http://localhost/t", method="POST", fields={"a": "1", "b": "2"}
                )
            ]
        )
        points = r.body_input_points()
        self.assertEqual({p for _, p, _, _ in points}, {"a", "b"})
        # While 'a' is the tested field, its sibling 'b' rides along in the body.
        siblings_for_a = next(s for _, p, _, s in points if p == "a")
        self.assertEqual(siblings_for_a, {"b": "2"})

    def test_get_forms_produce_no_body_points(self):
        from paratz.discovery import CrawlResult

        r = CrawlResult(
            forms=[DiscoveredForm(action="http://localhost/t", method="GET", fields={"a": "1"})]
        )
        self.assertEqual(r.body_input_points(), [])


class TestPathInputPoints(unittest.TestCase):
    """Identifier-shaped path segments become path injection points."""

    def test_numeric_and_uuid_segments_are_candidates_route_words_are_not(self):
        from paratz.discovery import CrawlResult

        r = CrawlResult(
            links=[
                f"{BASE}/product/5",
                f"{BASE}/order/00a1b2c3-d4e5",
                f"{BASE}/about",  # a route word, not an id -> skipped
                f"{BASE}/api/v1/users",  # all route words -> skipped
            ]
        )
        got = {(u.replace(BASE, ""), p, v, i) for u, p, v, i in r.path_input_points()}
        self.assertEqual(
            got,
            {
                ("/product/5", "path[2]", "5", 2),
                ("/order/00a1b2c3-d4e5", "path[2]", "00a1b2c3-d4e5", 2),
            },
        )

    def test_same_path_shape_yields_one_point(self):
        from paratz.discovery import CrawlResult

        # /item/1 and /item/2 are the same endpoint shape: one point, not two.
        r = CrawlResult(links=[f"{BASE}/item/1", f"{BASE}/item/2"])
        points = r.path_input_points()
        self.assertEqual(len(points), 1)
        self.assertEqual(points[0][3], 2)

    def test_query_string_is_ignored_for_path_points(self):
        from paratz.discovery import CrawlResult

        # A numeric *query* value is not a path segment; only the path counts.
        r = CrawlResult(links=[f"{BASE}/item?id=5"])
        self.assertEqual(r.path_input_points(), [])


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
        # The index page has no parameters of its own; crawling found /item?id
        # (query), /search?name (GET form), the POST form's ``body`` field
        # (request body), and the /product/1 path id (path segment), so all four
        # are now tested.
        self.assertEqual(result.injection_points_tested, 4)
        self.assertEqual(result.body_points_tested, 1)
        self.assertEqual(result.path_points_tested, 1)
        reportable = [f for f in result.findings if f.is_reportable]
        self.assertTrue(reportable)
        self.assertTrue(all(f.status is Status.EXPLOITED for f in reportable))
        self.assertEqual(result.highest_severity, "high")
        # The headline body-injection property: a flaw reachable only through a
        # POST body, discovered by crawling to the form, is proven.
        body_finding = next(
            (f for f in reportable if f.target.endswith("/comment") and "form field" in f.title),
            None,
        )
        self.assertIsNotNone(body_finding)
        self.assertEqual(body_finding.cwe, "CWE-89")
        self.assertIn("request body", body_finding.reproduction)

    def test_impact_off_sends_no_crawl_traffic_nor_body_points(self):
        result = self._coord(impact_level="off").scan(f"{BASE}/")
        self.assertEqual(result.crawled_pages, 0)
        self.assertEqual(result.injection_points_tested, 0)
        self.assertEqual(result.body_points_tested, 0)
        self.assertEqual(result.path_points_tested, 0)

    def test_without_crawl_a_flat_scan_finds_nothing_on_the_index(self):
        # An empty approved plan disables the crawl (nothing the user did not
        # review is attacked); the index page alone has no injection points.
        coord = self._coord()
        coord.approved = set()
        result = coord.scan(f"{BASE}/")
        self.assertEqual(result.crawled_pages, 0)
        self.assertEqual(result.injection_points_tested, 0)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])


if __name__ == "__main__":
    unittest.main()
