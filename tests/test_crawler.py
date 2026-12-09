"""The CrawlerAgent (v0.4 discovery) and its wiring into the Coordinator.

All offline and deterministic: an in-process app stands in for the network
(``crawl_app``), exactly as the SQLi/XSS fixtures do. The safety property under
test is the one that matters most for a crawler — deny-by-default scope is
enforced in code before any URL is fetched or enqueued, so pages can link
off-target all they like and the crawl never follows.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fixtures.crawl_app import make_app

from paratz.agents.base import AgentContext
from paratz.agents.crawler import CrawlerAgent, _resolve
from paratz.audit import AuditLog
from paratz.coordinator import Coordinator
from paratz.http import InProcessHttpClient
from paratz.llm import StubProvider
from paratz.roe import RulesOfEngagement
from paratz.sandbox.noop import NoopSandbox
from paratz.scope import Scope

HOME = "http://localhost/"


def _ctx(audit_dir: Path, app=None) -> AgentContext:
    roe = RulesOfEngagement(
        authorized_by="tester@local",
        scope=Scope(allowed_hosts=["localhost"]),
    )
    return AgentContext(
        roe=roe,
        provider=StubProvider(canned=""),
        sandbox=NoopSandbox(),
        audit=AuditLog(audit_dir / "audit.jsonl"),
        http=InProcessHttpClient(app or make_app()),
    )


class TestResolve(unittest.TestCase):
    def test_relative_and_root_relative(self) -> None:
        self.assertEqual(_resolve(HOME, "search.html"), "http://localhost/search.html")
        self.assertEqual(_resolve("http://localhost/a/b", "/x"), "http://localhost/x")

    def test_fragment_is_dropped(self) -> None:
        self.assertEqual(_resolve(HOME, "#top"), HOME)

    def test_non_navigable_schemes_rejected(self) -> None:
        self.assertIsNone(_resolve(HOME, "mailto:a@b.test"))
        self.assertIsNone(_resolve(HOME, "javascript:alert(1)"))
        self.assertIsNone(_resolve(HOME, "tel:123"))
        self.assertIsNone(_resolve(HOME, ""))


class TestCrawler(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def test_discovers_linked_surface(self) -> None:
        ctx = _ctx(self.dir)
        result = CrawlerAgent().crawl(ctx, [HOME])
        self.assertIn(HOME, result.urls)
        self.assertIn("http://localhost/item?id=1", result.urls)
        self.assertIn("http://localhost/search.html", result.urls)
        self.assertIn("http://localhost/section", result.urls)
        # Two hops deep, reached only by following links.
        self.assertIn("http://localhost/deep", result.urls)
        self.assertIn("http://localhost/profile?user=7", result.urls)

    def test_out_of_scope_link_is_never_followed(self) -> None:
        ctx = _ctx(self.dir)
        result = CrawlerAgent().crawl(ctx, [HOME])
        self.assertFalse(any("evil.test" in u for u in result.urls))
        self.assertGreaterEqual(result.skipped_out_of_scope, 1)
        # The scope gate recorded a denial for the off-site link.
        events = [json.loads(ln) for ln in (self.dir / "audit.jsonl").read_text().splitlines()]
        denied = [e for e in events if e["event"] == "authorize" and not e["allowed"]]
        self.assertTrue(any("evil.test" in e["url"] for e in denied))

    def test_mailto_and_anchor_do_not_become_pages(self) -> None:
        ctx = _ctx(self.dir)
        result = CrawlerAgent().crawl(ctx, [HOME])
        self.assertFalse(any(u.startswith("mailto:") for u in result.urls))
        # The only localhost "/" URL is the home page itself (anchor collapsed).
        self.assertEqual([u for u in result.urls if u == HOME], [HOME])

    def test_get_form_fields_discovered(self) -> None:
        ctx = _ctx(self.dir)
        result = CrawlerAgent().crawl(ctx, [HOME])
        get_forms = [f for f in result.forms if f.method == "GET"]
        self.assertEqual(len(get_forms), 1)
        self.assertEqual(get_forms[0].action, "http://localhost/search")
        self.assertEqual(set(get_forms[0].fields), {"q", "lang"})

    def test_post_form_fields_discovered(self) -> None:
        ctx = _ctx(self.dir)
        result = CrawlerAgent().crawl(ctx, ["http://localhost/login"])
        post_forms = [f for f in result.forms if f.method == "POST"]
        self.assertEqual(len(post_forms), 1)
        self.assertEqual(post_forms[0].action, "http://localhost/session")
        self.assertEqual(set(post_forms[0].fields), {"username", "password"})

    def test_depth_limit_is_enforced(self) -> None:
        ctx = _ctx(self.dir)
        result = CrawlerAgent().crawl(ctx, [HOME], max_depth=1)
        self.assertIn("http://localhost/section", result.urls)  # depth 1
        self.assertNotIn("http://localhost/deep", result.urls)  # depth 2
        self.assertNotIn("http://localhost/profile?user=7", result.urls)

    def test_page_limit_is_enforced(self) -> None:
        ctx = _ctx(self.dir)
        result = CrawlerAgent().crawl(ctx, [HOME], max_pages=2)
        self.assertEqual(result.pages_fetched, 2)


class TestCoordinatorCrawlWiring(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def _roe(self, **overrides) -> RulesOfEngagement:
        return RulesOfEngagement(
            authorized_by="tester@local",
            scope=Scope(allowed_hosts=["localhost"]),
            **overrides,
        )

    def test_crawl_off_tests_only_the_target_params(self) -> None:
        # Target carries one param; crawling off => only that one point tested.
        c = Coordinator(
            roe=self._roe(crawl=False),
            audit_path=self.dir / "audit.jsonl",
            http=InProcessHttpClient(make_app()),
        )
        run = c.scan("http://localhost/item?id=1")
        self.assertEqual(run.injection_points_tested, 1)
        self.assertEqual(run.crawled_urls, [])
        self.assertEqual(run.forms_discovered, 0)

    def test_crawl_on_expands_the_tested_surface(self) -> None:
        c = Coordinator(
            roe=self._roe(crawl=True),
            audit_path=self.dir / "audit.jsonl",
            http=InProcessHttpClient(make_app()),
        )
        run = c.scan("http://localhost/")
        # Params discovered across the crawl: id (/item), user (/profile),
        # and q + lang (the GET search form). The target "/" carries none.
        self.assertEqual(run.injection_points_tested, 4)
        self.assertIn("http://localhost/profile?user=7", run.crawled_urls)
        self.assertFalse(any("evil.test" in u for u in run.crawled_urls))
        # The GET search form and the POST login form were both discovered.
        self.assertGreaterEqual(run.forms_discovered, 2)

    def test_crawl_stays_green_with_no_findings_on_a_safe_app(self) -> None:
        # The crawl app is not injectable: a bigger surface must not invent
        # findings. Zero false positives is the core trust rule.
        c = Coordinator(
            roe=self._roe(crawl=True),
            audit_path=self.dir / "audit.jsonl",
            http=InProcessHttpClient(make_app()),
        )
        run = c.scan("http://localhost/")
        self.assertEqual(run.findings, [])


if __name__ == "__main__":
    unittest.main()
