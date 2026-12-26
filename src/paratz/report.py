"""Human-readable Markdown report for a run."""

from __future__ import annotations

from . import __version__
from .coordinator import RunResult
from .retest import Retest, RetestRun

MAX_LISTED = 100  # entries of one list on the source code


def _cell(text: str) -> str:
    """``text`` as one Markdown table cell."""
    return text.replace("|", "\\|").replace("\n", " ")


def _source_lines(result: RunResult) -> list[str]:
    def listing(title: str, why: str, items: list[str]) -> list[str]:
        shown = [f"- `{_cell(i.replace('`', chr(39)))}`" for i in items[:MAX_LISTED]]
        if len(items) > MAX_LISTED:
            shown.append(f"- ... and {len(items) - MAX_LISTED} more")
        return [f"### {title}", "", why, "", *shown, ""] if items else []

    return [
        "## Source code compared with the live application",
        "",
        (
            f"{result.source_operations} operations read from the source, "
            f"{len(result.source_only)} of them not shown by the crawl or an API "
            f"specification. {result.source_points} inputs were added to the tests. The "
            "source only says where to look: every finding below was proven against the "
            "live application."
        ),
        "",
        *listing(
            "Only in the source",
            "Nothing the crawl or a specification showed leads here. That does not prove "
            "that the route is deployed. A route without inputs is requested only if an entry "
            "in `access_rules` covers it.",
            result.source_only,
        ),
        *listing(
            "No login or role check recognised",
            "These are not findings: many pages are meant to be public, and a check can be "
            "written in a way Paratz does not recognise. If a page is not meant for everyone, "
            "add it to `access_rules` and scan again to test it.",
            result.source_unchecked,
        ),
        *listing(
            "Only in the live application",
            "No route in the source explains these paths: the source is incomplete, was "
            "partly unreadable, or something else answers there.",
            result.live_only,
        ),
        *listing(
            "Read from the source but not tested",
            "The absence of a finding here proves nothing:",
            result.source_skipped,
        ),
    ]


def _retest_lines(results: list[Retest]) -> list[str]:
    return [
        (
            "*Fixed*: the attack is refused and a control shows that the legitimate request "
            "still works. *Not concluded* is neither: check it by hand."
        ),
        "",
        "| Finding | Target | Result |",
        "|---|---|---|",
        *[
            f"| {_cell(r.proof.title)} | `{_cell(r.proof.target)}` | "
            f"{_cell(r.verdict + (f': {r.detail}' if r.detail else ''))} |"
            for r in results
        ],
        "",
    ]


def retest_markdown(run: RetestRun) -> str:
    """The report of ``paratz retest``."""
    lines = ["# Paratz re-test report", "", f"- Tool version: {__version__}", ""]
    if run.restore_by_hand:
        lines += ["## Restore by hand", "", *[f"- {r}" for r in run.restore_by_hand], ""]
    return "\n".join([*lines, *_retest_lines(run.results)])


def to_markdown(result: RunResult) -> str:
    lines = [
        "# Paratz scan report",
        "",
        f"- Tool version: {__version__}",
        f"- Target: `{result.target}`",
        f"- Authorized: {'yes' if result.authorized else 'NO'}",
        f"- Reason: {result.reason}",
        f"- Highest proven severity: {result.highest_severity}",
        "",
    ]
    if not result.authorized:
        lines += [
            (
                "> The target was refused because it is outside the authorized "
                "scope defined in the rules of engagement. Nothing was tested."
            ),
            "",
        ]
        return "\n".join(lines)

    lines += [
        "## Discovery",
        "",
        (
            "Starting from the target, Paratz crawled in-scope pages — following "
            "links and reading forms — to find more inputs to test. A GET form's "
            "fields are tested in the query string, a POST form's fields in the "
            "request body, and REST-style identifiers in a URL path segment (e.g. "
            "the `5` in `/product/5`). With a headless browser, pages that carry a "
            "script are also rendered: the links their scripts build and the "
            "XHR/fetch calls they make become inputs too (a POST a page sends on "
            "load is recorded, never sent while crawling)."
        ),
        "",
        f"- Pages fetched while crawling: {result.crawled_pages}",
        f"- Forms discovered: {result.discovered_forms}",
        (
            f"- Pages rendered in the browser: {result.rendered_pages} "
            f"(XHR/fetch calls captured: {result.captured_requests})"
        ),
        *(
            [
                (
                    f"- API specification: {result.spec_operations} operations read, "
                    f"{result.spec_points} inputs imported"
                )
            ]
            if result.spec_operations
            else []
        ),
        "",
        "### Candidate seed paths (in scope)",
        "",
        (
            "Conventional and model-suggested paths that passed the scope check and "
            "seeded the crawl. Those that exist were fetched; the rest returned "
            "nothing and were dropped."
        ),
        "",
    ]
    if result.endpoints:
        lines += [f"- `{e}`" for e in result.endpoints]
    else:
        lines.append("- (none)")
    lines += [
        "",
        f"Injection points tested: {result.injection_points_tested}"
        + (
            " (of which "
            + ", ".join(
                part
                for part in (
                    f"{result.body_points_tested} in a request body"
                    if result.body_points_tested
                    else "",
                    f"{result.json_points_tested} in a JSON request body"
                    if result.json_points_tested
                    else "",
                    f"{result.path_points_tested} in a URL path segment"
                    if result.path_points_tested
                    else "",
                )
                if part
            )
            + ")"
            if result.body_points_tested or result.json_points_tested or result.path_points_tested
            else ""
        ),
        f"IDOR probes tested: {result.idor_probes_tested}"
        + (
            " (of which "
            + ", ".join(
                part
                for part in (
                    f"{result.idor_query_probes_tested} against a discovered query parameter"
                    if result.idor_query_probes_tested
                    else "",
                    f"{result.idor_path_probes_tested} against a URL path segment"
                    if result.idor_path_probes_tested
                    else "",
                    f"{result.idor_body_probes_tested} against a request-body field"
                    if result.idor_body_probes_tested
                    else "",
                    f"{result.idor_json_probes_tested} against a JSON request-body field"
                    if result.idor_json_probes_tested
                    else "",
                )
                if part
            )
            + ")"
            if result.idor_query_probes_tested
            or result.idor_path_probes_tested
            or result.idor_body_probes_tested
            or result.idor_json_probes_tested
            else ""
        ),
        *(
            [
                f"Accounts logged in by Paratz (scripted login): {result.accounts_logged_in}"
                + (
                    f", sessions refreshed after expiring: {result.session_refreshes}"
                    if result.session_refreshes
                    else ""
                )
            ]
            if result.accounts_logged_in
            else []
        ),
        f"XSS points tested: {result.xss_points_tested}"
        + (
            f" ({result.xss_body_points_tested} in a POST request-body field)"
            if result.xss_body_points_tested
            else ""
        ),
        "",
    ]
    if not result.exploitation:
        lines += [
            "## Map only: nothing was attacked",
            "",
            (
                "The impact level was `off`: injection points were listed, but no "
                "attack was sent. The absence of findings proves nothing; scan again "
                "with impact level `moderate` (if authorized) to test them."
            ),
            "",
        ]
    if result.restore_by_hand:
        lines += [
            "## Restore by hand",
            "",
            (
                "Paratz changed these values for a test and could not confirm that it put "
                "them back. Check them now:"
            ),
            "",
            *[f"- {r}" for r in result.restore_by_hand],
            "",
        ]
    if result.retests:
        lines += ["## Findings of earlier runs", "", *_retest_lines(result.retests)]
    if result.mass_cells or result.mass_notes:
        lines += ["## Mass assignment", ""]
        if result.mass_cells:
            lines += [
                (
                    "Each account tried to set a protected field on its own object. A changed "
                    "value was put back unless the report says otherwise."
                ),
                "",
                "| Endpoint | Field | Account | Result |",
                "|---|---|---|---|",
                *[
                    f"| `PATCH {_cell(c.url)}` | {_cell(c.field)} | {_cell(c.account)} | "
                    f"{_cell(c.outcome + (f': {c.detail}' if c.detail else ''))} |"
                    for c in result.mass_cells
                ],
                "",
            ]
        if result.mass_notes:
            lines += ["Not tested:", "", *[f"- {n}" for n in result.mass_notes], ""]
    if result.access_cells or result.access_notes:
        lines += ["## Authorization matrix", ""]
        if result.access_cells:
            lines += [
                (
                    "Each role that the access rules leave out of a page requested that page "
                    "(`GET` only); `anonymous` is a request without credentials. "
                    "*Not concluded* is neither a finding nor a pass: check it by hand."
                ),
                "",
            ]
            lines += ["| Page | Role | Result |", "|---|---|---|"]
            lines += [
                f"| `{_cell(c.url)}` | {_cell(c.role)} | "
                f"{_cell(c.outcome + (f': {c.detail}' if c.detail else ''))} |"
                for c in result.access_cells
            ]
            lines.append("")
        if result.access_notes:
            lines += ["Not tested:", "", *[f"- {n}" for n in result.access_notes], ""]
    if result.graphql_cells or result.graphql_notes:
        lines += ["## GraphQL authorization", ""]
        if result.graphql_cells:
            lines += [
                (
                    "Only `query` operations were sent. *Not concluded* is neither a finding nor "
                    "a pass: check it by hand."
                ),
                "",
                "| Query or field | Read by | Result |",
                "|---|---|---|",
                *[
                    f"| `{_cell(c.what)}` | {_cell(c.who)} | "
                    f"{_cell(c.outcome + (f': {c.detail}' if c.detail else ''))} |"
                    for c in result.graphql_cells
                ],
                "",
            ]
        if result.graphql_notes:
            lines += ["Not tested:", "", *[f"- {_cell(n)}" for n in result.graphql_notes], ""]
    if result.spec_skipped:
        lines += [
            "## API operations and inputs not tested",
            "",
            (
                "The API specification declares these, but Paratz did not test them, so "
                "the absence of a finding there proves nothing:"
            ),
            "",
            *[f"- `{s}`" for s in result.spec_skipped],
            "",
        ]
    if result.source_operations or result.source_skipped:
        lines += _source_lines(result)
    if result.not_selected:
        lines += [
            "## Left out of the plan",
            "",
            (
                "These tests were not in the approved plan, so they did not run and "
                "the absence of a finding there proves nothing:"
            ),
            "",
            *[f"- `{t}`" for t in result.not_selected],
            "",
        ]
    if result.errors:
        lines += [
            "## Errors (scan incomplete)",
            "",
            (
                "These injection points could not be tested, so the absence of a "
                "finding there proves nothing:"
            ),
            "",
            *[f"- {e}" for e in result.errors],
            "",
        ]
    lines += [
        "## Proven findings",
        "",
    ]
    reportable = [f for f in result.findings if f.is_reportable]
    if reportable:
        for f in reportable:
            lines += [f"### {f.title} ({f.severity.value})", ""]
            meta: list[str] = []
            if f.confidence:
                meta.append(f"confidence {f.confidence:.2f}")
            if f.occurrences > 1:
                meta.append(f"{f.occurrences} detections merged")
            if meta:
                lines += [f"_{' · '.join(meta)}_", ""]
            lines += [
                f.description,
                "",
                "**Reproduction:**",
                "",
                f.reproduction or "(not recorded)",
                "",
                "**Remediation:**",
                "",
                f.remediation or "(not recorded)",
                "",
            ]
    else:
        lines += [
            (
                "No proven findings. Paratz only reports vulnerabilities it has "
                "demonstrated with a reproducible proof of concept; suspected-but-"
                "unproven candidates are never reported."
            ),
            "",
        ]
    return "\n".join(lines)
