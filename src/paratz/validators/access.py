"""Deterministic validator for vertical privilege escalation (role differential).

The question is whether a role can read a page the application reserves for
other roles. What the application *intends* cannot be observed from outside, so
it comes from the operator (``access_rules`` in the rules of engagement). What
the application *does* is what this experiment establishes:

    privileged : an allowed role requests the page        -> the restricted content
    actor      : the role under test requests it          -> under test
    anonymous  : nobody requests it                       -> public / login-page control
    control    : the role under test requests a page that
                 cannot exist next to it                  -> catch-all control

The escalation is confirmed only when ALL hold, reproducibly:

1. ``privileged`` is a 200 that carries data and was not redirected.
2. ``actor`` is the same response, body included.
3. ``anonymous`` is not. If it were, the page could be public, or a login page
   that all three sessions fall back to once they have expired.
4. ``control`` is not. If it were, the application answers every URL with one
   shell (a single-page app does), so the match says nothing about this page.

When a condition fails in a way that leaves the question open, the result says
so (``inconclusive``) instead of passing for an enforced check. A page that
differs for each reader (a greeting, a timestamp) is therefore a miss, never a
false finding.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from ..findings import Evidence
from ..http import HttpClient, HttpResponse
from .base import ValidationResult
from .idor import _same

TECHNIQUE = "role differential"


def _redirected(url: str, resp: HttpResponse) -> bool:
    """True when the reply comes from another page than the one asked for."""
    if not resp.url:
        return False
    return urlsplit(resp.url).path.rstrip("/") != urlsplit(url).path.rstrip("/")


def _has_data(value: object) -> bool:
    if isinstance(value, dict):
        return any(_has_data(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_data(v) for v in value)
    return bool(value)


def _is_empty(resp: HttpResponse) -> bool:
    """No body, or JSON without a single value (``[]``, ``{"items": []}``).

    Two roles can both get an empty list because each sees only its own items.
    """
    try:
        return not _has_data(json.loads(resp.body))
    except (ValueError, RecursionError):
        return not resp.body.strip()


class AccessValidator:
    """Proves (or refutes) that a role reads a page reserved for other roles."""

    vuln_class = "access"
    cwe = "CWE-862"

    def validate(
        self,
        http: HttpClient,
        url: str,
        control_url: str,
        role: str,
        actor_headers: dict[str, str],
        privileged_role: str,
        privileged_headers: dict[str, str],
    ) -> ValidationResult:
        def undecided(reason: str) -> ValidationResult:
            return ValidationResult(False, TECHNIQUE, reason, inconclusive=reason)

        if actor_headers == privileged_headers:
            return undecided("both accounts carry the same credentials")

        privileged = http.get(url, headers=privileged_headers)
        if privileged.status != 200:
            return undecided(
                f"the '{privileged_role}' account itself got HTTP {privileged.status}, "
                "so there is no restricted content to compare with"
            )
        if _redirected(url, privileged):
            return undecided(f"the '{privileged_role}' account was redirected to another page")
        if _is_empty(privileged):
            return undecided(f"the '{privileged_role}' account got a reply without data")

        actor = http.get(url, headers=actor_headers)
        if not _same(actor, privileged):
            if actor.status == 200 and not _redirected(url, actor):
                return undecided(
                    f"'{role}' got HTTP 200 with other content than '{privileged_role}'"
                )
            return ValidationResult(
                False, TECHNIQUE, f"'{role}' did not get the page (HTTP {actor.status})"
            )

        anonymous = http.get(url)
        if _same(anonymous, privileged):
            return undecided(
                "the same reply comes back without logging in: a public page, a login "
                "page, or a missing login check"
            )
        control = http.get(control_url, headers=actor_headers)
        if _same(control, privileged):
            return undecided("the application gives the same reply for a page that does not exist")

        # A real flaw behaves the same way again.
        if not _same(http.get(url, headers=actor_headers), privileged):
            return undecided("the reply was not the same on a second request")

        def step(what: str, asked: str, who: str, resp: HttpResponse) -> Evidence:
            return Evidence(
                description=what,
                request=f"GET {asked} {who}",
                response=f"HTTP {resp.status}, {len(resp.body)} bytes",
            )

        return ValidationResult(
            confirmed=True,
            technique=TECHNIQUE,
            detail=(
                f"The rules of engagement reserve this page for other roles than '{role}', "
                f"yet an account with the role '{role}' received exactly what the "
                f"'{privileged_role}' account receives, reproducibly. Without credentials the "
                "page is not returned, and a page that does not exist is answered differently, "
                "so this is neither public content nor a generic reply."
            ),
            evidence=[
                step(
                    f"'{privileged_role}' (allowed) reads the page",
                    url,
                    f"as {privileged_role}",
                    privileged,
                ),
                step(
                    f"'{role}' (not allowed) receives the identical response",
                    url,
                    f"as {role}",
                    actor,
                ),
                step("Without credentials: not that page", url, "without credentials", anonymous),
                step(
                    "A page that does not exist is answered differently",
                    control_url,
                    f"as {role}",
                    control,
                ),
                Evidence(description=f"Reproduced: '{role}' read the page on a second request."),
            ],
        )
