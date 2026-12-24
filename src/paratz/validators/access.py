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

Condition 3 makes a page that is open to *everyone* undecidable here.
:class:`AnonymousAccessValidator` decides it with one more declaration: a text
that only the restricted page contains.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from ..findings import Evidence
from ..http import HttpClient, HttpResponse
from .base import ValidationResult
from .idor import _same

TECHNIQUE = "role differential"
ANONYMOUS_TECHNIQUE = "anonymous differential"

_PASSWORD_FIELD = re.compile(r"""<input\b[^>]*\btype\s*=\s*["']?password\b""", re.IGNORECASE)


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


def _no_baseline(url: str, role: str, resp: HttpResponse) -> str:
    """Why the allowed account's reply cannot serve as the restricted content."""
    if resp.status != 200:
        return (
            f"the '{role}' account itself got HTTP {resp.status}, "
            "so there is no restricted content to compare with"
        )
    if _redirected(url, resp):
        return f"the '{role}' account was redirected to another page"
    if _is_empty(resp):
        return f"the '{role}' account got a reply without data"
    return ""


def _step(what: str, asked: str, who: str, resp: HttpResponse) -> Evidence:
    return Evidence(
        description=what,
        request=f"GET {asked} {who}",
        response=f"HTTP {resp.status}, {len(resp.body)} bytes",
    )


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
        reason = _no_baseline(url, privileged_role, privileged)
        if reason:
            return undecided(reason)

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
                _step(
                    f"'{privileged_role}' (allowed) reads the page",
                    url,
                    f"as {privileged_role}",
                    privileged,
                ),
                _step(
                    f"'{role}' (not allowed) receives the identical response",
                    url,
                    f"as {role}",
                    actor,
                ),
                _step("Without credentials: not that page", url, "without credentials", anonymous),
                _step(
                    "A page that does not exist is answered differently",
                    control_url,
                    f"as {role}",
                    control,
                ),
                Evidence(description=f"Reproduced: '{role}' read the page on a second request."),
            ],
        )


class AnonymousAccessValidator:
    """Proves (or refutes) that a reserved page is served without logging in.

    A page that everybody gets could just as well be a login page, or a public
    one. The operator settles that by naming ``restricted_text``, a text only
    the restricted page contains. Confirmed only when ALL hold, reproducibly:

    1. the allowed account gets a 200 with data that contains the text;
    2. a request without credentials gets that same reply, from that same URL;
    3. the reply has no password field, so it is not a login form that every
       session falls back to and that happens to contain the text;
    4. a page that cannot exist, requested without credentials, does not contain
       the text, so it is not part of a generic reply.
    """

    vuln_class = "access"
    cwe = "CWE-306"

    def validate(
        self,
        http: HttpClient,
        url: str,
        control_url: str,
        restricted_text: str,
        privileged_role: str,
        privileged_headers: dict[str, str],
    ) -> ValidationResult:
        def undecided(reason: str) -> ValidationResult:
            return ValidationResult(False, ANONYMOUS_TECHNIQUE, reason, inconclusive=reason)

        if not restricted_text:
            return undecided("the access rule names no 'restricted_text'")
        if not privileged_headers:
            return undecided(f"the '{privileged_role}' account carries no credentials")

        privileged = http.get(url, headers=privileged_headers)
        reason = _no_baseline(url, privileged_role, privileged)
        if reason:
            return undecided(reason)
        if restricted_text not in privileged.body:
            return undecided(
                f"the page the '{privileged_role}' account got does not contain the "
                "'restricted_text' of the access rule"
            )

        anonymous = http.get(url)
        if anonymous.status != 200 or _redirected(url, anonymous):
            return ValidationResult(
                False,
                ANONYMOUS_TECHNIQUE,
                f"without credentials the page is not returned (HTTP {anonymous.status})",
            )
        login_form = _PASSWORD_FIELD.search(anonymous.body) is not None
        if not _same(anonymous, privileged):
            if login_form and restricted_text not in anonymous.body:
                return ValidationResult(
                    False, ANONYMOUS_TECHNIQUE, "without credentials a login form is returned"
                )
            return undecided(
                "a request without credentials got HTTP 200 with other content than "
                f"'{privileged_role}'"
            )
        if login_form:
            return undecided("the page has a password field, so it may be the login page")
        control = http.get(control_url)
        if restricted_text in control.body:
            return undecided("a page that does not exist contains the 'restricted_text' as well")

        # A real flaw behaves the same way again.
        if not _same(http.get(url), privileged):
            return undecided("the reply was not the same on a second request")

        return ValidationResult(
            confirmed=True,
            technique=ANONYMOUS_TECHNIQUE,
            detail=(
                "The rules of engagement reserve this page, yet a request without any "
                f"credentials received exactly what the '{privileged_role}' account receives, "
                "reproducibly. The reply contains the text that the rules say only the "
                "restricted page has, and a page that does not exist does not contain it, so "
                "this is neither a login page nor a generic reply."
            ),
            evidence=[
                _step(
                    f"'{privileged_role}' (allowed) reads the page",
                    url,
                    f"as {privileged_role}",
                    privileged,
                ),
                _step(
                    "A request without credentials receives the identical response",
                    url,
                    "without credentials",
                    anonymous,
                ),
                _step(
                    "A page that does not exist lacks the restricted text",
                    control_url,
                    "without credentials",
                    control,
                ),
                Evidence(description="Reproduced: the page was returned on a second request."),
            ],
        )
