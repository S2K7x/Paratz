"""Deterministic XSS validator (execution oracle via a headless browser).

Cross-site scripting is proven by **execution, not reflection**. The oracle asks
a :class:`~paratz.browser.base.BrowserProbe` to load the target with a payload
that calls a unique marker, ``window.__paratz_mark('<nonce>')``, and confirms the
flaw only when that marker actually fires — reproducibly, with a fresh nonce.

Each payload is built by Paratz from a fixed context template and calls only the
marker: it never contains attacker-controlled or destructive script, so a fired
marker is unambiguous proof that an injected script ran. A payload that is
escaped, placed in text, or otherwise inert never fires the marker, so a
properly-encoding endpoint stays negative.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from ..browser.base import BrowserProbe
from ..findings import Evidence
from .base import ValidationResult

# Placeholder the context templates carry; replaced with a per-attempt nonce.
MARK = "__MARK__"


@dataclass
class XssContext:
    name: str
    template: str  # a payload that calls __paratz_mark(MARK), nothing else


# The full catalog the model may select from, by name. Each template calls only
# the marker; Paratz never uses model-supplied payload text.
CATALOG: dict[str, str] = {
    "html-text": f"<script>window.__paratz_mark('{MARK}')</script>",
    "img-onerror": f"<img src=x onerror=\"window.__paratz_mark('{MARK}')\">",
    "svg-onload": f"<svg onload=\"window.__paratz_mark('{MARK}')\">",
    "body-onload": f"<body onload=\"window.__paratz_mark('{MARK}')\">",
    "attr-break-dq": f"\"><script>window.__paratz_mark('{MARK}')</script>",
    "attr-break-sq": f"'><script>window.__paratz_mark('{MARK}')</script>",
    "js-string-break": f"';window.__paratz_mark('{MARK}');//",
    "js-template-break": f"${{window.__paratz_mark('{MARK}')}}",
    "href-js": f"javascript:window.__paratz_mark('{MARK}')",
}

# Tried when nothing else is supplied: the highest-value, most general contexts.
_DEFAULT_NAMES = ["html-text", "img-onerror", "attr-break-dq"]


def default_contexts() -> list[XssContext]:
    return [XssContext(name, CATALOG[name]) for name in _DEFAULT_NAMES]


def context_by_name(name: str) -> XssContext | None:
    template = CATALOG.get(name)
    return XssContext(name, template) if template else None


def _nonce() -> str:
    return "pz" + secrets.token_hex(8)


class XssValidator:
    """Proves (or refutes) reflected XSS by in-browser execution.

    Like the IDOR validator it has its own signature (it drives a browser, not an
    HTTP client), while still returning the shared :class:`ValidationResult`.
    """

    vuln_class = "reflected_xss"
    cwe = "CWE-79"

    def validate(
        self,
        browser: BrowserProbe,
        url: str,
        param: str,
        baseline_value: str,
        contexts: list[XssContext] | None = None,
        headers: dict[str, str] | None = None,
    ) -> ValidationResult:
        for ctx in contexts or default_contexts():
            nonce = _nonce()
            payload = ctx.template.replace(MARK, nonce)
            first = browser.execute(url, {param: payload}, headers, nonce)
            if not first.executed:
                continue

            # Reproduce with a fresh nonce: a real XSS fires again.
            nonce2 = _nonce()
            payload2 = ctx.template.replace(MARK, nonce2)
            second = browser.execute(url, {param: payload2}, headers, nonce2)
            if not second.executed:
                continue

            evidence = [
                Evidence(
                    description=(
                        f"Payload in the {ctx.name!r} context executed in a headless "
                        f"browser: the injected marker fired for parameter {param!r}."
                    ),
                    request=f"GET {url} [{param}={payload}]",
                    response=f"marker {nonce} fired ({first.detail})",
                ),
                Evidence(
                    description="Reproduced: a second payload with a fresh marker also fired.",
                    request=f"GET {url} [{param}={payload2}]",
                    response=f"marker {nonce2} fired ({second.detail})",
                ),
            ]
            return ValidationResult(
                confirmed=True,
                technique=f"reflected XSS, in-browser execution ({ctx.name} context)",
                detail=(
                    f"Parameter {param!r} is vulnerable to cross-site scripting: a payload "
                    f"injected in the {ctx.name!r} context executed in a real browser "
                    f"(the injected marker fired), reproducibly. Proof is execution, not "
                    f"reflection."
                ),
                evidence=evidence,
            )

        return ValidationResult(
            confirmed=False,
            technique="reflected XSS, in-browser execution",
            detail=(
                f"No injected payload executed for parameter {param!r}; the value is "
                "escaped, inert, or not reflected into an executable context."
            ),
        )
