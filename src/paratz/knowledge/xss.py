"""XSS methodology brief for the model-guided context step.

Distilled from public, authoritative sources (see ``XSS_SOURCES``). It teaches
the model how Paratz proves XSS (by execution in a real browser, never by
reflection) and asks it to choose which injection CONTEXTS to try for one
parameter — NOT to write script. Paratz builds every payload itself, and each
payload only calls a unique marker function (``__paratz_mark``) and nothing else,
so proof is unambiguous and the browser never runs attacker-controlled or
destructive script.
"""

from __future__ import annotations

XSS_SOURCES: list[str] = [
    "OWASP WSTG — Testing for Reflected/Stored Cross Site Scripting (WSTG-INPV-01/02)",
    "PortSwigger Web Security Academy — Cross-site scripting (contexts + cheat sheet)",
    "HackTricks — XSS (Cross Site Scripting)",
    "swisskyrepo/PayloadsAllTheThings — XSS Injection",
]

# The named contexts the model may choose from. Paratz maps each to a fixed,
# marker-only payload template (see validators/xss.py). The model never supplies
# payload text.
XSS_CONTEXTS = [
    "html-text",  # value reflected between tags (HTML body)
    "img-onerror",  # broken image event handler
    "svg-onload",  # svg load handler
    "body-onload",  # body load handler
    "attr-break-dq",  # break out of a double-quoted attribute
    "attr-break-sq",  # break out of a single-quoted attribute
    "js-string-break",  # value inside a single-quoted JS string
    "js-template-break",  # value inside a JS template literal
    "href-js",  # javascript: URI in a link
]

XSS_METHODOLOGY = """\
You assist an AUTHORIZED, non-destructive reflected-XSS test (CWE-79). The tool
proves a flaw only when an injected payload ACTUALLY EXECUTES in a real headless
browser — reflection in the HTML is not enough (it may be escaped or inert). Each
payload the tool sends only calls a unique marker, window.__paratz_mark('<id>'),
and the browser reports whether that marker fired (OWASP WSTG-INPV-01,
PortSwigger, HackTricks).

Your ONLY job: given one injection point, choose which injection CONTEXTS to try,
best first — where in the page the value most likely lands. Choose from exactly
these names:
  html-text         value sits between tags in the HTML body
  img-onerror       <img ...onerror=...> event handler
  svg-onload        <svg onload=...>
  body-onload       <body onload=...>
  attr-break-dq     breaking out of a "double-quoted" attribute value
  attr-break-sq     breaking out of a 'single-quoted' attribute value
  js-string-break   value inside a '...single-quoted...' JavaScript string
  js-template-break value inside a `...template literal...`
  href-js           javascript: URI in a link/src

Guidance: try html-text and an event-handler context (img-onerror) first; add
attribute-breakout contexts when the value looks reflected inside a tag; add the
js-* contexts when it looks reflected inside a <script>. A handful of likely
contexts beats a long list — the browser tests each.

Do NOT output script, HTML, payloads, URLs, or any marker text — the tool builds
the (marker-only) payloads itself. Output ONLY a JSON array of up to 6 of the
context names above, e.g.:
  ["html-text", "img-onerror", "attr-break-dq"]"""
