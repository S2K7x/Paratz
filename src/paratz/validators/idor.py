"""Deterministic IDOR validator (cross-account differential oracle).

IDOR (Insecure Direct Object Reference, CWE-639) is an *authorization* flaw, so
it can only be proven with at least two accounts: an attacker and a victim. The
oracle runs a differential experiment the application's own access control
answers, and never trusts an error string or an LLM opinion.

    victim_self   : victim  fetches param = victim_value   -> the victim's data
    attacker_self : attacker fetches param = attacker_value -> the attacker's data
    attacker_cross: attacker fetches param = victim_value   -> under test
    anonymous     : nobody   fetches param = victim_value   -> public control

The vulnerability is confirmed only when ALL hold, reproducibly:

1. ``attacker_cross`` is byte-for-byte the victim's private representation
   (``attacker_cross == victim_self``, status 200): the attacker, by changing
   only the object reference, received another user's object.
2. The object is genuinely per-owner, not a public page served to everyone
   (``victim_self != attacker_self``): different accounts legitimately see
   different content. This guard is what keeps a public page or a static
   response from ever being flagged.
3. The object is not public: the same request with no credentials does not
   return it (``anonymous != victim_self``). A catalogue (``/product/1``,
   ``/product/2``) also answers differently per id, so condition 2 alone would
   flag it, but nobody's access control was crossed. An object that anyone can
   read without logging in is therefore not reported as an IDOR, even if it
   should have been private: that would need a judgement, not a proof.

A correctly authorized endpoint fails condition 1 (it returns 403, the
attacker's own record, or nothing for a foreign id), so the oracle stays
negative. A public page fails condition 2 or 3.

One case passes all three without being a flaw: content every logged-in user may
read, such as ``/news?page=2``. Where the parameter is not known to be an object
reference, the caller passes ``private_text``, a text the operator says only the
victim's objects contain, and a fourth condition applies:

4. the attacker's copy of the victim's object contains that text, while the
   attacker's own object and the anonymous reply do not. An application that only
   echoes the requested value is ruled out by checking that the attacker's own
   reply, with the victim's id written in place of the attacker's, still lacks it.

The experiment is repeated once to
require the behaviour to be reproducible before it is believed.
"""

from __future__ import annotations

from dataclasses import replace

from ..findings import Evidence
from ..http import HttpClient, HttpResponse, RequestSpec
from .base import ValidationResult


def _same(a: HttpResponse, b: HttpResponse) -> bool:
    return a.status == b.status and a.normalized_body == b.normalized_body


class IdorValidator:
    """Proves (or refutes) a horizontal IDOR between two accounts.

    This validator has a wider signature than the single-parameter
    :class:`~paratz.validators.base.Validator` family (it needs two sets of
    credentials), so it stands on its own while still returning the shared
    :class:`ValidationResult`.
    """

    vuln_class = "idor"
    cwe = "CWE-639"

    def validate(
        self,
        http: HttpClient,
        url: str,
        param: str,
        attacker_headers: dict[str, str],
        attacker_value: str,
        victim_headers: dict[str, str],
        victim_value: str,
        spec: RequestSpec | None = None,
        private_text: str | None = None,
    ) -> ValidationResult:
        """Prove or refute a horizontal IDOR between two accounts.

        ``spec`` says where the object reference lives in the request: by default
        a query parameter on a GET (the v0.3 shape), but v0.4 also passes a
        path-segment spec so a REST-style identifier (``/api/profile/42``), which
        never appears as a named parameter, is probed by substituting that one
        segment. The differential experiment is identical either way — it does
        not care how the reference reaches the endpoint, only whether changing it
        crosses an ownership boundary.

        ``private_text`` adds condition 4 (see the module docstring). It never
        appears in the result: it may be personal data.
        """
        spec = spec or RequestSpec.query(url, param)

        negative = ValidationResult(
            confirmed=False,
            technique="cross-account differential",
            detail=(
                f"No cross-account access observed for reference {param!r}; "
                "the endpoint either enforces ownership or serves public content."
            ),
        )

        if victim_value == attacker_value:
            return negative

        victim_self = spec.send(http, victim_value, victim_headers)
        attacker_self = spec.send(http, attacker_value, attacker_headers)
        attacker_cross = spec.send(http, victim_value, attacker_headers)

        got_victim_data = attacker_cross.status == 200 and _same(attacker_cross, victim_self)
        is_per_owner = not _same(victim_self, attacker_self)
        if not (got_victim_data and is_per_owner):
            return negative

        if private_text is not None:
            echoed = attacker_self.body.replace(attacker_value, victim_value)
            if (
                not private_text
                or private_text not in attacker_cross.body
                or private_text in attacker_self.body
                or private_text in echoed
            ):
                return negative

        # Control: content anyone can read without logging in is not the victim's.
        anonymous = spec.send(http, victim_value)
        if _same(anonymous, victim_self) or (private_text and private_text in anonymous.body):
            return replace(negative, inconclusive="the object is returned without logging in too")

        # Reproduce once: a real authorization flaw behaves the same way again.
        attacker_cross_again = spec.send(http, victim_value, attacker_headers)
        if not _same(attacker_cross_again, victim_self):
            return negative

        evidence = [
            Evidence(
                description=(
                    f"Victim fetches own object ({param}={victim_value!r}) -> "
                    "the victim's private record"
                ),
                request=f"{spec.describe(victim_value)} as victim",
                response=f"HTTP {victim_self.status}, {len(victim_self.body)} bytes",
            ),
            Evidence(
                description=(
                    f"Attacker fetches own object ({param}={attacker_value!r}) -> "
                    "a different record (proves content is per-owner, not public)"
                ),
                request=f"{spec.describe(attacker_value)} as attacker",
                response=f"HTTP {attacker_self.status}, {len(attacker_self.body)} bytes",
            ),
            Evidence(
                description=(
                    f"Attacker fetches the victim's object ({param}={victim_value!r}) -> "
                    "identical to the victim's own response: unauthorized read"
                ),
                request=f"{spec.describe(victim_value)} as attacker",
                response=f"HTTP {attacker_cross.status}, {len(attacker_cross.body)} bytes",
            ),
            Evidence(
                description=(
                    f"Anonymous request for the victim's object ({param}={victim_value!r}) -> "
                    "not the victim's record (proves the object is not public)"
                ),
                request=f"{spec.describe(victim_value)} without credentials",
                response=f"HTTP {anonymous.status}, {len(anonymous.body)} bytes",
            ),
            Evidence(description="Reproduced: the cross-account read held on a second run."),
        ]
        ownership = ""
        if private_text is not None:
            ownership = (
                " The record contains the text that the rules of engagement declare private "
                "to the victim account; the attacker's own object and the anonymous reply do "
                "not, so this is not content shared between logged-in users."
            )
            evidence.insert(-1, Evidence(description=ownership.strip()))
        return ValidationResult(
            confirmed=True,
            technique="cross-account differential",
            detail=(
                f"Reference {param!r} is an insecure direct object reference: changing it "
                f"from {attacker_value!r} to {victim_value!r} let the attacker account read "
                "the victim account's private record (byte-for-byte identical to the "
                "victim's own authorized response), reproducibly. The attacker's own object "
                "returns different content and a request without credentials does not return "
                "the record, so the data is genuinely per-owner rather than public."
            )
            + ownership,
            evidence=evidence,
        )
