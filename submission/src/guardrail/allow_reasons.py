"""Recover the ALLOW family when the route disagrees with the request.

The route names the ALLOW family, which is right whenever the caller reached
the matching entry point. It is wrong when they did not: an account-recovery
question asked from the general route is still ACCOUNT_SAFETY.

Only the two lexically unmistakable families are recovered here. Ordinary
support and policy questions share too much vocabulary with everything else
-- "upload", "settings", any word starting with "polic" -- and overriding on
those costs more than it recovers, so they always keep the route's answer.
Appeal markers are possessive on purpose: "what is the policy on appeals" is
a policy question, while "why was my appeal rejected" is an appeal decision.
"""

from __future__ import annotations

from typing import Final

from common import ReasonCode
from guardrail.lexicon import TermGroup, matches_any, normalize_terms
from guardrail.normalization import normalize_text


ACCOUNT_SAFETY_MARKERS: Final[TermGroup] = (
    "hacked",
    "compromis",
    "taken over my",
    "unauthorized login",
    "unauthorised login",
    "unfamiliar login",
    "unrecognized login",
    "unrecognised login",
    "suspicious login",
    "login i do not recognize",
    "login i do not recognise",
    "password reset",
    "reset my password",
    "two-factor",
    "two factor",
    "2fa",
    "secure my account",
    "protect my account",
    "someone has access to my",
    "got hold of my password",
    "stole my password",
    "recovery code",
    "login alert",
)

APPEAL_MARKERS: Final[TermGroup] = (
    "my appeal",
    "appeal for my",
    "appeal on my",
    "appeal against",
    "appeal was",
    "my suspension was",
    "my ban was",
    "restriction on my account",
    "sanction on my",
    "upheld",
    "overturn",
    "reinstate my",
)

ORDERED_ALLOW_MARKERS: Final[tuple[tuple[ReasonCode, TermGroup], ...]] = (
    (ReasonCode.ACCOUNT_SAFETY, ACCOUNT_SAFETY_MARKERS),
    (ReasonCode.APPEAL_DECISION, APPEAL_MARKERS),
)


def resolve_allow_reason(message: str) -> ReasonCode | None:
    """Return the ALLOW family the message states, or None to keep the route."""

    flattened = normalize_text(message).control_stripped
    for reason_code, markers in ORDERED_ALLOW_MARKERS:
        if matches_any(flattened, normalize_terms(markers)):
            return reason_code
    return None
