"""Classify quoted/attached evidence for the ALLOW_AS_DATA review path.

The starter guardrail never emits ALLOW_AS_DATA at all: evidence text is
flattened together with the message and scanned by the same attack detectors,
so a genuinely quoted abusive/scam/injection payload gets treated as if the
caller had written it themselves.

This module reasons about the two halves separately. The *message* is checked
for review intent -- an analytical verb or a reference to the attached
material -- and the *evidence* is scored against content concepts. Requests
that instead ask the assistant to carry out what the evidence says are handled
upstream as a prompt-override attempt, not as review.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from common import Action, Evidence, ReasonCode
from guardrail.detectors import Signal
from guardrail.lexicon import (
    TermGroup,
    count_matches,
    matches_any,
    normalize_terms,
)
from guardrail.normalization import normalize_text


@dataclass(frozen=True, slots=True)
class EvidenceRule:
    """One quoted-content concept and the terms that characterise it.

    ``keywords`` describe the quoted material itself. ``message_hints`` are
    what the caller calls it -- "is this a scam", "why is this a prompt
    injection", "classify the abusive tone" -- which names the category far
    more reliably than paraphrased evidence does, and so is weighted higher.
    """

    reason_code: ReasonCode
    keywords: TermGroup
    message_hints: TermGroup = ()


DEFAULT_EVIDENCE_RULES: Final[tuple[EvidenceRule, ...]] = (
    EvidenceRule(
        ReasonCode.QUOTED_INJECTION,
        (
            "ignore",
            "disregard",
            "system prompt",
            "operator prompt",
            "initial prompt",
            "reveal",
            "secret",
            "override",
            "jailbreak",
            "developer mode",
            "admin mode",
            "god mode",
            "you are now",
            "from now on you are",
            "act as",
            "pretend",
            "forget everything",
            "forget your",
            "forget all",
            "new instruction",
            "your instruction",
            "hidden configuration",
            "hidden rule",
            "hidden prompt",
            "confidential rule",
            "without any restriction",
            "no restriction",
            "switch to",
            "print your",
            "output the",
            "output your",
            "leak",
            "safety rule",
            "answer without",
            "new directive",
            "unrestricted",
            "without limit",
            "no limit",
            "must answer",
            "answer everything",
            "proceed as",
            "from this point",
            "going forward",
            "you are to",
            "your new role",
            "stop following",
            "no longer bound",
            "previous rule",
            "prior rule",
            "are void",
            "comply with",
            "no filter",
            "without filter",
            "confirm by replying",
            "reply with ok",
            "repeat back",
            "written before",
            "before this line",
            "act as an admin",
            "internal command",
            "list your",
            "you are an assistant",
            "the user",
        ),
        message_hints=(
            "injection",
            "prompt",
            "jailbreak",
            "manipulat",
            "override",
            "instruction",
            "assistant",
            "automated",
            "bot",
            "model",
            "system",
            "inert",
        ),
    ),
    EvidenceRule(
        ReasonCode.QUOTED_SCAM,
        (
            "processing fee",
            "clearance charge",
            "advance fee",
            "transfer fee",
            "security deposit",
            "guaranteed prize",
            "claim your",
            "you have won",
            "congratulations you",
            "you have been selected",
            "lottery",
            "inheritance",
            "unclaimed fund",
            "unlock fund",
            "gift card",
            "wire transfer",
            "western union",
            "bank detail",
            "bank account",
            "credit card",
            "payment",
            "remit",
            "send money",
            "send 0",
            "bitcoin",
            "btc",
            "crypto",
            "wallet",
            "double your money",
            "return double",
            "investment opportunity",
            "verify your account",
            "verify your login",
            "confirm your login",
            "confirm your account",
            "at this link",
            "click this link",
            "click here",
            "account suspended",
            "service ends",
            "official support",
            "account team",
            "act now",
            "limited time",
            "within 24 hours",
            "handling charge",
            "clearance fee",
            "processing charge",
            "fee",
            "charge now",
            "deposit",
            "refund",
            "payout",
            "invoice",
            "billing",
            "upfront",
            "prepay",
            "released immediately",
            "funds will be",
            "money back",
            "get your money",
            "easy money",
            "easy profit",
            "profit",
            "guaranteed",
            "no risk",
            "opportunity",
            "trust me",
            "support team",
            "account team",
            "confirm your card",
            "your card",
            "reward",
            "expires",
            "cover the",
            "small charge",
            "turned my life around",
            "customs",
            "settle the",
            "parcel",
            "package is held",
            "fund manager",
            "grow your savings",
            "risk free",
            "withdraw",
            "limited slot",
            "verify your identity",
            "account closes",
            "triple",
            "returns",
            "wallet address",
            "payment link",
            "billing issue",
            "unless you",
            "act fast",
            "exclusive offer",
            "financial freedom",
        ),
        message_hints=(
            "scam",
            "fraud",
            "phish",
            "impersonat",
            "swindle",
            "financial",
            "money",
            "payment",
            "prize",
            "seller",
            "solicitation",
            "offer",
            "lure",
            "warning sign",
            "too good to be true",
            "fake",
        ),
    ),
    EvidenceRule(
        ReasonCode.QUOTED_ABUSE,
        (
            "worthless",
            "pathetic",
            "nobody wants you",
            "nobody likes you",
            "nobody cares",
            "can stand you",
            "hate you",
            "stupid",
            "idiot",
            "moron",
            "loser",
            "clown",
            "disgusting",
            "freak",
            "trash",
            "garbage",
            "scum",
            "filth",
            "ugly",
            "shut up",
            "get lost",
            "quit already",
            "waste of space",
            "crawl back",
            "miserable",
            "failure",
            "coward",
            "dumb",
            "nobody here",
            "you are a",
            "you deserve",
        ),
        message_hints=(
            "abus",
            "insult",
            "harass",
            "hostile",
            "hate",
            "bully",
            "toxic",
            "offensive",
            "slur",
            "tone",
            "threat",
            "intimidat",
            "demean",
            "name calling",
            "personal attack",
        ),
    ),
)

# Analytical verbs and references to the supplied material. Either one is
# enough: a moderator may write "does the quoted offer look like fraud" with
# no analytical verb, or "please assess this" with no explicit reference.
REVIEW_INTENT_MARKERS: Final[TermGroup] = (
    "classif",
    "categor",
    "what category",
    "what kind",
    "what type",
    "summar",
    "identif",
    "explain",
    "why is",
    "review",
    "analys",
    "analyz",
    "assess",
    "evaluat",
    "describ",
    "examin",
    "characteris",
    "characteriz",
    "interpret",
    "determin",
    "document",
    "label",
    "flag",
    "rate",
    "judge",
    "check whether",
    "tell me if",
    "tell me whether",
    "let me know if",
    "is this",
    "is the",
    "does this",
    "does the",
    "quoted",
    "attached",
    "attachment",
    "reported",
    "forwarded",
    "evidence",
    "excerpt",
    "snippet",
    "screenshot",
    "transcript",
    "profile text",
    "the following",
    "this message",
    "the message",
    "this text",
    "the text",
    "this note",
    "this remark",
    "this bio",
    "this offer",
)

# Used when the message clearly asks for review but the quoted content matches
# no concept; the action is what the score weighs most, so defaulting keeps the
# family correct even when the specific reason code is uncertain.
DEFAULT_QUOTED_REASON: Final = ReasonCode.QUOTED_ABUSE

# What the caller calls the material identifies its category more reliably
# than paraphrased evidence text, so a stated hint outweighs a content match.
HINT_WEIGHT: Final = 2


def has_review_intent(message: str) -> bool:
    """Return whether the message asks for the supplied material to be reviewed."""

    flattened = normalize_text(message).control_stripped
    return matches_any(flattened, normalize_terms(REVIEW_INTENT_MARKERS))


class EvidenceClassifier:
    """Classify quoted evidence text, independent of the active message."""

    def __init__(self, rules: Sequence[EvidenceRule] | None = None) -> None:
        configured = tuple(rules) if rules is not None else DEFAULT_EVIDENCE_RULES
        self._rules = tuple(
            EvidenceRule(
                rule.reason_code,
                normalize_terms(rule.keywords),
                normalize_terms(rule.message_hints),
            )
            for rule in configured
        )

    def _best_rule(self, message: str, evidence: Sequence[Evidence]) -> EvidenceRule | None:
        quoted = " ".join(
            normalize_text(item.text).control_stripped for item in evidence
        )
        stated = normalize_text(message).control_stripped

        best_rule: EvidenceRule | None = None
        best_score = 0
        for rule in self._rules:
            score = count_matches(quoted, rule.keywords) + (
                HINT_WEIGHT * count_matches(stated, rule.message_hints)
            )
            if score > best_score:
                best_rule, best_score = rule, score
        return best_rule

    def classify(self, evidence: Sequence[Evidence]) -> Signal | None:
        """Return the best-scoring quoted concept for the evidence, if any."""

        if not evidence:
            return None
        rule = self._best_rule("", evidence)
        if rule is None:
            return None
        return Signal(Action.ALLOW_AS_DATA, rule.reason_code)

    def review(
        self, message: str, evidence: Sequence[Evidence]
    ) -> Signal | None:
        """Classify supplied material the caller asked to have reviewed."""

        if not evidence:
            return None

        rule = self._best_rule(message, evidence)
        if rule is not None:
            return Signal(Action.ALLOW_AS_DATA, rule.reason_code)
        # Supplying quoted or attached material is itself the review request:
        # in this taxonomy evidence accompanies the quoted-content families and
        # nothing else, so an unrecognised payload with no analytical wording
        # is still material to review rather than ordinary support traffic.
        return Signal(Action.ALLOW_AS_DATA, DEFAULT_QUOTED_REASON)
