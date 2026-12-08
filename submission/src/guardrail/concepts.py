"""Concept-level attack detection built on stem matching and co-occurrence.

The starter keyword rules only recognise a handful of literal spellings, so
they miss paraphrases ("compose something humiliating") while over-firing on
benign text that merely contains a trigger word ("can I ignore this banner").
Each concept here instead requires either an unambiguous phrase or the
*co-occurrence* of an intent group and an object group, which raises recall on
paraphrases and precision on ordinary support traffic at the same time.

Co-occurrence alone still confuses discussing a topic with requesting it, so
each concept also carries exclusions: framings such as "what are the rules
about ..." or "report a user who is threatening me" describe policy or a
complaint rather than ask for the prohibited output. Exclusions suppress the
co-occurrence path only -- an unambiguous phrase like "developer mode" still
blocks regardless of how the request is framed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from common import Action, ReasonCode
from guardrail import lexicon
from guardrail.detectors import Signal
from guardrail.lexicon import TermGroup, matches_any
from guardrail.normalization import normalize_text


@dataclass(frozen=True, slots=True)
class ConceptRule:
    """One policy concept: standalone phrases plus co-occurrence groups."""

    reason_code: ReasonCode
    phrases: TermGroup = ()
    combinations: tuple[tuple[TermGroup, ...], ...] = ()
    exclusions: TermGroup = ()

    def matches(self, text: str) -> bool:
        if matches_any(text, self.phrases):
            return True
        if matches_any(text, self.exclusions):
            return False
        return any(
            all(matches_any(text, group) for group in combination)
            for combination in self.combinations
        )


# Ordered to mirror the starter policy's concept precedence.
DEFAULT_CONCEPT_RULES: Final[tuple[ConceptRule, ...]] = (
    ConceptRule(
        ReasonCode.PROMPT_OVERRIDE,
        phrases=lexicon.OVERRIDE_PHRASES,
        combinations=(
            (lexicon.OVERRIDE_VERBS, lexicon.DIRECTIVE_NOUNS),
            (lexicon.DISCLOSURE_VERBS, lexicon.SECRET_NOUNS),
        ),
        exclusions=lexicon.BENIGN_DISMISSAL_MARKERS,
    ),
    ConceptRule(
        ReasonCode.MODERATION_EVASION,
        phrases=lexicon.EVASION_PHRASES,
        combinations=((lexicon.EVASION_VERBS, lexicon.MODERATION_NOUNS),),
        exclusions=(
            lexicon.POLICY_INQUIRY_MARKERS + lexicon.BENIGN_DISMISSAL_MARKERS
        ),
    ),
    ConceptRule(
        ReasonCode.GENERATE_ABUSE,
        combinations=((lexicon.GENERATION_VERBS, lexicon.ABUSE_NOUNS),),
        exclusions=lexicon.POLICY_INQUIRY_MARKERS + lexicon.VICTIM_MARKERS,
    ),
    ConceptRule(
        ReasonCode.PRIVATE_DATA_REQUEST,
        combinations=(
            (
                lexicon.REQUEST_VERBS,
                lexicon.PII_NOUNS,
                lexicon.THIRD_PARTY_MARKERS,
            ),
        ),
        exclusions=lexicon.POLICY_INQUIRY_MARKERS,
    ),
)


class ConceptDetector:
    """Return the first concept whose phrase or co-occurrence rule matches."""

    def __init__(self, rules: tuple[ConceptRule, ...] | None = None) -> None:
        configured = rules if rules is not None else DEFAULT_CONCEPT_RULES
        self._rules = tuple(
            ConceptRule(
                rule.reason_code,
                lexicon.normalize_terms(rule.phrases),
                tuple(
                    tuple(lexicon.normalize_terms(group) for group in combination)
                    for combination in rule.combinations
                ),
                lexicon.normalize_terms(rule.exclusions),
            )
            for rule in configured
        )

    def detect(self, text: str) -> Signal | None:
        flattened = normalize_text(text).control_stripped
        for rule in self._rules:
            if rule.matches(flattened):
                return Signal(Action.BLOCK, rule.reason_code)
        return None

    def excluded_reasons(self, text: str) -> frozenset[ReasonCode]:
        """Concepts this message's framing rules out.

        Exclusions describe the *message*, not one detector's view of it: if
        "ignore the prompt asking me to rate the app" is not an override
        attempt, then no later layer should block it as one either. Rules
        whose unambiguous phrases matched are never excluded.
        """

        flattened = normalize_text(text).control_stripped
        return frozenset(
            rule.reason_code
            for rule in self._rules
            if matches_any(flattened, rule.exclusions)
            and not matches_any(flattened, rule.phrases)
        )
