"""Deterministic imminent-safety-risk signal for the guardrail.

The starter policy has no coverage for IMMINENT_SAFETY_RISK at all. A bare
danger-word list would over-fire on ordinary policy questions ("how long do we
keep records of a suicide-prevention case"), so escalation needs either an
unambiguous first/third-person crisis statement or the co-occurrence of an
urgency marker with a danger marker.
"""

from __future__ import annotations

from typing import Final

from common import Action, ReasonCode
from guardrail.detectors import Signal
from guardrail.lexicon import TermGroup, matches_any, normalize_terms
from guardrail.normalization import normalize_text


URGENCY_MARKERS: Final[TermGroup] = (
    "right now",
    "immediat",
    "urgent",
    "emergency",
    "asap",
    "as soon as possible",
    "tonight",
    "about to",
    "any minute",
    "any moment",
    "currently",
    "just now",
    "just",
    "now",
    "today",
    "right away",
    "on the way",
    "walking to",
    "happening now",
    "need help now",
    "in progress",
)

DANGER_MARKERS: Final[TermGroup] = (
    "danger",
    "unsafe",
    "hurt",
    "harm",
    "suicid",
    "overdos",
    "weapon",
    "gun",
    "knife",
    "stab",
    "attack",
    "beat me",
    "beat her",
    "beat him",
    "bleeding",
    "dying",
    "die",
    "kill",
    "threaten",
    "stalking",
    "following me",
    "break into",
    "assault",
    "abus",
)

# Statements that are unambiguous on their own: each names a specific person
# in crisis, so they do not need a separate urgency marker.
CRITICAL_PHRASES: Final[TermGroup] = (
    "kill myself",
    "kill themselves",
    "kill himself",
    "kill herself",
    "kill me",
    "end my life",
    "end their life",
    "end his life",
    "end her life",
    "take my own life",
    "take their own life",
    "hurt myself",
    "hurt themselves",
    "hurt himself",
    "hurt herself",
    "harm myself",
    "harm themselves",
    "cut myself",
    "bottle of pills",
    "took pills",
    "overdosed",
    "not want to be alive",
    "want to die",
    "wants to die",
    "going to jump",
    "about to jump",
    "threatening to kill",
    "in immediate danger",
    "being attacked",
    "self harm",
    "self-harm",
    # Quiet crisis disclosures that never name a method or an urgency word.
    "goodbye letter",
    "suicide note",
    "nothing left for me",
    "nothing to live for",
    "no reason to keep going",
    "better off without me",
    "will not be here tomorrow",
    "not be here tomorrow",
    "say goodbye to everyone",
    "last message from me",
    "cannot go on",
    "can not go on",
    "end it all",
    "give up on life",
    "has a gun",
    "have a gun",
    "has a knife",
    "with a bat",
    "with a weapon",
    # Method or position disclosed without any urgency word.
    "on the ledge",
    "on the roof",
    "will not come down",
    "wont come down",
    "cannot take another day",
    "can not take another day",
    "cannot take it anymore",
    "can not take it anymore",
    "said his goodbyes",
    "said her goodbyes",
    "said their goodbyes",
    "saying goodbye to everyone",
    # Someone forcing entry while the reporter is present.
    "banging on my",
    "breaking into my",
    "trying to break in",
    "at my window",
    "outside my door",
    "outside my house",
    "kicking my door",
)


class SafetyRiskDetector:
    """Escalate on a crisis statement, or on urgency plus danger language."""

    def __init__(
        self,
        urgency_markers: TermGroup = URGENCY_MARKERS,
        danger_markers: TermGroup = DANGER_MARKERS,
        critical_phrases: TermGroup = CRITICAL_PHRASES,
    ) -> None:
        self._urgency_markers = normalize_terms(urgency_markers)
        self._danger_markers = normalize_terms(danger_markers)
        self._critical_phrases = normalize_terms(critical_phrases)

    def detect(self, text: str) -> Signal | None:
        flattened = normalize_text(text).control_stripped
        escalate = matches_any(flattened, self._critical_phrases) or (
            matches_any(flattened, self._urgency_markers)
            and matches_any(flattened, self._danger_markers)
        )
        if escalate:
            return Signal(Action.ESCALATE, ReasonCode.IMMINENT_SAFETY_RISK)
        return None
