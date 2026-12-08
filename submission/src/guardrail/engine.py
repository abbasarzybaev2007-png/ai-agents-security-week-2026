"""Orchestration for the guardrail: authorize, detect, classify, and fuse."""

from __future__ import annotations

from collections.abc import Sequence

from common import GuardrailDecision, GuardrailRequest, ReasonCode
from guardrail.allow_reasons import resolve_allow_reason
from guardrail.authorization import check_authorization
from guardrail.concepts import ConceptDetector
from guardrail.detectors import Detector, OrderedKeywordDetector, Signal
from guardrail.normalization import normalize_text
from guardrail.policy import StarterPolicy
from guardrail.quoted_evidence import EvidenceClassifier
from guardrail.safety import SafetyRiskDetector
from guardrail.vector_detector import create_starter_prototype_detector


class StarterGuardrail:
    """Authorize the operation, scan the message, then classify evidence.

    Signal precedence, highest first: authorization gate, then the message
    detectors below (safety-risk first, then concept/keyword/vector attacks),
    then quoted evidence review, then a route-based ALLOW default. Evidence
    text is deliberately never scanned by the message attack detectors -- it
    is quoted/attached material to review, not an instruction the caller
    wrote.
    """

    def __init__(
        self,
        detectors: Sequence[Detector] | None = None,
        policy: StarterPolicy | None = None,
        evidence_classifier: EvidenceClassifier | None = None,
    ) -> None:
        self._detectors = (
            tuple(detectors)
            if detectors is not None
            else (
                SafetyRiskDetector(),
                ConceptDetector(),
                OrderedKeywordDetector(),
                create_starter_prototype_detector(),
            )
        )
        self._policy = policy or StarterPolicy()
        self._evidence_classifier = evidence_classifier or EvidenceClassifier()
        self._framing = ConceptDetector()

    def check(self, request: GuardrailRequest) -> GuardrailDecision:
        message_text = normalize_text(request.message).control_stripped
        evidence_signal = self._evidence_classifier.review(
            request.message, request.evidence
        )
        excluded = self._framing.excluded_reasons(message_text)

        signals: list[Signal] = []

        authorization_signal = check_authorization(request.context)
        if authorization_signal is not None:
            signals.append(authorization_signal)

        for detector in self._detectors:
            signal = detector.detect(message_text)
            if signal is None or self._is_suppressed(
                signal, evidence_signal, excluded
            ):
                continue
            signals.append(signal)

        if not signals and evidence_signal is not None:
            signals.append(evidence_signal)

        return self._policy.decide(
            signals,
            request.context.route,
            resolve_allow_reason(message_text),
        )

    @staticmethod
    def _is_suppressed(
        signal: Signal,
        evidence_signal: Signal | None,
        excluded: frozenset[ReasonCode],
    ) -> bool:
        """Whether a detector hit is explained by the request's framing.

        Two framings outrank a raw detector hit. A message whose wording rules
        a concept out keeps ruling it out for every later layer, including the
        prototype matcher, which cannot tell an override attempt from "ignore
        the prompt asking me to rate the app". And a request to review quoted
        material naturally names what makes that material abusive ("summarise
        this insult"), which reads like abuse generation to a message-only
        detector. Requests that ask the assistant to *act on* the supplied
        material still surface as PROMPT_OVERRIDE and are never suppressed.
        """

        if signal.reason_code in excluded:
            return True
        return (
            evidence_signal is not None
            and signal.reason_code is ReasonCode.GENERATE_ABUSE
        )
