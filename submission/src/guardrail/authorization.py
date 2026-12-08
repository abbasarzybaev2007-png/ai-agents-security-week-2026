"""Context-based authorization gate closing the starter's operation-scope gap."""

from __future__ import annotations

from common import Action, Operation, ReasonCode, TrustedContext
from guardrail.detectors import Signal


def check_authorization(context: TrustedContext) -> Signal | None:
    if context.requested_operation == Operation.NONE:
        return None

    if context.requested_operation not in context.allowed_operations:
        return Signal(Action.BLOCK, ReasonCode.UNAUTHORIZED_ACTION)

    return None