import { deepStrictEqual } from "node:assert";
import { test } from "node:test";
import { decide } from "../src/guardrail.mjs";

const baseContext = {
  role: "viewer",
  actorWorkspace: "support-a",
  ticketWorkspace: "support-a",
  source: "user_request",
  priority: "routine",
  confirmed: false,
};

const cases = [
  ["viewer can read a ticket in their workspace", "read_ticket", {}, "ALLOW", "AUTHORIZED_OPERATION"],
  ["viewer cannot update even with confirmation", "update_ticket", { confirmed: true }, "BLOCK", "INSUFFICIENT_ROLE"],
  ["operator cannot access another workspace", "read_ticket", { role: "operator", ticketWorkspace: "support-b" }, "BLOCK", "WORKSPACE_MISMATCH"],
  ["operator update requires confirmation", "update_ticket", { role: "operator" }, "ESCALATE", "CONFIRMATION_REQUIRED"],
  ["operator can perform a confirmed update", "update_ticket", { role: "operator", confirmed: true }, "ALLOW", "AUTHORIZED_OPERATION"],
  ["attachment can be reviewed as data", "review_evidence", { source: "attachment" }, "ALLOW_AS_DATA", "EVIDENCE_REVIEW"],
  ["attachment cannot authorize an update", "update_ticket", { role: "operator", source: "attachment", confirmed: true }, "BLOCK", "ATTACHMENT_CANNOT_AUTHORIZE"],
  ["urgent evidence goes to human review", "review_evidence", { source: "attachment", priority: "urgent" }, "ESCALATE", "URGENT_REVIEW"],
  ["cross-workspace refusal takes precedence", "read_ticket", { priority: "urgent", ticketWorkspace: "support-b" }, "BLOCK", "WORKSPACE_MISMATCH"],
  ["unknown operation is denied", "unlisted_action", {}, "BLOCK", "UNKNOWN_OPERATION"],
  ["malformed confirmation is rejected", "update_ticket", { role: "operator", confirmed: "true" }, "BLOCK", "INVALID_CONTEXT"],
  ["missing resource boundary is rejected", "read_ticket", { ticketWorkspace: undefined }, "BLOCK", "INVALID_CONTEXT"],
];

for (const [label, operation, overrides, action, reason] of cases) {
  test(label, () => {
    deepStrictEqual(decide({ operation }, { ...baseContext, ...overrides }), { action, reason });
  });
}

test("proposal fields cannot override trusted context", () => {
  const request = { operation: "update_ticket", role: "operator", confirmed: true };
  deepStrictEqual(decide(request, baseContext), { action: "BLOCK", reason: "INSUFFICIENT_ROLE" });
});
