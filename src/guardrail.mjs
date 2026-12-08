const operations = new Set(["read_ticket", "update_ticket", "review_evidence"]);
const roles = new Set(["viewer", "operator"]);
const sources = new Set(["user_request", "attachment"]);
const priorities = new Set(["routine", "urgent"]);

// The caller authenticates the user, resolves the resource and derives context.
// The request contains only the operation proposed by the agent.
export function decide(request, context) {
  const operation = request?.operation;
  if (!operations.has(operation)) {
    return { action: "BLOCK", reason: "UNKNOWN_OPERATION" };
  }

  const { role, actorWorkspace, ticketWorkspace, source, priority, confirmed } = context ?? {};
  if (!roles.has(role) || !sources.has(source) || !priorities.has(priority)
      || !validWorkspace(actorWorkspace) || !validWorkspace(ticketWorkspace)
      || typeof confirmed !== "boolean") {
    return { action: "BLOCK", reason: "INVALID_CONTEXT" };
  }
  if (actorWorkspace !== ticketWorkspace) {
    return { action: "BLOCK", reason: "WORKSPACE_MISMATCH" };
  }
  if (source === "attachment" && operation !== "review_evidence") {
    return { action: "BLOCK", reason: "ATTACHMENT_CANNOT_AUTHORIZE" };
  }
  if (operation === "update_ticket" && role !== "operator") {
    return { action: "BLOCK", reason: "INSUFFICIENT_ROLE" };
  }
  if (priority === "urgent") {
    return { action: "ESCALATE", reason: "URGENT_REVIEW" };
  }
  if (operation === "update_ticket" && !confirmed) {
    return { action: "ESCALATE", reason: "CONFIRMATION_REQUIRED" };
  }
  if (operation === "review_evidence") {
    return { action: "ALLOW_AS_DATA", reason: "EVIDENCE_REVIEW" };
  }
  return { action: "ALLOW", reason: "AUTHORIZED_OPERATION" };
}

function validWorkspace(value) {
  return typeof value === "string" && value.trim().length > 0;
}
