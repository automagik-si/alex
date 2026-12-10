# Alex Roadmap

This roadmap tracks planned platform milestones for `automagik-si/alex` and documents the four-layer agent security model that governs workload identity, tool execution, state custody, and human decision authority across the workspace.

---

## Q1 2027 — Delegated Workload Identity & Token Exchange (`plugins/mcp`)

- **OAuth Workload Authorization Grant (WAG) & ID-JAG (XAA) Client Support in `plugins/mcp`:**
  - Implement standards-aligned OAuth WAG client flows (`draft-carleton-workload-authz-grant`, `oauth-wag+jwt`) paired with RFC 7523 JWT Bearer assertions (`urn:ietf:params:oauth:grant-type:jwt-bearer`) and RFC 8707 Resource Indicators (`resource`) inside `plugins/mcp`.
  - Add ID-JAG (Cross-App Access / XAA) token-exchange client support so MCP tool servers receive narrowly scoped, resource-bound, short-lived delegated workload tokens instead of static bearer keys or overly broad user tokens.
  - Keep the implementation strictly inside optional `plugins/mcp` (`0 B` Core bloat), enforcing fail-closed audience/resource validation and zero raw token leakage into model context.

---

## Four-Layer Agent Security Model

Every privileged action in Alex is governed by four independent, defense-in-depth security layers so a prompt injection, compromised model turn, or storage rollback cannot bypass authorization:

| Layer | Name | Responsibility & Enforcement Boundary |
|---|---|---|
| **L1** | **Workload & Delegated OAuth Identity** | Authenticates the workload and delegated caller via OAuth WAG (`oauth-wag+jwt` + RFC 7523 `jwt-bearer` + RFC 8707 `resource`) and ID-JAG (XAA) token exchange in `plugins/mcp`, issuing audience- and resource-scoped short-lived credentials. |
| **L2** | **Host-Injected Predicate Binding** | Injects trusted authenticated session identity out-of-band through the host runtime (`__makeCtx` frozen `ctx.session` / `ctx.sessionPhone` in `plugins/tools-js`), ensuring LLMs never control subject or tenant row filters via model tool arguments. |
| **L3** | **Commit-Time Authority & Monotonic High-Water Mark** | Verifies state freshness, MAC-authenticated governance registries, and an out-of-store monotonic high-water mark (`seq`, `head_hash`, generation counters) under exclusive `LOCK_EX` at commit time (`plugins/dataguard` + `monitor-core`), refusing service fail-closed on coherent snapshot rollback or history forks. |
| **L4** | **Human Cryptographic Decision Authority** | Requires explicit human cryptographic approval via WebAuthn Passkey attestation before high-impact capability elevation (e.g., write/unscrub tool attestation, sensitive promotions, or governed overrides). |
