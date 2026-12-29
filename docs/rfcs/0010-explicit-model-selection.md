# RFC 0010: Explicit model selection through a gateway in Alex

**Status** Draft for discussion. This document records a proposed contract. It grants no permission to deploy, acquire software, execute tests or send requests.

## 1. Scope

Allow an authorized Alex user to select a deployment-defined alias explicitly. Preserve existing defaults, sessions and unrelated providers. Map the selected alias through the approved gateway adapter to a specific model on the intended provider’s official API. Confirm the model identifier, endpoint and availability for each deployment before enabling the route. This proposal covers manual model selection only. It does not introduce native orchestration.

## 2. Evidence and open questions

For each proposed route, compare the documented API contract with the target adapter revision. Record supported settings, precedence between explicit thinking controls and reasoning effort, and unsupported combinations in a private compatibility record. Source inspection alone cannot establish deployed behavior.

Review the target Alex revision for model discovery, credential precedence, history provenance and extension boundaries. Reuse existing interfaces where sufficient. Record the actual routing authority and deployed adapter version privately. A management interface alone cannot establish the serving version. No compatibility result is asserted here.

## 3. Acceptance matrix

Record each case independently with expected and observed behavior, revision, evidence level, reviewer and outcome. Distinguish document review, isolated snippets, SDK fixtures, isolated gateway with a simulated upstream provider, full client and authorized live provider observations. A skipped case remains unverified. Require equivalent reviewed evidence if the optional pilot is omitted.

| Case | Required observation |
|---|---|
| C01 | An authorized operator verifies the serving target and configuration source. |
| C02 | Explicit selection works for the intended identity and leaves defaults unchanged. |
| C03 | Missing and unauthorized identities fail before any upstream request. Effective grants include inherited access. |
| C04 | The selected model reaches only the approved provider route. No silent fallback. |
| C05 | Reviewers can tie evidence to client, gateway and adapter revisions. |
| C06 | For supported routes, CLI and interactive thinking-off controls disable thinking downstream without contradictory settings or unrelated warnings. If disabling cannot be guaranteed, reject that request before dispatch. |
| C07 | When supported, enabled thinking preserves the requested supported effort. Surface unsupported settings and budgets before dispatch. Never claim an unenforced limit. |
| C08 | Final text and reasoning remain distinct, including optional empty fields. |
| C09 | Streaming and interactive rendering preserve fragment order. Cancellation and truncation stay visible. |
| C10 | Tool calls and results retain identifiers and complete arguments. Reject invalid pairs before dispatch. |
| C11 | Required reasoning survives tool continuations within provider-defined turn boundaries. |
| C12 | Repeated compaction and session reload preserve the active human instruction. Summaries never gain user authority. Refuse ambiguous provenance before sending. |
| C13 | Count tools, reasoning, output reserve and margin. Remove only eligible complete turns. Refuse before sending if required context cannot fit. |
| C14 | Partial errors cannot trigger duplicate tool effects, uncontrolled retries or provider changes. |
| C15 | Worker refusal remains a refusal even on successful process exit. Verify delivery separately. |
| C16 | Changing destination cannot forward credentials across origins. Keep provider credentials server-side. |
| C17 | Validate data scope, spend enforcement and a hard attempt cap. Reconcile actual usage. |
| C18 | Verify rollback and unchanged behavior for unrelated models and sessions. |

Verify thinking, streaming, tool calls and continuation rules against the selected API contract. Record unsupported or unverified capabilities explicitly. A required capability without evidence blocks acceptance for that scope. Use inert tools and synthetic fixtures. Keep malformed and negative cases local.

## 4. Delivery gates

Gateway evidence, client review and data governance may proceed independently. An optional offline pilot requires documented executor authority, separately authorized isolation verification and evidence of effective isolation before running packages. Use separate approvals for acquisition, installation and each execution scope. SDK fixtures cover transformations. An isolated gateway with a simulated upstream provider adds local routing and client observations. Neither proves provider acceptance.

Before any change, reviewers must verify target, identity boundaries, context integrity, cost controls and rollback. These safeguards cannot be waived. Require explicit change authorization after readiness review. Live requests require separate approval with a per-case plan, synthetic content, maximum calls including continuations and retries, output caps and total spend. Verify applicable rates and billing units privately before authorizing spend. A single call proves only the observed case. Record missing coverage before claiming success.

Confirm applicable retention, training, opt-out, transfer and downstream terms separately before considering real content. Do not assume exclusion from training without applicable evidence. Keep operational records, payloads, logs, identities, infrastructure details and procedures out of public issues.

## 5. Rollback

Capture the prior approved configuration and selection privately. On routing, access, integrity or cost failure, stop traffic, revoke only the new grant and disable the candidate route. Restore prior configuration and selection. Confirm denial of the new route and parity for unrelated clients. Reversal cannot undo disclosures or charges.

## 6. Open decisions

Confirm the initial manual-selection scope and extension boundary. Decide whether the optional pilot adds needed evidence. Leave operational targets, budget approval and release authority to the responsible operators in a restricted record.
