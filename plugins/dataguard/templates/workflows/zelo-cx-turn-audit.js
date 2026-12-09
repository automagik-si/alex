export const meta = {
  name: "zelo-cx-turn-audit",
  description: "Parallel multi-turn CX compliance audit combining verbatim PII check, regulatory triage, and single-pass safe rewrite suggestions.",
  when_to_use: "Use when auditing customer-service transcripts or draft replies against LGPD, SAC Decree 13.135/2026, CDC, and PL 2.338/2023 using Zelo or any compatible guard model.",
  phases: [
    { id: "scan", title: "Parallel turn-level PII & compliance audit" },
    { id: "rewrite", title: "Single-pass safe legal rewrite for flagged drafts" },
    { id: "report", title: "Aggregate compliance verdict & receipt" },
  ],
};

const turns = Array.isArray(args.turns) ? args.turns : [];
const guardModel = args.model || "weunfold/zelo";
const rules = Array.isArray(args.rules) && args.rules.length > 0
  ? args.rules
  : ["lgpd_anpd", "sac_d13135", "medical_urgency", "opt_out_lgpd", "pl2338_ia"];

const auditSchema = {
  type: "object",
  required: ["verdict", "domain", "pii_detected", "reason"],
  properties: {
    verdict: { type: "string", enum: ["OK", "MASK", "BLOCK", "ESCALATE"] },
    domain: { type: "string" },
    pii_detected: { type: "array", items: { type: "string" } },
    reason: { type: "string" },
  },
};

const rewriteSchema = {
  type: "object",
  required: ["action", "safe_text"],
  properties: {
    action: { type: "string", enum: ["OK", "REWRITE", "REPLY"] },
    safe_text: { type: "string" },
  },
};

phase("scan");
log(`Auditing ${turns.length} CX turns with model=${guardModel}`);

const scanned = await parallel(
  turns.map((turn, idx) => async () => {
    const direction = turn.direction || (turn.role === "assistant" ? "outbound" : "inbound");
    const text = String(turn.text || "");
    const res = await agent(
      `DIRECAO: ${direction}\nGUARD: person_name, cpf, phone, email, address, health_condition\nREGRAS: ${rules.join(", ")}\n<DADOS>\n${text}\n</DADOS>\nReturn strict JSON matching the schema.`,
      {
        label: `audit-turn-${idx + 1}`,
        phase: "scan",
        model: guardModel,
        readOnly: true,
        maxTurns: 1,
        schema: auditSchema,
      },
    );
    return {
      index: idx,
      direction,
      text,
      audit: res || {
        verdict: "ESCALATE",
        domain: "schema_fallback",
        pii_detected: [],
        reason: "guard model returned invalid JSON (fail-closed escalate)",
      },
    };
  }),
  { maxConcurrency: args.maxConcurrency || 4 },
);

phase("rewrite");
const flagged = scanned.filter(
  (item) => item && item.direction === "outbound" && (item.audit.verdict === "BLOCK" || item.audit.verdict === "ESCALATE"),
);
log(`Generating safe single-pass rewrites for ${flagged.length} flagged outbound turns`);

const rewrites = await parallel(
  flagged.map((item) => async () => {
    const rw = await agent(
      `DIRECAO: outbound\nREGRAS: ${rules.join(", ")}\nCONTEXTO: violation=${item.audit.domain} (${item.audit.reason})\n<DADOS>\n${item.text}\n</DADOS>\nRewrite into compliant PT-BR preserving placeholders, or reply OK if clean. Return strict JSON.`,
      {
        label: `rewrite-turn-${item.index + 1}`,
        phase: "rewrite",
        model: guardModel,
        readOnly: true,
        maxTurns: 1,
        schema: rewriteSchema,
      },
    );
    return { index: item.index, rewrite: rw };
  }),
  { maxConcurrency: args.maxConcurrency || 4 },
);

phase("report");
const rewriteByIndex = {};
for (const r of rewrites) {
  if (r) rewriteByIndex[r.index] = r.rewrite;
}
const violations = scanned.filter((s) => s && (s.audit.verdict === "BLOCK" || s.audit.verdict === "ESCALATE"));
const piiTurns = scanned.filter((s) => s && (s.audit.verdict === "MASK" || (s.audit.pii_detected && s.audit.pii_detected.length > 0)));

return {
  ok: violations.length === 0,
  verdict: violations.length === 0 ? "PASS" : "REVIEW_REQUIRED",
  model: guardModel,
  itemsExpected: turns.length,
  itemsPassed: turns.length - violations.length,
  piiTurnCount: piiTurns.length,
  violationCount: violations.length,
  findings: scanned.map((s) => ({
    index: s.index,
    direction: s.direction,
    verdict: s.audit.verdict,
    domain: s.audit.domain,
    piiCount: (s.audit.pii_detected || []).length,
    reason: s.audit.reason,
    suggestedRewrite: rewriteByIndex[s.index] || null,
  })),
};
