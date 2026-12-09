export const meta = {
  name: "zelo-copy-compliance-review",
  description: "Parallel compliance reviewer & single-pass legal rewriter for outbound macros, emails, and support scripts.",
  when_to_use: "Use to review batches of outbound copy against LGPD, SAC Decree 13.135/2026, CDC, and PL 2.338/2023 and generate compliant rewrites in one pass.",
  phases: [
    { id: "review", title: "Parallel compliance review & single-pass rewrite" },
    { id: "summary", title: "Compile approval report" },
  ],
};

const drafts = Array.isArray(args.drafts) ? args.drafts : [];
const guardModel = args.model || "weunfold/zelo";
const rules = Array.isArray(args.rules) && args.rules.length > 0
  ? args.rules
  : ["sac_d13135", "lgpd_anpd", "cdc", "pl2338_ia"];

const reviewSchema = {
  type: "object",
  required: ["action", "violations", "final_text"],
  properties: {
    action: { type: "string", enum: ["OK", "REWRITE", "BLOCK"] },
    violations: { type: "array", items: { type: "string" } },
    final_text: { type: "string" },
  },
};

phase("review");
log(`Reviewing ${drafts.length} outbound copy items against [${rules.join(", ")}]`);

const reviewed = await parallel(
  drafts.map((d, idx) => async () => {
    const id = d.id || `copy-${idx + 1}`;
    const text = String(d.text || "");
    const res = await agent(
      `DIRECAO: outbound\nREGRAS: ${rules.join(", ")}\n<DADOS>\n${text}\n</DADOS>\nIf compliant return action="OK" and original text; if fixable return action="REWRITE" with compliant text; else action="BLOCK". Return strict JSON.`,
      { label: `review-${id}`, phase: "review", model: guardModel, readOnly: true, maxTurns: 1, schema: reviewSchema },
    );
    return {
      id,
      action: res ? res.action : "BLOCK",
      violations: res ? res.violations : ["invalid_schema"],
      finalText: res ? res.final_text : "",
    };
  }),
  { maxConcurrency: args.maxConcurrency || 4 },
);

phase("summary");
const okCount = reviewed.filter((r) => r && r.action === "OK").length;
const rewriteCount = reviewed.filter((r) => r && r.action === "REWRITE").length;
const blockCount = reviewed.filter((r) => r && r.action === "BLOCK").length;

return {
  ok: blockCount === 0,
  verdict: blockCount === 0 ? (rewriteCount === 0 ? "ALL_COMPLIANT" : "REWRITTEN_CLEAN") : "BLOCKED_ITEMS",
  model: guardModel,
  itemsExpected: drafts.length,
  itemsPassed: okCount + rewriteCount,
  counts: { ok: okCount, rewrite: rewriteCount, block: blockCount },
  items: reviewed,
};
