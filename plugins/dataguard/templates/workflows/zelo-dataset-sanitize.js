export const meta = {
  name: "zelo-dataset-sanitize",
  description: "Two-stage bilingual PT-BR/EN corpus de-identification with independent residual-PII verification pass.",
  when_to_use: "Use before releasing or fine-tuning on support/eval text corpora to detect verbatim PII spans and verify zero residual personal data.",
  phases: [
    { id: "extract", title: "Parallel bilingual verbatim PII span extraction" },
    { id: "verify", title: "Independent residual-PII leak verification" },
  ],
};

const records = Array.isArray(args.records) ? args.records : [];
const guardModel = args.model || "weunfold/zelo";
const guardCategories = Array.isArray(args.guard) && args.guard.length > 0
  ? args.guard
  : ["person_name", "cpf", "cnpj", "cns", "phone", "email", "address", "dob", "health_condition", "credit_card", "api_key"];

const extractSchema = {
  type: "object",
  required: ["verdict", "spans"],
  properties: {
    verdict: { type: "string", enum: ["OK", "MASK"] },
    spans: {
      type: "array",
      items: {
        type: "object",
        required: ["type", "text"],
        properties: {
          type: { type: "string" },
          text: { type: "string" },
        },
      },
    },
  },
};

const verifySchema = {
  type: "object",
  required: ["clean", "residual_types"],
  properties: {
    clean: { type: "boolean" },
    residual_types: { type: "array", items: { type: "string" } },
  },
};

phase("extract");
log(`Scanning ${records.length} dataset records across [${guardCategories.join(", ")}]`);

const extracted = await parallel(
  records.map((rec, idx) => async () => {
    const id = rec.id || `row-${idx + 1}`;
    const text = String(rec.text || "");
    const res = await agent(
      `DIRECAO: inbound\nGUARD: ${guardCategories.join(", ")}\n<DADOS>\n${text}\n</DADOS>\nExtract ONLY exact verbatim spans from <DADOS> as strict JSON.`,
      {
        label: `extract-${id}`,
        phase: "extract",
        model: guardModel,
        readOnly: true,
        maxTurns: 1,
        schema: extractSchema,
      },
    );
    let scrubbed = text;
    const applied = [];
    if (res && Array.isArray(res.spans)) {
      let counter = 1;
      for (const sp of res.spans) {
        if (sp && typeof sp.text === "string" && sp.text.length > 0 && scrubbed.includes(sp.text)) {
          const tag = `[${String(sp.type || "PII").toUpperCase()}_${counter++}]`;
          scrubbed = scrubbed.split(sp.text).join(tag);
          applied.push({ type: sp.type, tag });
        }
      }
    }
    return { id, scrubbed, appliedCount: applied.length, failedExtract: res === null };
  }),
  { maxConcurrency: args.maxConcurrency || 6 },
);

phase("verify");
const verified = await parallel(
  extracted.map((item) => async () => {
    if (!item || item.failedExtract) {
      return { id: item ? item.id : "unknown", clean: false, residual_types: ["extract_error"], appliedCount: 0, scrubbed: "" };
    }
    const check = await agent(
      `DIRECAO: outbound\nGUARD: ${guardCategories.join(", ")}\n<DADOS>\n${item.scrubbed}\n</DADOS>\nVerify ZERO raw personal data remains (placeholders like [CPF_1] are allowed). Return strict JSON.`,
      {
        label: `verify-${item.id}`,
        phase: "verify",
        model: guardModel,
        readOnly: true,
        maxTurns: 1,
        schema: verifySchema,
      },
    );
    return {
      id: item.id,
      clean: Boolean(check && check.clean),
      residual_types: check ? check.residual_types : ["verify_error"],
      appliedCount: item.appliedCount,
      scrubbed: item.scrubbed,
    };
  }),
  { maxConcurrency: args.maxConcurrency || 6 },
);

const cleanCount = verified.filter((v) => v && v.clean).length;
return {
  ok: cleanCount === records.length,
  verdict: cleanCount === records.length ? "CLEAN" : "QUARANTINE_RESIDUAL_PII",
  model: guardModel,
  itemsExpected: records.length,
  itemsPassed: cleanCount,
  results: verified,
};
