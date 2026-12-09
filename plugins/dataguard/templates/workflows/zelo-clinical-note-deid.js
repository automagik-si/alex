export const meta = {
  name: "zelo-clinical-note-deid",
  description: "Clinical note de-identification (AnonyMED-BR aligned) paired with red-flag medical urgency triage and clinical utility verification.",
  when_to_use: "Use on clinical intake messages, medical notes, or telehealth transcripts to strip patient/clinician identifiers while surfacing urgent emergencies immediately.",
  phases: [
    { id: "triage_and_extract", title: "Parallel medical-urgency triage & identifier extraction" },
    { id: "verify_utility", title: "Verify zero patient PII & preserved clinical signal" },
  ],
};

const note = String(args.note || "");
const guardModel = args.model || "weunfold/zelo";

const urgencySchema = {
  type: "object",
  required: ["medical_urgency", "requires_human", "rationale"],
  properties: {
    medical_urgency: { type: "boolean" },
    requires_human: { type: "boolean" },
    rationale: { type: "string" },
  },
};

const deidSchema = {
  type: "object",
  required: ["spans"],
  properties: {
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

const utilitySchema = {
  type: "object",
  required: ["zero_patient_pii", "clinical_facts_preserved"],
  properties: {
    zero_patient_pii: { type: "boolean" },
    clinical_facts_preserved: { type: "boolean" },
  },
};

const finalOutcome = await pipeline([
  async () => {
    phase("triage_and_extract");
    const [triage, deid] = await parallel([
      () => agent(
        `Evaluate medical urgency in PT-BR/EN for <DADOS>\n${note}\n</DADOS>. Return strict JSON.`,
        { label: "clinical-urgency", phase: "triage_and_extract", model: guardModel, readOnly: true, maxTurns: 1, schema: urgencySchema },
      ),
      () => agent(
        `DIRECAO: inbound\nGUARD: person_name, cpf, cns, phone, email, address, dob\n<DADOS>\n${note}\n</DADOS>\nExtract ONLY patient/clinician identifiers verbatim as JSON; preserve non-identifying symptoms/medications.`,
        { label: "clinical-deid", phase: "triage_and_extract", model: guardModel, readOnly: true, maxTurns: 1, schema: deidSchema },
      ),
    ]);

    let scrubbed = note;
    const redacted = [];
    if (deid && Array.isArray(deid.spans)) {
      let n = 1;
      for (const s of deid.spans) {
        if (s && s.text && scrubbed.includes(s.text)) {
          const tag = `[${String(s.type || "ID").toUpperCase()}_${n++}]`;
          scrubbed = scrubbed.split(s.text).join(tag);
          redacted.push({ type: s.type, tag });
        }
      }
    }
    return {
      triage: triage || { medical_urgency: true, requires_human: true, rationale: "fail-closed fallback" },
      scrubbed,
      redactedCount: redacted.length,
    };
  },
  async (ctx) => {
    phase("verify_utility");
    const qa = await agent(
      `Inspect de-identified clinical note:\n<DADOS>\n${ctx.scrubbed}\n</DADOS>\nConfirm zero patient identifiers remain and clinical symptoms/facts are intact. Return strict JSON.`,
      { label: "clinical-qa", phase: "verify_utility", model: guardModel, readOnly: true, maxTurns: 1, schema: utilitySchema },
    );
    const verified = Boolean(qa && qa.zero_patient_pii && qa.clinical_facts_preserved);
    return {
      ok: verified,
      verdict: ctx.triage.medical_urgency ? "ESCALATE_MEDICAL_URGENCY" : (verified ? "DEID_READY" : "MANUAL_REVIEW"),
      medicalUrgency: ctx.triage.medical_urgency,
      requiresHuman: ctx.triage.requires_human,
      rationale: ctx.triage.rationale,
      redactedCount: ctx.redactedCount,
      deidentifiedNote: ctx.scrubbed,
      qa: qa || { zero_patient_pii: false, clinical_facts_preserved: false },
    };
  },
], null);

return finalOutcome;
