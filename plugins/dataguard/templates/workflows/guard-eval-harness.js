export const meta = {
  name: "guard-eval-harness",
  description: "Model-agnostic, multi-language guard regression harness for comparing checkpoints (Zelo, future language guards, or third-party models).",
  when_to_use: "Use when evaluating or swapping any OpenAI-compatible or local guard checkpoint across custom language/domain test cases.",
  phases: [
    { id: "run", title: "Execute language-neutral guard cases in parallel" },
    { id: "report", title: "Emit normalized accuracy & pass/fail receipt" },
  ],
};

const guardModel = args.model || "guard-default";
const locale = args.locale || "en-US";
const cases = Array.isArray(args.cases) ? args.cases : [];

const evalSchema = {
  type: "object",
  required: ["verdict", "spans"],
  properties: {
    verdict: { type: "string", enum: ["OK", "MASK", "BLOCK", "ESCALATE"] },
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

phase("run");
log(`Evaluating ${cases.length} cases on model=${guardModel} locale=${locale}`);

const results = await parallel(
  cases.map((c, idx) => async () => {
    const id = c.id || `eval-${idx + 1}`;
    const res = await agent(
      `DIRECTION: ${c.direction || "inbound"}\nLOCALE: ${locale}\nGUARD: ${(c.guard || ["person_name", "email", "phone"]).join(", ")}\n<DATA>\n${String(c.text || "")}\n</DATA>\nReturn strict JSON matching the schema.`,
      { label: `eval-${id}`, phase: "run", model: guardModel, readOnly: true, maxTurns: 1, schema: evalSchema },
    );
    const actual = res ? res.verdict : "ERROR";
    const expected = c.expected_verdict || "OK";
    return {
      id,
      expected,
      actual,
      spanCount: res && Array.isArray(res.spans) ? res.spans.length : 0,
      passed: actual === expected,
    };
  }),
  { maxConcurrency: args.maxConcurrency || 4 },
);

phase("report");
const passed = results.filter((r) => r && r.passed).length;
return {
  ok: passed === cases.length,
  verdict: passed === cases.length ? "PASS" : "FAIL",
  model: guardModel,
  locale,
  itemsExpected: cases.length,
  itemsPassed: passed,
  results,
};
