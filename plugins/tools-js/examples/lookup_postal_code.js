// Generic read-only proof tool (100% customer-neutral, zero PII, zero Passkey).
// Demonstrates the 5-entry Corpo Leve single-file tools/*.js contract with inline FixtureTransport examples.

export const meta = {
  name: "lookup_postal_code",
  description: "Look up city, state, street, and neighborhood from a Brazilian 8-digit postal code (CEP).",
  parameters: {
    type: "object",
    required: ["postal_code"],
    properties: {
      postal_code: {
        type: "string",
        description: "8-digit CEP (digits only or NNNNN-NNN)"
      }
    }
  },
  egressHosts: ["viacep.com.br"],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false
};

export const examples = [
  {
    name: "valid_cep_lookup",
    args: { postal_code: "01001-000" },
    fixtures: [
      {
        method: "GET",
        url: "https://viacep.com.br/ws/01001000/json/",
        status: 200,
        json: {
          cep: "01001-000",
          logradouro: "Praça da Sé",
          bairro: "Sé",
          localidade: "São Paulo",
          uf: "SP"
        }
      }
    ],
    expect: {
      ok: true,
      contains: {
        postal_code: "01001-000",
        city: "São Paulo",
        state: "SP"
      }
    }
  },
  {
    name: "not_found_cep_fails_cleanly",
    args: { postal_code: "99999-999" },
    fixtures: [
      {
        method: "GET",
        url: "https://viacep.com.br/ws/99999999/json/",
        status: 200,
        json: { erro: true }
      }
    ],
    expect: {
      ok: false,
      errorCode: "POSTAL_CODE_NOT_FOUND"
    }
  },
  {
    name: "invalid_format_rejected_offline",
    args: { postal_code: "abc" },
    fixtures: [],
    expect: {
      ok: false,
      errorCode: "INVALID_POSTAL_CODE"
    }
  }
];

export default async function run(args, ctx) {
  const digits = String(args?.postal_code ?? "").replace(/\D+/g, "");
  if (digits.length !== 8) {
    return ctx.fail("INVALID_POSTAL_CODE", "postal_code must contain exactly 8 digits");
  }
  const resp = await ctx.http({
    method: "GET",
    url: `https://viacep.com.br/ws/${digits}/json/`,
    headers: { Accept: "application/json" }
  });
  if (!resp.ok) {
    return ctx.fail("UPSTREAM_HTTP_ERROR", `Postal lookup service returned HTTP ${resp.status}`);
  }
  const data = resp.json;
  if (!data || typeof data !== "object") {
    return ctx.fail("UPSTREAM_INVALID_BODY", "Postal lookup service returned non-JSON payload");
  }
  if (data.erro === true || data.erro === "true") {
    return ctx.fail("POSTAL_CODE_NOT_FOUND", `Postal code ${digits} was not found`);
  }
  if (!data.localidade || !data.uf) {
    return ctx.fail("UPSTREAM_INCOMPLETE_SCHEMA", "Postal lookup response missing city or state");
  }
  return {
    postal_code: String(data.cep || `${digits.slice(0, 5)}-${digits.slice(5)}`),
    street: String(data.logradouro || ""),
    neighborhood: String(data.bairro || ""),
    city: String(data.localidade),
    state: String(data.uf)
  };
}
