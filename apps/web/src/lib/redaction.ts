export type RedactionCategory = 'privacy' | 'tool_value';

export interface RedactionToken {
  kind: 'text' | 'pill';
  text: string;
  label?: string;
  category?: RedactionCategory;
}

const TOOL_VALUE_LABELS: Record<string, string> = {
  VALOR_MENSALIDADE: 'Mensalidade',
  VALOR_ORIGINAL: 'Valor original',
  DESCONTO_CAMPANHA: 'Desconto de campanha',
  TELEFONE_SAC: 'Telefone SAC',
};

const HUMAN_PT_LABELS: Record<string, string> = {
  private: 'Dado pessoal',
  'dado pessoal': 'Dado pessoal',
  name: 'Nome',
  nome: 'Nome',
  phone: 'Telefone',
  telefone: 'Telefone',
  email: 'E-mail',
  'e-mail': 'E-mail',
  city: 'Cidade',
  cidade: 'Cidade',
  address: 'Endereço',
  'endereço': 'Endereço',
  saude: 'Saúde',
  'saúde': 'Saúde',
  id: 'Documento',
  documento: 'Documento',
  cpf: 'CPF',
  cnpj: 'CNPJ',
  rg: 'RG',
};

const RE_REDACTION =
  /\[PII_([A-Z0-9_]+?)_([0-9a-fA-F]{6,16})\]|\[PII_([A-Z0-9_]+)\]|\[(VALOR_MENSALIDADE|VALOR_ORIGINAL|DESCONTO_CAMPANHA|TELEFONE_SAC)\]|\[TOOL_([A-Z0-9_]+)\]|\[(MASK)\]|\[([A-Z]+)_(\d+)\]|\[Valor da ferramenta\s*·\s*([^\]]+)\]|\[(Private|Name|Phone|Email|City|Address|ID|Dado pessoal|Nome|Telefone|E-mail|Cidade|Endereço|Saúde|Documento|CPF|CNPJ|RG)(?:\s+(\d+))?\]/g;

function titleCasePt(raw: string): string {
  const words = raw.split('_').filter(Boolean);
  if (words.length === 0) return 'Dado pessoal';
  return words
    .map((w, idx) => {
      if (w === 'SAC' || w === 'CPF' || w === 'CNPJ' || w === 'RG' || w === 'ID') return w;
      const low = w.toLowerCase();
      if (idx > 0 && (low === 'de' || low === 'da' || low === 'do')) return low;
      return low.charAt(0).toUpperCase() + low.slice(1);
    })
    .join(' ');
}

function classifyPiiCategory(rawCat: string): { label: string; category: RedactionCategory } {
  const cat = rawCat.toUpperCase();
  if (cat === 'PERSON_NAME' || cat === 'NAME' || cat === 'PERSON' || cat === 'NOME') {
    return { label: 'Nome', category: 'privacy' };
  }
  if (cat === 'PHONE' || cat === 'TELEPHONE' || cat === 'TELEFONE' || cat === 'WHATSAPP') {
    return { label: 'Telefone', category: 'privacy' };
  }
  if (cat === 'EMAIL') {
    return { label: 'E-mail', category: 'privacy' };
  }
  if (cat === 'ENDERECO' || cat === 'ADDRESS') {
    return { label: 'Endereço', category: 'privacy' };
  }
  if (cat === 'CITY' || cat === 'CIDADE' || cat === 'LOCATION') {
    return { label: 'Cidade', category: 'privacy' };
  }
  if (cat === 'SAUDE' || cat === 'HEALTH') {
    return { label: 'Saúde', category: 'privacy' };
  }
  if (cat === 'CPF') {
    return { label: 'CPF', category: 'privacy' };
  }
  if (cat === 'CNPJ') {
    return { label: 'CNPJ', category: 'privacy' };
  }
  if (cat === 'RG') {
    return { label: 'RG', category: 'privacy' };
  }
  if (cat === 'SSN' || cat === 'DOC' || cat === 'DOCUMENTO' || cat === 'ID') {
    return { label: 'Documento', category: 'privacy' };
  }
  return { label: titleCasePt(cat), category: 'privacy' };
}

function classifyIndexedMarker(tag: string, num: string): { label: string; category: RedactionCategory } {
  const upper = tag.toUpperCase();
  if (upper === 'PHONE' || upper === 'TELEPHONE' || upper === 'TELEFONE' || upper === 'WHATSAPP') {
    return { label: `Telefone ${num}`, category: 'privacy' };
  }
  if (upper === 'EMAIL') {
    return { label: `E-mail ${num}`, category: 'privacy' };
  }
  if (upper === 'CPF') {
    return { label: `CPF ${num}`, category: 'privacy' };
  }
  if (upper === 'CNPJ') {
    return { label: `CNPJ ${num}`, category: 'privacy' };
  }
  if (upper === 'RG') {
    return { label: `RG ${num}`, category: 'privacy' };
  }
  if (upper === 'NAME' || upper === 'PERSON' || upper === 'NOME') {
    return { label: `Nome ${num}`, category: 'privacy' };
  }
  if (upper === 'ENDERECO' || upper === 'ADDRESS') {
    return { label: `Endereço ${num}`, category: 'privacy' };
  }
  if (upper === 'CITY' || upper === 'CIDADE' || upper === 'LOCATION') {
    return { label: `Cidade ${num}`, category: 'privacy' };
  }
  if (upper === 'SAUDE' || upper === 'HEALTH') {
    return { label: `Saúde ${num}`, category: 'privacy' };
  }
  if (upper === 'SSN' || upper === 'DOC' || upper === 'DOCUMENTO' || upper === 'ID') {
    return { label: `Documento ${num}`, category: 'privacy' };
  }
  return { label: `${titleCasePt(upper)} ${num}`, category: 'privacy' };
}

function classifyHumanTag(tag: string, num?: string): { label: string; category: RedactionCategory } {
  const base = HUMAN_PT_LABELS[tag.toLowerCase()] ?? tag;
  return {
    label: num ? `${base} ${num}` : base,
    category: 'privacy',
  };
}

function resolveMatch(match: RegExpExecArray): { label: string; category: RedactionCategory } {
  if (match[1] !== undefined) {
    return classifyPiiCategory(match[1]);
  }
  if (match[3] !== undefined) {
    return classifyPiiCategory(match[3]);
  }
  if (match[4] !== undefined) {
    const sub = TOOL_VALUE_LABELS[match[4]] ?? titleCasePt(match[4]);
    return { label: `Valor da ferramenta · ${sub}`, category: 'tool_value' };
  }
  if (match[5] !== undefined) {
    const sub = TOOL_VALUE_LABELS[match[5]] ?? titleCasePt(match[5]);
    return { label: `Valor da ferramenta · ${sub}`, category: 'tool_value' };
  }
  if (match[6] !== undefined) {
    return { label: 'Dado pessoal', category: 'privacy' };
  }
  if (match[7] !== undefined && match[8] !== undefined) {
    return classifyIndexedMarker(match[7], match[8]);
  }
  if (match[9] !== undefined) {
    return { label: `Valor da ferramenta · ${match[9].trim()}`, category: 'tool_value' };
  }
  return classifyHumanTag(match[10] || 'Dado pessoal', match[11]);
}

/**
 * Pure single-pass tokenizer for scrubbed PII markers (`privacy`) and grounded
 * tool-value placeholders (`tool_value`) in Brazilian Portuguese (`pt-BR`).
 */
export function tokenizeRedactions(text: string): RedactionToken[] {
  if (!text) return [];
  const tokens: RedactionToken[] = [];
  RE_REDACTION.lastIndex = 0;
  let cursor = 0;
  let match: RegExpExecArray | null;

  while ((match = RE_REDACTION.exec(text)) !== null) {
    if (match.index > cursor) {
      tokens.push({ kind: 'text', text: text.slice(cursor, match.index) });
    }
    const raw = match[0];
    const info = resolveMatch(match);
    tokens.push({
      kind: 'pill',
      text: raw,
      label: info.label,
      category: info.category,
    });
    cursor = match.index + raw.length;
  }

  if (cursor < text.length) {
    tokens.push({ kind: 'text', text: text.slice(cursor) });
  }
  return tokens;
}

/**
 * Normalize raw scrubbed markers and tool placeholders into consistent,
 * idempotent pt-BR bracket tags.
 */
export function humanizeRedactions(text: string): string {
  if (!text) return text;
  const tokens = tokenizeRedactions(text);
  return tokens.map((tok) => (tok.kind === 'pill' ? `[${tok.label}]` : tok.text)).join('');
}

export function countRedactionMarkers(text: string): number {
  return tokenizeRedactions(text).filter((t) => t.kind === 'pill').length;
}
