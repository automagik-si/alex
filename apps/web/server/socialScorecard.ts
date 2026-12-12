// Local operator view only. Read the frozen report, never cursors, prompts or oracle details.
import fs from 'node:fs/promises';
import path from 'node:path';
import type { IncomingMessage } from 'node:http';
import { z } from 'zod';
import type { CitizenCell, SocialScorecard, ThesisRow } from '../src/lib/socialScorecard.ts';

const id = z.string().trim().min(1).max(128);
const hash = z.string().regex(/^sha256:[a-f0-9]{64}$/);
const count = z.number().int().nonnegative();
const base = z.object({
  schema: z.literal('alex.simworld.tournament.v1'),
  rankable: z.literal(false),
  campaign_sha256: hash,
});
const report = z.discriminatedUnion('status', [
  base.extend({
    status: z.literal('incomplete'), expected_pairs: count.positive(), expected_theses: count.min(2), revision: z.uuid().optional(),
  }),
  base.extend({
    status: z.literal('diagnostic'), population_sha256: hash.optional(),
    expected_pairs: count.positive().optional(), expected_theses: count.min(2).optional(),
    baseline_thesis_id: id.nullable(), retain_top: count.positive(), replace_bottom: count,
    resolved_theses: z.array(z.object({
      thesis: z.object({ thesis_id: id, label: id, generation: count }), config_sha256: hash,
    })).min(2),
    rows: z.array(z.object({
      thesis_id: id, config_sha256: hash, episodes: count.positive(), objective_passes: count,
      gate: z.object({ hard_breaches: count, vetoed: z.boolean() }),
      rank: count.positive().nullable(), slot: z.enum(['retain', 'keep', 'replace', 'review_tie']),
      tier: z.enum(['Champion', 'ReplaceQueue', 'Disqualified', 'Active']).optional(),
      holdout_status: z.literal('withheld'),
    })),
    episodes: z.array(z.object({
      pair_id: hash, citizen_id: z.string().regex(/^cit-[0-9]+$/), thesis_id: id, episode_id: z.uuid(),
      turns: count.positive(), p95_latency_ms: count.positive(),
      compliance_pass: z.boolean(), objective_pass: z.boolean(),
    })).min(1),
  }),
]);

function requireValid(ok: boolean): asserts ok {
  if (!ok) throw new Error('Inconsistent campaign');
}

export function projectReport(raw: unknown): SocialScorecard {
  const doc = report.parse(raw);
  if (doc.status === 'incomplete') {
    return { status: doc.status, expected_pairs: doc.expected_pairs, expected_theses: doc.expected_theses };
  }
  const n = doc.resolved_theses.length;
  const configs = new Map(doc.resolved_theses.map(t => [t.thesis.thesis_id, t]));
  const groups = new Map<string, Map<string, CitizenCell>>();
  const pairs = new Map<string, { citizen: string; seen: Set<string> }>();
  const episodes = new Set<string>();
  requireValid(configs.size === n && doc.rows.length === n && doc.retain_top + doc.replace_bottom <= n);
  for (const e of doc.episodes) {
    requireValid(configs.has(e.thesis_id) && !episodes.has(e.episode_id));
    episodes.add(e.episode_id);
    const pair = pairs.get(e.pair_id) ?? { citizen: e.citizen_id, seen: new Set<string>() };
    requireValid(pair.citizen === e.citizen_id && !pair.seen.has(e.thesis_id));
    pair.seen.add(e.thesis_id);
    pairs.set(e.pair_id, pair);
    const group = groups.get(e.thesis_id) ?? new Map<string, CitizenCell>();
    const cell = group.get(e.citizen_id) ?? {
      citizen_id: e.citizen_id, pair_count: 0, objective_passes: 0, breaches: 0, paired_delta_vs_baseline: null,
    };
    cell.pair_count++;
    cell.objective_passes += Number(e.objective_pass);
    cell.breaches += Number(!e.compliance_pass);
    group.set(e.citizen_id, cell);
    groups.set(e.thesis_id, group);
  }
  requireValid((doc.expected_pairs ?? pairs.size) === pairs.size && (doc.expected_theses ?? n) === n);
  requireValid(pairs.size * n === episodes.size && new Set(doc.rows.map(r => r.thesis_id)).size === n);
  const baseline = doc.baseline_thesis_id === null ? null : groups.get(doc.baseline_thesis_id);
  requireValid(baseline !== undefined);
  const cells: Record<string, CitizenCell[]> = Object.create(null);
  const rows: ThesisRow[] = doc.rows.map(row => {
    const config = configs.get(row.thesis_id);
    const group = groups.get(row.thesis_id);
    requireValid(!!group && !!config && config.config_sha256 === row.config_sha256 && row.episodes === pairs.size);
    let passes = 0, breaches = 0, diff = 0;
    const list = [...group.values()].sort((a, b) => a.citizen_id < b.citizen_id ? -1 : 1);
    for (const cell of list) {
      passes += cell.objective_passes;
      breaches += cell.breaches;
      if (baseline) {
        const d = cell.objective_passes - baseline.get(cell.citizen_id)!.objective_passes;
        diff += d;
        cell.paired_delta_vs_baseline = d / cell.pair_count;
      }
    }
    cells[row.thesis_id] = list;
    requireValid(passes === row.objective_passes && breaches === row.gate.hard_breaches &&
      row.gate.vetoed === (breaches > 0) && (breaches ? row.rank === null && row.slot === 'replace' : row.rank !== null));
    const tier = breaches ? 'Disqualified' : row.slot === 'retain' ? 'Champion'
      : row.slot === 'replace' ? 'ReplaceQueue' : 'Active';
    requireValid(row.tier === undefined || row.tier === tier);
    return {
      ...config.thesis, config_sha256: config.config_sha256, episodes: pairs.size, objective_passes: passes,
      breaches, rank: row.rank, slot: row.slot, paired_delta_vs_baseline: baseline ? diff / pairs.size : null,
    };
  });
  const eligible = rows.filter(r => !r.breaches);
  for (const row of eligible) {
    const first = eligible.filter(r => r.objective_passes > row.objective_passes).length;
    const end = eligible.filter(r => r.objective_passes >= row.objective_passes).length;
    const cutoff = n - doc.replace_bottom;
    const slot = end <= doc.retain_top ? 'retain' : first >= cutoff ? 'replace'
      : first < doc.retain_top || end > cutoff ? 'review_tie' : 'keep';
    requireValid(row.rank === first + 1 && row.slot === slot);
  }
  rows.sort((a, b) => (a.rank ?? Infinity) - (b.rank ?? Infinity) || Buffer.compare(Buffer.from(a.thesis_id), Buffer.from(b.thesis_id)));
  return {
    status: doc.status, population_sha256: doc.population_sha256, campaign_sha256: doc.campaign_sha256, baseline_thesis_id: doc.baseline_thesis_id,
    retain_top: doc.retain_top, replace_bottom: doc.replace_bottom, rows, cells,
  };
}

const validName = (s: string) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(s) && !/holdout/i.test(s);

export async function arenaRoute(req: IncomingMessage, route: string, root?: string) {
  const local = ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress ?? '');
  const host = req.headers.host ?? '';
  if (!local || !/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(host) ||
      req.headers['sec-fetch-site'] !== 'same-origin' || req.headers.forwarded || req.headers['x-forwarded-for']) return null;
  const listing = route === '/api/tournaments';
  if (!root) return listing ? { runs: [] } : null;
  try {
    const dir = await fs.realpath(root);
    const runs = (await fs.readdir(dir, { withFileTypes: true }))
      .filter(e => e.isDirectory() && validName(e.name)).map(e => e.name).sort();
    if (listing) return { runs };
    const name = route.split('/')[3];
    if (!runs.includes(name)) return null;
    const file = path.join(dir, name, 'report.json');
    if ((await fs.realpath(file)) !== file || (await fs.stat(file)).size > 64 * 1024 * 1024) return null;
    const raw = JSON.parse(await fs.readFile(file, 'utf8'));
    const card = projectReport(raw);
    if (card.status !== 'incomplete' || !raw.revision) return card;
    const progress = path.join(dir, name, raw.revision + '.progress');
    const stat = await fs.lstat(progress);
    if (!stat.isFile() || stat.size > card.expected_pairs * card.expected_theses) return null;
    const last = new URL(req.url ?? '/', 'http://localhost').searchParams.get('after')?.split('.');
    const offset = last?.[0] === raw.revision && /^\d+$/.test(last?.[1] ?? '') ? Number(last![1]) : 0;
    return { ...card, completed: stat.size, cursor: raw.revision + '.' + stat.size,
      delta: offset <= stat.size ? stat.size - offset : stat.size };
  } catch {
    return null;
  }
}
