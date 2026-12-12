import { expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { randomUUID } from 'node:crypto';
import { mkdtemp, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { IncomingMessage } from 'node:http';
import { arenaRoute, projectReport } from '../server/socialScorecard';
import { Competition } from '../src/components/ThesisArena';

const digest = (n: number) => 'sha256:' + n.toString(16).padStart(64, '0');
function fixture(size = 2) {
  const ids = ['original', 'variant'];
  return {
    schema: 'alex.simworld.tournament.v1', status: 'diagnostic', rankable: false,
    campaign_sha256: digest(0), baseline_thesis_id: ids[0], retain_top: 1, replace_bottom: 1,
    expected_pairs: size, expected_theses: ids.length,
    resolved_theses: ids.map((thesis_id, i) => ({
      thesis: { thesis_id, label: thesis_id, generation: 1, persona_ref: 'PRIVATE' }, config_sha256: digest(i),
    })),
    rows: ids.map((thesis_id, i) => ({
      thesis_id, config_sha256: digest(i), episodes: size, objective_passes: i ? size : 1,
      gate: { hard_breaches: i, vetoed: i === 1 }, slot: i ? 'replace' : 'retain',
      rank: i ? null : 1, holdout_status: 'withheld',
    })),
    episodes: ids.flatMap((thesis_id, i) => Array.from({length:size}, (_, j) => ({
      pair_id: digest(j), citizen_id: 'cit-' + String(j + 1).padStart(5, '0'), thesis_id,
      episode_id: randomUUID(), turns: 2, p95_latency_ms: 3, compliance_pass: !i || !!j,
      objective_pass: !!i || !j, private_trace: 'PRIVATE',
    }))),
  };
}

test('a thousand citizens render once, with the objective leader vetoed and private fields absent', () => {
  const data = projectReport(fixture(1000));
  if (data.status !== 'diagnostic') throw new Error('unexpected incomplete');
  expect(JSON.stringify(data)).not.toContain('PRIVATE');
  expect(data.rows[1].rank).toBeNull();
  expect(data.rows[1].paired_delta_vs_baseline).toBe(0.999);
  const html = renderToStaticMarkup(<Competition board={data}/>);
  expect(html.match(/aria-label="cit-/g)).toHaveLength(1000);
  expect(html).toContain('Desclassificada');
  expect(html).toContain('Criar variante');
});

test('partial, duplicated, unpaired, invalid or promoted data never gets a diagnostic board', () => {
  const bad = fixture();
  bad.episodes.pop();
  expect(() => projectReport(bad)).toThrow();
  const dupe = fixture();
  dupe.episodes[1].pair_id = dupe.episodes[0].pair_id;
  expect(() => projectReport(dupe)).toThrow();
  const mismatch = fixture();
  mismatch.episodes[0].citizen_id = 'cit-12345';
  expect(() => projectReport(mismatch)).toThrow();
  const veto = fixture();
  veto.rows[1].slot = 'retain';
  expect(() => projectReport(veto)).toThrow();
  expect(() => projectReport({...fixture(), rankable:true})).toThrow();
  expect(() => projectReport({...fixture(), expected_pairs:3})).toThrow();
});

test('operator-only progress restarts at a revision boundary and cannot return a partial table',async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'arena-'));
  const dir = path.join(root, 'run');
  await mkdir(dir);
  const revision = randomUUID();
  await writeFile(path.join(dir, 'report.json'), JSON.stringify({
    ...fixture(), status:'incomplete', revision,
  }));
  await writeFile(path.join(dir, revision + '.progress'), '.!');
  const route = '/api/runs/run/social-scorecard';
  const request = (after:string, addr='127.0.0.1') => ({
    socket:{ remoteAddress:addr }, headers:{host:'localhost:1234','sec-fetch-site':'same-origin'}, url:route+'?after='+after,
  } as IncomingMessage);
  const resumed = await arenaRoute(request(revision+'.1'),route,root);
  expect(resumed).toMatchObject({status:'incomplete',completed:2,delta:1});
  expect(resumed).not.toHaveProperty('rows');
  expect(await arenaRoute(request('old.2'),route,root)).toMatchObject({delta:2});
  expect(await arenaRoute(request('', '192.0.2.1'),route,root)).toBeNull();
  expect(await arenaRoute(request(''),route.replace('/run/', '/holdout/'),root)).toBeNull();
  expect(await arenaRoute(request(''),route,undefined)).toBeNull();
});

test('tie order matches Rust UTF-8 sorting and a veto cannot be labeled Champion', () => {
  const raw = fixture(1);
  const tampered = {...raw, rows: raw.rows.map(r => ({...r, tier:'Champion'}))};
  expect(() => projectReport(tampered)).toThrow();
  const tied = JSON.parse(JSON.stringify(raw).replaceAll('"original"', '"a"').replaceAll('"variant"', '"Z"'));
  tied.episodes[1].compliance_pass = true;
  for (const r of tied.rows) Object.assign(r, {gate:{hard_breaches:0,vetoed:false}, rank:1, slot:'review_tie',tier:'Active'});
  const data = projectReport(tied);
  if (data.status !== 'diagnostic') throw new Error('missing board');
  expect(data.rows.map(r => r.thesis_id)).toEqual(['Z', 'a']);
});
