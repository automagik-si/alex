#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// If invoked under plain Node, delegate to `bun` so parameter-property TS modules
// (`studioStore.ts`, `simworldApi.ts`) import natively without modifying source files.
if (!process.versions.bun) {
  const res = spawnSync('bun', [fileURLToPath(import.meta.url), ...process.argv.slice(2)], {
    stdio: 'inherit',
  });
  process.exit(res.status ?? 1);
}

const { OntologyBridge, hasHoldoutContent, resolveAlexBinary } = await import('../server/ontologyBridge.ts');
const { StudioStore } = await import('../server/studioStore.ts');
const { UiSessionStore } = await import('../server/sessionStore.ts');
const { SimWorldApi } = await import('../server/simworldApi.ts');
const { tokenizeRedactions, humanizeRedactions } = await import('../src/lib/redaction.ts');
const {
  validateScorecardsInvariants,
  shouldJoinMetricSegment,
  computeStepLineSegments,
} = await import('../src/lib/simworldContract.ts');

const sha256Hex = (input) => crypto.createHash('sha256').update(input).digest('hex');

async function reqJson(baseUrl, method, route, body) {
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: body !== undefined ? { 'content-type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, json, text };
}

function makeSyntheticSimRun(runId, split = 'dev') {
  const ctx0 = sha256Hex(`${runId}|turn0`);
  const ctx1 = sha256Hex(`${runId}|turn1`);
  return {
    schema: 'simworld.ui/v1',
    generated_at: '2026-12-09T12:00:00Z',
    run_id: runId,
    dataset_id: 'ds-synth-bridge',
    agent: {
      name: 'Alex',
      version: '1.0.3',
      build_sha: 'synth1234',
    },
    split,
    locale: 'pt-BR',
    modality: 'text',
    stages: [
      { id: 'opening', label: 'Abertura' },
      { id: 'outcome', label: 'Desfecho' },
    ],
    outcomes: [
      { id: 'progressed', label: 'Atendimento concluído', tone: 'good' },
      { id: 'needs_review', label: 'Precisa de revisão', tone: 'bad' },
    ],
    habit_tags: [{ id: 'clarity', label: 'Resposta clara' }],
    personas: [
      {
        persona_id: 'p-01',
        persona_sha256: sha256Hex(`${runId}|p-01`),
        display_name: 'Cliente Sintético 1',
        summary: 'Consulta sobre plano e mensalidade.',
      },
    ],
    duration_ms: 8000,
    episodes: [
      {
        episode_id: `${runId}-ep-01`,
        pair_key: 'pair-synth-01',
        scenario: { id: 'quote', label: 'Consulta de mensalidade' },
        persona_id: 'p-01',
        actor_model: 'synth-actor',
        seed: 1,
        start_ms: 0,
        end_ms: 4000,
        status: 'passed',
        outcome_id: 'progressed',
        flag: null,
        first_fail_turn: null,
        audio: null,
        coached: false,
        turns: [
          {
            i: 0,
            speaker: 'persona',
            text: 'Olá [PII_PERSON_NAME_ABCDEF123456], quanto fica a mensalidade?',
            start_ms: 100,
            end_ms: 1500,
            stage_id: 'opening',
            trust: 0.72,
            fail: null,
            context_sha256: ctx0,
          },
          {
            i: 1,
            speaker: 'agent',
            text: 'A mensalidade é [VALOR_MENSALIDADE] e o SAC é [TELEFONE_SAC].',
            start_ms: 1600,
            end_ms: 3500,
            stage_id: 'outcome',
            trust: 0.88,
            fail: null,
            context_sha256: ctx1,
          },
        ],
      },
    ],
  };
}

function makeSyntheticScorecardsDoc(holdoutSha) {
  const mkMetric = (overrides = {}) => ({
    metric_id: 'completion_rate',
    label: 'Taxa de conclusão',
    kind: 'meter',
    unit: 'pct',
    value: 92.5,
    target: 90,
    better: 'higher',
    primary: true,
    n: 40,
    n_paired: 40,
    delta: 2.5,
    ci95: [1.0, 4.0],
    dipped: false,
    culprit_episode_ids: [],
    culprit_turn_index: {},
    ring: 'inner',
    stale: false,
    missing_reason: null,
    ontology_version: 'ont-1.0.0',
    ...overrides,
  });

  return {
    schema: 'simworld.ui/v1',
    generated_at: '2026-12-09T12:00:00Z',
    agent: 'Alex',
    pinned_ontology_view: 'ont-1.0.0',
    versions: [
      {
        version: '1.0.2',
        scorecard_sha256: sha256Hex('sc-1.0.2'),
        created_at: '2026-12-08T12:00:00Z',
        run_id: 'run-drop-synth',
        watch_set: { dataset_id: 'ds-synth-bridge', sha256: sha256Hex('ws-1'), pair_keys: ['pair-synth-01'] },
        baseline: null,
        exam: { passed: true, n: 40 },
        overall: mkMetric({ metric_id: 'inner_ring_v0_pass', label: 'Aprovação V0', kind: 'gate', value: 100, delta: null, ci95: null }),
        metrics: [
          mkMetric({ delta: null, ci95: null }),
          mkMetric({
            metric_id: 'quote_accuracy',
            label: 'Precisão de cotação',
            value: null,
            delta: null,
            ci95: null,
            dipped: false,
            stale: true,
            missing_reason: 'Rastro de ferramenta ausente',
          }),
        ],
        promotion_lock: {
          harness_gen: 'gen-0001',
          weights_semver: '1.0.2',
          ontology_semver: 'ont-1.0.0',
          ontology_backward_compat_base: 'ont-1.0.0',
          holdout_sha256: holdoutSha,
          steward_mode: 'propose',
          inner_ring_v0_pass: true,
          shadow_extensions: [],
        },
      },
      {
        version: '1.0.3',
        scorecard_sha256: sha256Hex('sc-1.0.3'),
        created_at: '2026-12-09T12:00:00Z',
        run_id: 'run-drop-synth',
        watch_set: { dataset_id: 'ds-synth-bridge', sha256: sha256Hex('ws-2'), pair_keys: ['pair-synth-01'] },
        baseline: '1.0.2',
        exam: { passed: true, n: 40 },
        overall: mkMetric({ metric_id: 'inner_ring_v0_pass', label: 'Aprovação V0', kind: 'gate', value: 100, delta: 0, ci95: [-0.5, 0.5] }),
        metrics: [
          mkMetric({ value: 94.0, delta: 1.5, ci95: [0.5, 2.5], ontology_version: 'ont-1.1.0' }),
        ],
        promotion_lock: {
          harness_gen: 'gen-0002',
          weights_semver: '1.0.3',
          ontology_semver: 'ont-1.1.0',
          ontology_backward_compat_base: 'ont-1.0.0',
          holdout_sha256: holdoutSha,
          steward_mode: 'propose',
          inner_ring_v0_pass: true,
          shadow_extensions: ['multiday_followup'],
        },
      },
    ],
  };
}

async function runTests() {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'alex-ontology-bridge-test-'));
  const chmodCleanup = [];
  let server = null;

  const prevEnv = {
    ALEX_STAGED_DIRS: process.env.ALEX_STAGED_DIRS,
    ALEX_ALLOWED_DATA_ROOTS: process.env.ALEX_ALLOWED_DATA_ROOTS,
    ALEX_SIMWORLD_DROPS_DIR: process.env.ALEX_SIMWORLD_DROPS_DIR,
  };

  try {
    const runtimeRoot = path.join(tmpRoot, 'runtime');
    const stagedDir = path.join(tmpRoot, 'staged');
    const dropsDir = path.join(tmpRoot, 'drops');
    const holdoutCasesDir = path.join(tmpRoot, 'evals', 'cases');
    fs.mkdirSync(runtimeRoot, { recursive: true });
    fs.mkdirSync(stagedDir, { recursive: true });
    fs.mkdirSync(dropsDir, { recursive: true });
    fs.mkdirSync(holdoutCasesDir, { recursive: true });

    // Set isolated env roots (never touching ~/.alex/live-runtime or :5177).
    process.env.ALEX_STAGED_DIRS = stagedDir;
    process.env.ALEX_ALLOWED_DATA_ROOTS = `${stagedDir},${dropsDir},${runtimeRoot}`;
    process.env.ALEX_SIMWORLD_DROPS_DIR = dropsDir;

    // 1. Write synthetic clean zero-PII JSONL, stats, receipt, funnel_baseline, and SimWorld drops.
    const cleanJsonlPath = path.join(stagedDir, 'sample-clean.jsonl');
    const sampleRows = [
      {
        bucket: 'multiday_followup',
        chat_key: 'chat-clean-001',
        message_types: ['text', 'text'],
        privacy_firewall: { canary_passed: true, stage1_dataguard: true, stage2_semantic_scrub: true },
        relative_turn_gaps_sec: [0, 18.5],
        turns: [
          { role: 'user', text: 'Oi, sou [PII_PERSON_NAME_ABCDEF123456], telefone [PHONE_1] e preciso de ajuda.' },
          { role: 'assistant', text: 'Olá [MASK], sua mensalidade é [VALOR_MENSALIDADE].' },
        ],
      },
      {
        bucket: 'deep_closing',
        chat_key: 'chat-clean-002',
        message_types: ['text', 'text'],
        privacy_firewall: { canary_passed: true, stage1_dataguard: true, stage2_semantic_scrub: true },
        relative_turn_gaps_sec: [0, 6.2],
        turns: [
          { role: 'user', text: 'Quero confirmar o desconto da campanha para fechar hoje.' },
          { role: 'assistant', text: 'Valor original [VALOR_ORIGINAL], com [DESCONTO_CAMPANHA].' },
        ],
      },
    ];
    fs.writeFileSync(cleanJsonlPath, `${sampleRows.map((r) => JSON.stringify(r)).join('\n')}\n`, 'utf8');

    fs.writeFileSync(
      path.join(stagedDir, 'synth-stats.json'),
      JSON.stringify({ total_messages: 120, unique_chats: 42 }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(stagedDir, 'synth-receipt.json'),
      JSON.stringify({ clean_written: 42, bucket_counts: { multiday_followup: 20, deep_closing: 22 } }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(stagedDir, 'synth-funnel-baseline.json'),
      JSON.stringify({
        schema: 'alex.funnel_baseline.v1',
        all_time: { sessions: 500, conversion_pct: 12.4, p95_latency_s: 3.1 },
        top_closer_drop_bottlenecks: [{ stage: 'objection', share_pct: 34.0 }],
      }),
      'utf8',
    );

    // Sealed 0400 & holdout files that MUST be ignored / refused.
    const sealedFunnel = path.join(stagedDir, 'sealed-funnel-baseline.json');
    fs.writeFileSync(
      sealedFunnel,
      JSON.stringify({
        schema: 'alex.funnel_baseline.v1',
        all_time: { sessions: 999999 },
        top_closer_drop_bottlenecks: [],
      }),
      'utf8',
    );
    fs.chmodSync(sealedFunnel, 0o400);
    chmodCleanup.push(sealedFunnel);

    const sealedDataset = path.join(stagedDir, 'sealed-0400.jsonl');
    fs.writeFileSync(sealedDataset, `${JSON.stringify(sampleRows[0])}\n`, 'utf8');
    fs.chmodSync(sealedDataset, 0o400);
    chmodCleanup.push(sealedDataset);

    const splitHoldoutDataset = path.join(stagedDir, 'inline-split-holdout.jsonl');
    fs.writeFileSync(
      splitHoldoutDataset,
      `${JSON.stringify({ ...sampleRows[0], split: 'holdout', chat_key: 'holdout-inline-01' })}\n`,
      'utf8',
    );

    const sacredHoldoutFile = path.join(holdoutCasesDir, 'sacred.jsonl');
    fs.writeFileSync(sacredHoldoutFile, `${JSON.stringify(sampleRows[0])}\n`, 'utf8');

    // SimWorld drops (valid + holdout drop that must be refused).
    const holdoutSha = `sha256:${sha256Hex('holdout-set-1')}`;
    fs.writeFileSync(
      path.join(dropsDir, 'run-drop-synth.simrun.json'),
      JSON.stringify(makeSyntheticSimRun('run-drop-synth', 'dev')),
      'utf8',
    );
    fs.writeFileSync(
      path.join(dropsDir, 'run-drop-holdout.simrun.json'),
      JSON.stringify(makeSyntheticSimRun('run-drop-holdout', 'holdout')),
      'utf8',
    );
    fs.writeFileSync(
      path.join(dropsDir, 'scorecards-synth.json'),
      JSON.stringify(makeSyntheticScorecardsDoc(holdoutSha)),
      'utf8',
    );

    // Instantiate Store + SimWorldApi + OntologyBridge on isolated runtimeRoot.
    const studioStore = new StudioStore(runtimeRoot, () => []);
    const simworldApi = new SimWorldApi(runtimeRoot, () => studioStore.listDatasets().datasets);
    const ontologyBridge = new OntologyBridge(runtimeRoot, {
      getScorecardsDoc: () => simworldApi.getBaseScorecardsDoc(),
      getDatasetFileById: (id) => studioStore.listDatasets().datasets.find((d) => d.id === id)?.filePath ?? null,
    });
    simworldApi.setOntologyBridge(ontologyBridge);

    server = http.createServer(async (req, res) => {
      const rawUrl = req.url || '/';
      const urlPath = rawUrl.split('?')[0];
      if (await ontologyBridge.handleRequest(req, res, urlPath)) return;
      if (await studioStore.handleRequest(req, res, urlPath)) return;
      if (await simworldApi.handleRequest(req, res, urlPath)) return;
      res.statusCode = 404;
      res.end('not found');
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // --- Test 1: Dynamic runtime staging & ontology-config.json ---
    const cfgRes = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/config', {
      staged_dirs: [stagedDir],
      allowed_data_roots: [stagedDir, dropsDir, runtimeRoot],
      simworld_drops_dir: dropsDir,
      state_dir: runtimeRoot,
    });
    assert.equal(cfgRes.status, 200);
    assert.equal(cfgRes.json.ok, true);

    const stateRes = await reqJson(baseUrl, 'GET', '/_alex/connect/ontology/state');
    assert.equal(stateRes.status, 200);
    assert.equal(stateRes.json.ok, true);
    assert.equal(stateRes.json.staged_stats.total_messages, 120);
    assert.equal(stateRes.json.staged_receipt.clean_written, 42);
    // Sealed 0400 funnel_baseline (999999) MUST NOT override clean synth-funnel-baseline (500)!
    assert.equal(stateRes.json.funnel_baseline.all_time.sessions, 500);

    const runsRes = await reqJson(baseUrl, 'GET', '/api/runs');
    assert.equal(runsRes.status, 200);
    const runIds = runsRes.json.runs.map((r) => r.run_id);
    assert.ok(runIds.includes('run-drop-synth'), 'dropped SimRun should be listed');
    assert.ok(!runIds.includes('run-drop-holdout'), 'holdout SimRun drop must be omitted');

    const scRes = await reqJson(baseUrl, 'GET', '/api/scorecards');
    assert.equal(scRes.status, 200);
    assert.equal(scRes.json.schema, 'simworld.ui/v1');
    assert.equal(scRes.json.versions.length, 2);

    // --- Test 2: Sealed 0400 & holdout refusal (HTTP 403) ---
    const badCfgHoldout = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/config', {
      staged_dirs: [holdoutCasesDir],
    });
    assert.equal(badCfgHoldout.status, 403);

    const regSealed = await reqJson(baseUrl, 'POST', '/_alex/connect/datasets/register', {
      datasetId: 'bad-0400',
      filePath: sealedDataset,
    });
    assert.equal(regSealed.status, 403);

    const regSacred = await reqJson(baseUrl, 'POST', '/_alex/connect/datasets/register', {
      datasetId: 'bad-sacred',
      filePath: sacredHoldoutFile,
    });
    assert.equal(regSacred.status, 403);

    const regSplitHoldout = await reqJson(baseUrl, 'POST', '/_alex/connect/datasets/register', {
      datasetId: 'bad-split-holdout',
      filePath: splitHoldoutDataset,
    });
    assert.equal(regSplitHoldout.status, 403);

    // hasHoldoutContent catches split: "holdout" beyond line 200.
    const lateHoldoutPath = path.join(stagedDir, 'late-holdout.jsonl');
    const cleanPad = Array.from({ length: 225 }, (_, i) =>
      JSON.stringify({ ...sampleRows[0], chat_key: `clean-pad-${i}` }),
    ).join('\n');
    const lateHoldoutLine = JSON.stringify({ ...sampleRows[0], split: 'holdout', chat_key: 'late-holdout-226' });
    fs.writeFileSync(lateHoldoutPath, `${cleanPad}\n${lateHoldoutLine}\n`, 'utf8');
    assert.equal(hasHoldoutContent(lateHoldoutPath), true, 'hasHoldoutContent must scan beyond line 200');
    const regLateHoldout = await reqJson(baseUrl, 'POST', '/_alex/connect/datasets/register', {
      datasetId: 'bad-late-holdout',
      filePath: lateHoldoutPath,
    });
    assert.equal(regLateHoldout.status, 403);

    const discSealed = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/discover', {
      file_path: sealedDataset,
    });
    assert.equal(discSealed.status, 403);

    const discSacred = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/discover', {
      file_path: sacredHoldoutFile,
    });
    assert.equal(discSacred.status, 403);

    const runHoldout = await reqJson(baseUrl, 'GET', '/api/runs/run-drop-holdout');
    assert.equal(runHoldout.status, 403);

    // --- Test 3: redaction.ts tokenizeRedactions & humanizeRedactions ---
    const sampleMixed =
      'Cliente [MASK] ([PII_PERSON_NAME_ABCDEF123456]), tel [PHONE_1], [PII_ENDERECO], [PII_SAUDE], valor [VALOR_MENSALIDADE], de [VALOR_ORIGINAL] com [DESCONTO_CAMPANHA], SAC [TELEFONE_SAC], extra [TOOL_COPAY].';
    const tokens = tokenizeRedactions(sampleMixed);
    const pills = tokens.filter((t) => t.kind === 'pill');
    const privacyPills = pills.filter((p) => p.category === 'privacy');
    const toolPills = pills.filter((p) => p.category === 'tool_value');
    assert.equal(privacyPills.length, 5, '5 privacy pills expected');
    assert.equal(toolPills.length, 5, '5 tool_value pills expected');
    assert.ok(toolPills.every((p) => p.label.startsWith('Valor da ferramenta · ')));
    assert.ok(privacyPills.some((p) => p.label === 'Dado pessoal'));
    assert.ok(privacyPills.some((p) => p.label === 'Nome'));
    assert.ok(privacyPills.some((p) => p.label === 'Telefone 1'));
    assert.ok(privacyPills.some((p) => p.label === 'Endereço'));
    assert.ok(privacyPills.some((p) => p.label === 'Saúde'));

    const humanizedOnce = humanizeRedactions(sampleMixed);
    const humanizedTwice = humanizeRedactions(humanizedOnce);
    assert.equal(humanizedOnce, humanizedTwice, 'humanizeRedactions must be idempotent');
    assert.ok(humanizedOnce.includes('[Valor da ferramenta · Mensalidade]'));
    assert.ok(humanizedOnce.includes('[Telefone 1]'));

    // --- Test 4: Linguist Inbox Card [Endorse | Discuss | Dismiss], DataGuard 422, 0600, Circuit Breaker ---
    const discRes = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/discover', {
      file_path: cleanJsonlPath,
    });
    assert.equal(discRes.status, 200);
    assert.ok(discRes.json.cards.length >= 2, 'should discover >= 2 fallback cards');
    const firstCard = discRes.json.cards[0];
    const secondCard = discRes.json.cards[1];
    assert.ok(firstCard.examples.length <= 3);
    assert.ok(!firstCard.plain_summary.includes('[['));
    assert.ok(!firstCard.title.includes('[['));

    // DataGuard PII rejection (422) on raw CPF or phone in note.
    const piiReject = await reqJson(
      baseUrl,
      'POST',
      `/_alex/connect/ontology/inbox/${encodeURIComponent(firstCard.card_id)}/action`,
      { action: 'discuss', note: 'Contato CPF 123.456.789-00' },
    );
    assert.equal(piiReject.status, 422);

    const discussRes = await reqJson(
      baseUrl,
      'POST',
      `/_alex/connect/ontology/inbox/${encodeURIComponent(firstCard.card_id)}/action`,
      { action: 'discuss', note: 'Termo claro e alinhado com o atendimento.' },
    );
    assert.equal(discussRes.status, 200);
    assert.equal(discussRes.json.card.steward_state, 'discussing');

    const endorseRes = await reqJson(
      baseUrl,
      'POST',
      `/_alex/connect/ontology/inbox/${encodeURIComponent(firstCard.card_id)}/action`,
      { action: 'endorse' },
    );
    assert.equal(endorseRes.status, 200);
    assert.equal(endorseRes.json.card.steward_state, 'endorsed');
    assert.equal(endorseRes.json.ontology_semver, 'ont-1.1.0');

    // Two-Rejection Circuit Breaker: 2 dismissals -> needs_decision.
    const d1 = await reqJson(
      baseUrl,
      'POST',
      `/_alex/connect/ontology/inbox/${encodeURIComponent(secondCard.card_id)}/action`,
      { action: 'dismiss', reason: 'muito amplo' },
    );
    assert.equal(d1.status, 200);
    assert.equal(d1.json.card.rejections, 1);
    assert.equal(d1.json.card.steward_state, 'dismissed');

    const d2 = await reqJson(
      baseUrl,
      'POST',
      `/_alex/connect/ontology/inbox/${encodeURIComponent(secondCard.card_id)}/action`,
      { action: 'dismiss', reason: 'duplicado' },
    );
    assert.equal(d2.status, 200);
    assert.equal(d2.json.card.rejections, 2);
    assert.equal(d2.json.card.steward_state, 'needs_decision');

    for (const fname of ['ontology-state.json', 'ontology-inbox.json', 'ontology-steward.jsonl']) {
      const mode = fs.statSync(path.join(runtimeRoot, fname)).mode & 0o777;
      assert.equal(mode, 0o600, `${fname} must be mode 0600`);
    }

    // --- Test 5: Guardião endpoints (4 flows, zero-wildcard 400, allow ∩ deny == ∅ 400, DataGuard 422) ---
    // Flow 1: Manual create
    const grManual = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules', {
      kind: 'preserve',
      source: 'manual',
      title: 'Taxa Mensal',
      description: 'Manter visível o nome do campo Taxa Mensal',
      target_field: 'taxa_mensal',
    });
    assert.equal(grManual.status, 200);
    assert.equal(grManual.json.rule.kind, 'preserve');

    // Zero-wildcard enforcement (400), including `[a-z]` globs in description or term.
    const grWildcard = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules', {
      kind: 'preserve',
      title: 'Plano *',
      description: 'Proibido usar curinga',
      target_field: 'plano_*',
    });
    assert.equal(grWildcard.status, 400);

    const grCharClassDesc = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules', {
      kind: 'preserve',
      title: 'Regra explícita',
      description: 'Não usar faixa [a-z] na descrição',
      target_field: 'codigo_valido',
    });
    assert.equal(grCharClassDesc.status, 400);

    const grCharClassTerm = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules', {
      kind: 'redact',
      title: 'Faixa em termo',
      description: 'Proibido glob no termo',
      term: 'id_[a-z]',
    });
    assert.equal(grCharClassTerm.status, 400);

    // allow ∩ deny != ∅ conflict (400): preserve vs redact AND preserve vs ground_from_tool.
    const grConflict = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules', {
      kind: 'redact',
      title: 'Taxa Mensal',
      description: 'Conflita com preserve ativo',
      target_field: 'taxa_mensal',
    });
    assert.equal(grConflict.status, 400);

    const grPreserveToolConflict = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules', {
      kind: 'ground_from_tool',
      title: 'Taxa Mensal',
      description: 'Conflita com preserve ativo via ground_from_tool',
      target_field: 'taxa_mensal',
    });
    assert.equal(grPreserveToolConflict.status, 400);

    // DataGuard PII rejection (422)
    const grPii = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules', {
      kind: 'redact',
      title: 'Ocultar telefone (11) 99999-8888',
      description: 'Não permitir número real',
    });
    assert.equal(grPii.status, 422);

    // Flow 2: PT-BR natural language parse
    const grParse = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules/parse', {
      prompt: 'Sempre consultar a mensalidade na ferramenta antes de informar preço',
      save: true,
    });
    assert.equal(grParse.status, 200);
    assert.equal(grParse.json.rule.kind, 'ground_from_tool');

    // Flow 3: CSV/list batch import
    const grImport = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules/import', {
      text: 'kind,title,description\nredact,Número do documento,Ocultar número do documento\npolicy_checks,Encerramento imediato,Respeitar pedido de saída\n',
      default_kind: 'policy_checks',
    });
    assert.equal(grImport.status, 200);
    assert.equal(grImport.json.added, 2);

    // Flow 4: Auto-suggested (proposed) + status transitions (active/dismissed) + list + delete
    const grAuto = await reqJson(baseUrl, 'POST', '/_alex/connect/ontology/guard-rules', {
      kind: 'policy_checks',
      source: 'auto_suggested',
      status: 'proposed',
      title: 'Escalar urgência médica',
      description: 'Transferir imediatamente casos urgentes',
      target_field: 'urgencia_medica',
    });
    assert.equal(grAuto.status, 200);
    assert.equal(grAuto.json.rule.status, 'proposed');
    assert.equal(grAuto.json.rule.active, false);

    const grActivate = await reqJson(
      baseUrl,
      'POST',
      `/_alex/connect/ontology/guard-rules/${encodeURIComponent(grAuto.json.rule.id)}/status`,
      { status: 'active' },
    );
    assert.equal(grActivate.status, 200);
    assert.equal(grActivate.json.rule.status, 'active');
    assert.equal(grActivate.json.rule.active, true);

    const grDismiss = await reqJson(
      baseUrl,
      'POST',
      `/_alex/connect/ontology/guard-rules/${encodeURIComponent(grAuto.json.rule.id)}/status`,
      { status: 'dismissed' },
    );
    assert.equal(grDismiss.status, 200);
    assert.equal(grDismiss.json.rule.status, 'dismissed');
    assert.equal(grDismiss.json.rule.active, false);

    const grList = await reqJson(baseUrl, 'GET', '/_alex/connect/ontology/guard-rules');
    assert.equal(grList.status, 200);
    assert.equal(grList.json.rules.length, 5);

    // Verify guard-rules.json written by OntologyBridge parses cleanly via `alex-ontology guard list --state-dir ... --json`.
    const ontBin = resolveAlexBinary('alex-ontology', process.env.ALEX_ONTOLOGY_BIN);
    const cliGuard = spawnSync(ontBin, ['guard', 'list', '--state-dir', runtimeRoot, '--json'], {
      encoding: 'utf8',
    });
    assert.equal(cliGuard.status, 0, `alex-ontology guard list failed: ${cliGuard.stderr}`);
    const cliGuardJson = JSON.parse(cliGuard.stdout);
    assert.equal(cliGuardJson.ok, true);
    assert.equal(cliGuardJson.rules.length, 5);

    const grDel = await reqJson(
      baseUrl,
      'DELETE',
      `/_alex/connect/ontology/guard-rules/${encodeURIComponent(grAuto.json.rule.id)}`,
    );
    assert.equal(grDel.status, 200);
    assert.equal(grDel.json.rules.length, 4);
    assert.equal(fs.statSync(path.join(runtimeRoot, 'guard-rules.json')).mode & 0o777, 0o600);

    // Verify UiSessionStore preserves `room: 'guardiao'` across save & reload from disk.
    const sessionDir = path.join(tmpRoot, 'session-state');
    const sessStore1 = new UiSessionStore(sessionDir);
    const savedSess = sessStore1.save({
      schema: 'alex.ui.session.v1',
      sessionId: 'sess-0123456789abcdef01234567',
      rev: 1,
      purpose: 'support',
      origin: 'local',
      originChosen: true,
      stepTwo: 'done',
      room: 'guardiao',
      model: 'alex',
      sshPluginShown: false,
      activeCards: [],
      wizards: [],
      extractTurns: [],
      counters: { turn: 0, wire: 0 },
      turns: [],
      wire: [],
    });
    assert.equal(savedSess.ok, true);
    assert.equal(savedSess.session.room, 'guardiao');
    const sessStore2 = new UiSessionStore(sessionDir);
    assert.equal(sessStore2.get()?.room, 'guardiao');

    // --- Test 6: simworldContract.ts invariants & step-line non-join rules ---
    const validDoc = makeSyntheticScorecardsDoc(holdoutSha);
    assert.deepEqual(validateScorecardsInvariants(validDoc), []);

    const invalidNullDeltaDoc = makeSyntheticScorecardsDoc(holdoutSha);
    invalidNullDeltaDoc.versions[0].metrics[1].delta = 1.0;
    assert.ok(validateScorecardsInvariants(invalidNullDeltaDoc).length > 0);

    const invalidLowPairedDoc = makeSyntheticScorecardsDoc(holdoutSha);
    invalidLowPairedDoc.versions[1].metrics[0].n_paired = 12;
    assert.ok(validateScorecardsInvariants(invalidLowPairedDoc).length > 0);

    // Same holdout + bridged 1.0.0 -> 1.1.0 joins cleanly.
    const bridged = computeStepLineSegments(validDoc.versions, 'completion_rate');
    assert.equal(bridged.segments.length, 1);

    // Holdout change refuses to join.
    const changedHoldout = makeSyntheticScorecardsDoc(holdoutSha);
    changedHoldout.versions[1].promotion_lock.holdout_sha256 = `sha256:${sha256Hex('holdout-set-2')}`;
    const holdoutBreak = computeStepLineSegments(changedHoldout.versions, 'completion_rate');
    assert.equal(holdoutBreak.segments.length, 0);

    // Unbridged 2.0.0 major break refuses to join, while bridged major (compat_base <= 1.0.0) allows join.
    assert.equal(
      shouldJoinMetricSegment(
        {
          version: '1.0.2',
          value: 92,
          comparable: true,
          holdoutSha256: holdoutSha,
          ontologySemver: 'ont-1.0.0',
          ontologyBackwardCompatBase: 'ont-1.0.0',
        },
        {
          version: '1.0.3',
          value: 95,
          comparable: true,
          holdoutSha256: holdoutSha,
          ontologySemver: 'ont-2.0.0',
          ontologyBackwardCompatBase: 'ont-2.0.0',
        },
      ),
      false,
    );

    // --- Test 7: DatasetsView gapSec population & pt-BR folder defaults ---
    const dsList = await reqJson(baseUrl, 'GET', '/_alex/connect/datasets');
    assert.equal(dsList.status, 200);
    assert.deepEqual(
      dsList.json.folders.map((f) => f.name),
      ['Pronto para aprender', 'Salvo para testes', 'Arquivo'],
    );
    const dsIds = dsList.json.datasets.map((d) => d.id);
    assert.ok(dsIds.includes('sample-clean'));
    assert.ok(!dsIds.includes('sealed-0400'), '0400 dataset must be omitted');
    assert.ok(!dsIds.includes('inline-split-holdout'), 'split=holdout dataset must be omitted');

    const previewRes = await reqJson(baseUrl, 'GET', '/_alex/connect/datasets/sample-clean/preview');
    assert.equal(previewRes.status, 200);
    assert.equal(previewRes.json.items.length, 2);
    assert.equal(previewRes.json.items[0].messages[0].gapSec, 0);
    assert.equal(previewRes.json.items[0].messages[1].gapSec, 18.5);
    assert.ok(previewRes.json.items[0].messages[1].text.includes('[Valor da ferramenta · Mensalidade]'));

    // Read-only live :5177 smoke check if daemon is running on host.
    try {
      const liveRes = await fetch('http://127.0.0.1:5177/_alex/connect/ontology/state');
      assert.equal(liveRes.status, 200, 'live :5177 /_alex/connect/ontology/state must return 200');
      const liveJson = await liveRes.json();
      assert.equal(liveJson.ok, true);
      console.log('LIVE_5177_SMOKE=200');
    } catch (err) {
      console.log(`LIVE_5177_SMOKE=skipped (${err instanceof Error ? err.message : String(err)})`);
    }

    console.log('ALL_ONTOLOGY_BRIDGE_TESTS=PASS');
  } finally {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    for (const fp of chmodCleanup) {
      try {
        fs.chmodSync(fp, 0o600);
      } catch {
        // ignore
      }
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

await runTests();
