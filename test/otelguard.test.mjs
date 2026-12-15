import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { parseOtelConfig } from '../src/parser.mjs';
import { generateOtelConfig } from '../src/tuner.mjs';
import {
  PRESETS,
  RULE_CATALOG,
  auditOtelConfig,
  computeGradeAndScore,
  formatMarkdownReport,
  shouldFailGate,
} from '../src/analyzer.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');
const BIN = join(ROOT, 'bin', 'otelguard.mjs');
const HTML_PATH = join(ROOT, 'docs', 'index.html');

const CLEAN_2GB = generateOtelConfig({ ramMB: 2048, env: 'prod', samplingPct: 10 }).yaml;

function ruleIds(res) {
  return [...new Set(res.findings.map((f) => f.id))];
}

// ── 1. Parser & Prototype-Pollution Safety Tests ──────────────────────────────

test('parseOtelConfig parses sections, empty component blocks, flow syntax, and blocks prototype pollution', () => {
  const raw = `
extensions:
  health_check:
  __proto__:
    polluted: true
receivers:
  otlp/prod:
    protocols:
      grpc:
processors:
  memory_limiter: { limit_mib: 1500, spike_limit_mib: 300 }
exporters:
  otlp/backend:
    endpoint: "gw.internal:4317"
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp/prod]
      processors: [memory_limiter]
      exporters: [otlp/backend]
`;
  const parsed = parseOtelConfig(raw);
  assert.equal(({}).polluted, undefined);
  assert.ok(Object.prototype.hasOwnProperty.call(parsed.extensions, 'health_check'));
  assert.ok(Object.prototype.hasOwnProperty.call(parsed.receivers['otlp/prod'].protocols, 'grpc'));
  assert.equal(parsed.processors.memory_limiter.limit_mib, 1500);
  assert.deepEqual(parsed.service.pipelines.traces.exporters, ['otlp/backend']);
});

test('parseOtelConfig handles comments outside quotes, # inside quotes, and block scalars', () => {
  const raw = `
# top comment
processors:
  transform:
    note: |
      line one
      line two
    tag: "keep # hash inside quotes" # trailing comment
`;
  const parsed = parseOtelConfig(raw);
  assert.equal(parsed.processors.transform.tag, 'keep # hash inside quotes');
  assert.equal(parsed.processors.transform.note, 'line one\nline two');
});

test('OTEL006 accepts attributes/transform and OTEL008 accepts probabilistic_sampler without false positives', () => {
  const alt = CLEAN_2GB
    .replace('  redaction:\n', '  attributes/pii:\n')
    .replace('  tail_sampling:\n', '  probabilistic_sampler:\n')
    .replace('processors: [memory_limiter, resourcedetection, redaction, tail_sampling, batch]', 'processors: [memory_limiter, resourcedetection, attributes/pii, probabilistic_sampler, batch]')
    .replace('processors: [memory_limiter, resourcedetection, redaction, batch]', 'processors: [memory_limiter, resourcedetection, attributes/pii, batch]');
  const res = auditOtelConfig(alt, { ramMB: 2048 });
  assert.ok(!ruleIds(res).includes('OTEL006'));
  assert.ok(!ruleIds(res).includes('OTEL008'));
});

test('OTEL011 catches public zpages and OTEL012 accepts k8sattributes', () => {
  const zpagesBad = CLEAN_2GB
    .replace('  bearertokenauth/server:', '  zpages:\n    endpoint: "0.0.0.0:55679"\n  bearertokenauth/server:')
    .replace('extensions: [health_check, bearertokenauth/server]', 'extensions: [health_check, bearertokenauth/server, zpages]');
  assert.ok(auditOtelConfig(zpagesBad, { ramMB: 2048 }).findings.some((f) => f.id === 'OTEL011' && f.severity === 'critical'));

  const k8sMeta = CLEAN_2GB.replace(/resourcedetection/g, 'k8sattributes');
  assert.ok(!ruleIds(auditOtelConfig(k8sMeta, { ramMB: 2048 })).includes('OTEL012'));
});

test('OTEL015 accepts gzip compression as valid egress compression', () => {
  const gzipCfg = CLEAN_2GB.replace('compression: zstd', 'compression: gzip');
  const res = auditOtelConfig(gzipCfg, { ramMB: 2048 });
  assert.equal(res.score, 100);
  assert.equal(res.grade, 'A+');
});

// ── 2. All 18 Rules Catalog & Individual Verification (OTEL001–OTEL018) ───────

test('RULE_CATALOG contains all 18 rules OTEL001 through OTEL018', () => {
  assert.equal(RULE_CATALOG.length, 18);
  const ids = RULE_CATALOG.map((r) => r.id);
  for (let i = 1; i <= 18; i += 1) {
    assert.ok(ids.includes(`OTEL${String(i).padStart(3, '0')}`), `missing OTEL${String(i).padStart(3, '0')}`);
  }
});

test('OTEL001 detects missing memory_limiter and memory_limiter not at index 0', () => {
  const missing = CLEAN_2GB.replace('processors: [memory_limiter, resourcedetection, redaction, tail_sampling, batch]', 'processors: [resourcedetection, redaction, tail_sampling, batch]');
  assert.ok(ruleIds(auditOtelConfig(missing, { ramMB: 2048 })).includes('OTEL001'));

  const wrongPos = CLEAN_2GB.replace('processors: [memory_limiter, resourcedetection, redaction, tail_sampling, batch]', 'processors: [resourcedetection, memory_limiter, redaction, tail_sampling, batch]');
  assert.ok(ruleIds(auditOtelConfig(wrongPos, { ramMB: 2048 })).includes('OTEL001'));
});

test('OTEL002 detects missing batch processor', () => {
  const noBatch = CLEAN_2GB.replace('processors: [memory_limiter, resourcedetection, batch]', 'processors: [memory_limiter, resourcedetection]');
  assert.ok(ruleIds(auditOtelConfig(noBatch, { ramMB: 2048 })).includes('OTEL002'));
});

test('OTEL003 detects public 0.0.0.0:4317/4318 OTLP endpoint without TLS and auth', () => {
  const open = `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: "0.0.0.0:4317"
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: []
      exporters: []
`;
  const res = auditOtelConfig(open);
  assert.ok(ruleIds(res).includes('OTEL003'));
  assert.equal(res.findings.find((f) => f.id === 'OTEL003').severity, 'critical');
});

test('OTEL004 detects exporter tls.insecure: true and insecure_skip_verify: true', () => {
  const r1 = auditOtelConfig(CLEAN_2GB.replace('insecure: false', 'insecure: true'), { ramMB: 2048 });
  assert.ok(ruleIds(r1).includes('OTEL004'));

  const r2 = auditOtelConfig(CLEAN_2GB.replace('insecure_skip_verify: false', 'insecure_skip_verify: true'), { ramMB: 2048 });
  assert.ok(ruleIds(r2).includes('OTEL004'));
});

test('OTEL005 detects hardcoded plaintext API keys/tokens while allowing ${env:...} references', () => {
  const clean = auditOtelConfig(CLEAN_2GB, { ramMB: 2048 });
  assert.ok(!ruleIds(clean).includes('OTEL005'));

  const leaked = CLEAN_2GB
    .replace('Bearer ${env:OTLP_API_KEY}', 'Bearer sk-hardcoded-live-key-12345')
    .replace('${env:OTLP_INGEST_TOKEN}', 'literal-ingest-secret');
  const res = auditOtelConfig(leaked, { ramMB: 2048 });
  assert.equal(res.findings.filter((f) => f.id === 'OTEL005').length, 2);
});

test('OTEL006 detects traces/logs pipelines missing PII redaction processor', () => {
  const noRedact = CLEAN_2GB.replace('processors: [memory_limiter, resourcedetection, redaction, batch]', 'processors: [memory_limiter, resourcedetection, batch]');
  assert.ok(ruleIds(auditOtelConfig(noRedact, { ramMB: 2048 })).includes('OTEL006'));
});

test('OTEL007 detects missing sending_queue/retry_on_failure and oversized queue_size > 20000', () => {
  const bigQ = CLEAN_2GB.replace('queue_size: 5000', 'queue_size: 40000');
  assert.ok(ruleIds(auditOtelConfig(bigQ, { ramMB: 2048 })).includes('OTEL007'));

  const noRetry = CLEAN_2GB.replace(/retry_on_failure:\n([\s\S]*?)max_elapsed_time: 300s/, 'retry_on_failure:\n      enabled: false');
  assert.ok(ruleIds(auditOtelConfig(noRetry, { ramMB: 2048 })).includes('OTEL007'));
});

test('OTEL008 detects traces pipeline missing tail_sampling / probabilistic_sampler', () => {
  const noSamp = CLEAN_2GB.replace('processors: [memory_limiter, resourcedetection, redaction, tail_sampling, batch]', 'processors: [memory_limiter, resourcedetection, redaction, batch]');
  assert.ok(ruleIds(auditOtelConfig(noSamp, { ramMB: 2048 })).includes('OTEL008'));
});

test('OTEL009 detects active debug/logging exporter with verbosity: detailed', () => {
  const res = auditOtelConfig(PRESETS.oomOpenApiKeyDebug.content, { ramMB: 2048 });
  assert.ok(ruleIds(res).includes('OTEL009'));
});

test('OTEL010 detects broken pipeline component references (critical) and orphaned declared components (medium)', () => {
  const res = auditOtelConfig(PRESETS.brokenRefWrongBatch.content, { ramMB: 2048 });
  const otel010 = res.findings.filter((f) => f.id === 'OTEL010');
  assert.ok(otel010.some((f) => f.severity === 'critical' && /ghost_exporter_missing/.test(f.target)));
  assert.ok(otel010.some((f) => f.severity === 'medium' && /unused_ext/.test(f.target)));
});

test('OTEL011 detects missing health_check extension and public 0.0.0.0 pprof/zpages exposure', () => {
  const noHc = CLEAN_2GB.replace('extensions: [health_check, bearertokenauth/server]', 'extensions: [bearertokenauth/server]');
  assert.ok(ruleIds(auditOtelConfig(noHc, { ramMB: 2048 })).includes('OTEL011'));

  const pubPprof = auditOtelConfig(PRESETS.billingBombPublicPprof.content, { ramMB: 1024 });
  assert.ok(pubPprof.findings.some((f) => f.id === 'OTEL011' && f.severity === 'critical'));
});

test('OTEL012 detects pipelines missing resourcedetection / k8sattributes', () => {
  const noMeta = CLEAN_2GB.replace('processors: [memory_limiter, resourcedetection, batch]', 'processors: [memory_limiter, batch]');
  assert.ok(ruleIds(auditOtelConfig(noMeta, { ramMB: 2048 })).includes('OTEL012'));
});

test('OTEL013 enforces memory_limiter <= 85% container RAM and balanced spike_limit_mib', () => {
  const oom = CLEAN_2GB.replace('limit_mib: 1536', 'limit_mib: 1900');
  const resOom = auditOtelConfig(oom, { ramMB: 2048 });
  assert.ok(resOom.findings.some((f) => f.id === 'OTEL013' && f.severity === 'critical'));
  assert.equal(resOom.memory.limitMib, 1900);
  assert.equal(resOom.memory.maxAllowedMib, 1740.8);

  const badSpike = CLEAN_2GB.replace('spike_limit_mib: 307', 'spike_limit_mib: 50');
  assert.ok(auditOtelConfig(badSpike, { ramMB: 2048 }).findings.some((f) => f.id === 'OTEL013' && f.severity === 'high'));
});

test('OTEL014 detects batch processor missing send_batch_max_size', () => {
  const noMax = CLEAN_2GB.replace('    send_batch_max_size: 8192\n', '');
  assert.ok(ruleIds(auditOtelConfig(noMax, { ramMB: 2048 })).includes('OTEL014'));
});

test('OTEL015 detects compression: none or omitted compression on exporter', () => {
  const noComp = CLEAN_2GB.replace('compression: zstd', 'compression: none');
  assert.ok(ruleIds(auditOtelConfig(noComp, { ramMB: 2048 })).includes('OTEL015'));
});

test('OTEL016 detects wildcard CORS allowed_origins: ["*"] on HTTP receiver', () => {
  const badCors = CLEAN_2GB.replace('- "https://app.prod.internal"', '- "*"');
  assert.ok(ruleIds(auditOtelConfig(badCors, { ramMB: 2048 })).includes('OTEL016'));
});

test('OTEL017 detects public telemetry metrics 0.0.0.0:8888 or missing JSON log encoding', () => {
  const pubTel = CLEAN_2GB.replace('address: "127.0.0.1:8888"', 'address: "0.0.0.0:8888"');
  assert.ok(ruleIds(auditOtelConfig(pubTel, { ramMB: 2048 })).includes('OTEL017'));
});

test('OTEL018 detects batch placed before redaction/tail_sampling and empty pipelines', () => {
  const wrongOrder = CLEAN_2GB.replace(
    'processors: [memory_limiter, resourcedetection, redaction, tail_sampling, batch]',
    'processors: [memory_limiter, batch, resourcedetection, redaction, tail_sampling]',
  );
  assert.ok(ruleIds(auditOtelConfig(wrongOrder, { ramMB: 2048 })).includes('OTEL018'));

  const emptyPipe = CLEAN_2GB.replace('exporters: [otlp/backend]', 'exporters: []');
  assert.ok(ruleIds(auditOtelConfig(emptyPipe, { ramMB: 2048 })).includes('OTEL018'));
});

// ── 3. Tuner Round-Trip 100/100 Grade A+ Verification ─────────────────────────

test('generateOtelConfig round-trips to strictly 100/100 Grade A+ (0 findings) across RAM tiers, envs & sampling rates', () => {
  const rams = [512, 1024, 2048, 4096];
  const envs = ['prod', 'staging'];
  const samplings = [5, 10, 25];

  for (const ramMB of rams) {
    for (const env of envs) {
      for (const samplingPct of samplings) {
        const tuned = generateOtelConfig({ ramMB, env, samplingPct });
        const audited = auditOtelConfig(tuned.yaml, { ramMB });
        assert.equal(
          audited.score,
          100,
          `Expected 100/100 for ram=${ramMB}, env=${env}, samp=${samplingPct}, got ${audited.score}: ${JSON.stringify(audited.findings)}`,
        );
        assert.equal(audited.grade, 'A+');
        assert.equal(audited.findings.length, 0);
        assert.ok(audited.memory.limitMib <= audited.memory.maxAllowedMib);
      }
    }
  }
});

// ── 4. Built-in 4 Presets, Gate, Scoring & Markdown Tests ─────────────────────

test('All 4 PRESETS produce expected grades, rules, and memory ledgers', () => {
  const r1 = auditOtelConfig(PRESETS.oomOpenApiKeyDebug.content, { ramMB: PRESETS.oomOpenApiKeyDebug.ramMB });
  assert.equal(r1.grade, 'F');
  assert.equal(r1.score, 0);
  assert.ok(ruleIds(r1).includes('OTEL001'));
  assert.ok(ruleIds(r1).includes('OTEL003'));
  assert.ok(ruleIds(r1).includes('OTEL004'));
  assert.ok(ruleIds(r1).includes('OTEL005'));
  assert.ok(ruleIds(r1).includes('OTEL009'));

  const r2 = auditOtelConfig(PRESETS.brokenRefWrongBatch.content, { ramMB: PRESETS.brokenRefWrongBatch.ramMB });
  assert.equal(r2.grade, 'F');
  assert.ok(ruleIds(r2).includes('OTEL001'));
  assert.ok(ruleIds(r2).includes('OTEL010'));
  assert.ok(ruleIds(r2).includes('OTEL013'));
  assert.ok(ruleIds(r2).includes('OTEL018'));

  const r3 = auditOtelConfig(PRESETS.billingBombPublicPprof.content, { ramMB: PRESETS.billingBombPublicPprof.ramMB });
  assert.ok(ruleIds(r3).includes('OTEL006'));
  assert.ok(ruleIds(r3).includes('OTEL008'));
  assert.ok(ruleIds(r3).includes('OTEL011'));

  const r4 = auditOtelConfig(PRESETS.hardenedProd2GB.content, { ramMB: PRESETS.hardenedProd2GB.ramMB });
  assert.equal(r4.score, 100);
  assert.equal(r4.grade, 'A+');
  assert.equal(r4.findings.length, 0);
});

test('shouldFailGate, computeGradeAndScore, and formatMarkdownReport work accurately', () => {
  const r3 = auditOtelConfig(PRESETS.billingBombPublicPprof.content, { ramMB: 1024 });
  assert.equal(shouldFailGate(r3, 'critical'), true);
  const rClean = auditOtelConfig(CLEAN_2GB, { ramMB: 2048 });
  assert.equal(shouldFailGate(rClean, 'medium'), false);
  assert.equal(computeGradeAndScore([]).grade, 'A+');

  const md = formatMarkdownReport(r3, 'Custom OTel Report');
  assert.match(md, /## Custom OTel Report/);
  assert.match(md, /Memory Limiter Ledger:/);
  assert.match(md, /`OTEL008`/);

  const cleanMd = formatMarkdownReport(rClean);
  assert.match(cleanMd, /All 18 OpenTelemetry Collector OOM, pipeline topology, security, PII & cost rules passed/);
});

// ── 5. CLI End-to-End Integration Tests ───────────────────────────────────────

test('CLI audit exits 2 on --fail-on high for bad config and exits 0 for hardened config', () => {
  const dir = mkdtempSync(join(tmpdir(), 'otelguard-cli-'));
  try {
    const badFile = join(dir, 'bad.yaml');
    const goodFile = join(dir, 'good.yaml');
    writeFileSync(badFile, PRESETS.oomOpenApiKeyDebug.content, 'utf8');
    writeFileSync(goodFile, CLEAN_2GB, 'utf8');

    const failRun = spawnSync('node', [BIN, 'audit', badFile, '--ram-mb', '2048', '--fail-on', 'high', '--json'], { encoding: 'utf8' });
    assert.equal(failRun.status, 2);
    const parsedFail = JSON.parse(failRun.stdout);
    assert.equal(parsedFail.grade, 'F');
    assert.ok(parsedFail.findings.length >= 10);

    const okRun = spawnSync('node', [BIN, 'audit', '--json', goodFile, '--ram-mb', '2048', '--fail-on', 'medium'], { encoding: 'utf8' });
    assert.equal(okRun.status, 0);
    const parsedOk = JSON.parse(okRun.stdout);
    assert.equal(parsedOk.grade, 'A+');
    assert.equal(parsedOk.score, 100);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI audit supports stdin ("-") and --md output', () => {
  const res = spawnSync('node', [BIN, 'audit', '-', '--ram-mb', '2048', '--md'], {
    input: PRESETS.brokenRefWrongBatch.content,
    encoding: 'utf8',
  });
  assert.equal(res.status, 0);
  assert.match(res.stdout, /OTEL010/);
  assert.match(res.stdout, /OTEL018/);
});

test('CLI tune generates valid JSON and Grade A+ round-trip config', () => {
  const out = execFileSync('node', [BIN, 'tune', '--ram-mb', '4096', '--env', 'staging', '--sampling', '25', '--json'], {
    encoding: 'utf8',
  });
  const tuned = JSON.parse(out);
  assert.equal(tuned.hardware.ramMB, 4096);
  assert.equal(tuned.computed.limitMib, 3072);
  const audited = auditOtelConfig(tuned.yaml, { ramMB: 4096 });
  assert.equal(audited.score, 100);
  assert.equal(audited.grade, 'A+');
});

test('CLI demo runs all 4 scenarios cleanly in --json and human modes', () => {
  const outJson = execFileSync('node', [BIN, 'demo', '--json'], { encoding: 'utf8' });
  const scenarios = JSON.parse(outJson);
  assert.equal(scenarios.length, 4);
  assert.equal(scenarios[3].id, 'hardenedProd2GB');
  assert.equal(scenarios[3].result.score, 100);
  assert.equal(scenarios[3].result.grade, 'A+');

  const outHuman = execFileSync('node', [BIN, 'demo'], { encoding: 'utf8' });
  assert.match(outHuman, /=== SCENARIO 1:/);
  assert.match(outHuman, /=== SCENARIO 4:/);
  assert.match(outHuman, /PASS: All 18 OpenTelemetry Collector/);
});

// ── 6. Static Privacy, Zero-CDN, SVG & JS Syntax Audit on docs/index.html ────

test('docs/index.html has zero external CDNs, zero network calls, SVG topology/memory chart, and valid inline JS', () => {
  const html = readFileSync(HTML_PATH, 'utf8');

  assert.doesNotMatch(html, /\bfetch\s*\(/);
  assert.doesNotMatch(html, /\bXMLHttpRequest\b/);
  assert.doesNotMatch(html, /\bsendBeacon\b/);
  assert.doesNotMatch(html, /\bWebSocket\b/);
  assert.doesNotMatch(html, /https?:\/\/(?:cdn\.|unpkg\.com|cdnjs\.|fonts\.googleapis\.com|fonts\.gstatic\.com)/i);
  assert.doesNotMatch(html, /\b(?:TODO|TBD|FIXME)\b/);
  assert.doesNotMatch(html, /\{\{[^}]+\}\}/);
  assert.doesNotMatch(html, /\/Users\/yuyue/i);

  assert.match(html, /id="svgOtelChart"/);
  assert.match(html, /id="langBtn"/);
  assert.match(html, /id="themeBtn"/);
  assert.match(html, /id="presetsBar"/);
  assert.match(html, /id:\s*'oomOpenApiKeyDebug'/);
  assert.match(html, /id:\s*'brokenRefWrongBatch'/);
  assert.match(html, /id:\s*'billingBombPublicPprof'/);
  assert.match(html, /id:\s*'hardenedProd2GB'/);

  const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
  assert.ok(scripts.length >= 1, 'Expected at least one inline <script> block');
  for (let i = 0; i < scripts.length; i += 1) {
    assert.doesNotThrow(
      () => new vm.Script(scripts[i][1], { filename: `docs/index.html#script-${i + 1}` }),
      `Inline script #${i + 1} failed JS syntax check`,
    );
  }
});
