/**
 * OTelGuard — 18 Real OpenTelemetry Collector Production Reliability, Security & Cost Rules (OTEL001–OTEL018)
 * Pure ESM, zero runtime dependencies.
 */

import { getKeyLine, getNodeLine, parseOtelConfig } from './parser.mjs';
import { generateOtelConfig } from './tuner.mjs';

export { generateOtelConfig };

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  info: 1,
});

export const SEVERITY_WEIGHT = Object.freeze({
  critical: 24,
  high: 12,
  medium: 6,
  info: 1,
});

export const RULE_CATALOG = Object.freeze([
  { id: 'OTEL001', severity: 'critical', scope: 'memory', title: '`memory_limiter` missing or not placed first in pipeline `processors`' },
  { id: 'OTEL002', severity: 'high', scope: 'performance', title: '`batch` processor missing from pipeline (per-span RPC storm)' },
  { id: 'OTEL003', severity: 'critical', scope: 'security', title: 'Public OTLP receiver (`0.0.0.0:4317/4318`) exposed without TLS and auth extension' },
  { id: 'OTEL004', severity: 'critical', scope: 'security', title: 'Exporter disables TLS (`tls.insecure: true`) or bypasses certs (`insecure_skip_verify: true`)' },
  { id: 'OTEL005', severity: 'critical', scope: 'security', title: 'Hardcoded plaintext API key or Bearer token in headers/auth (must use `${env:...}`)' },
  { id: 'OTEL006', severity: 'high', scope: 'privacy', title: 'Traces/Logs pipeline missing PII & credential redaction processor (`redaction`/`attributes`/`transform`)' },
  { id: 'OTEL007', severity: 'high', scope: 'reliability', title: 'Exporter missing `sending_queue`/`retry_on_failure` or oversized `queue_size > 20000`' },
  { id: 'OTEL008', severity: 'high', scope: 'cost', title: 'Traces pipeline missing sampler (`tail_sampling`/`probabilistic_sampler`) — 100% billing bomb' },
  { id: 'OTEL009', severity: 'high', scope: 'performance', title: 'Production `debug`/`logging` exporter left with `verbosity: detailed`' },
  { id: 'OTEL010', severity: 'critical', scope: 'topology', title: 'Broken pipeline/extension reference (crash on boot) or orphaned unused component' },
  { id: 'OTEL011', severity: 'high', scope: 'ops', title: 'Missing `health_check` probe or publicly exposed `pprof`/`zpages` (`0.0.0.0`)' },
  { id: 'OTEL012', severity: 'medium', scope: 'observability', title: 'Missing `resourcedetection` or `k8sattributes` metadata enrichment processor' },
  { id: 'OTEL013', severity: 'critical', scope: 'memory', title: '`memory_limiter` exceeds 85% container RAM or imbalanced `spike_limit_mib` (OOMKilled risk)' },
  { id: 'OTEL014', severity: 'medium', scope: 'performance', title: '`batch` processor missing `send_batch_max_size` (gRPC 4MB rejection risk)' },
  { id: 'OTEL015', severity: 'medium', scope: 'cost', title: 'Exporter disables compression (`compression: none`) or omits `gzip`/`zstd`' },
  { id: 'OTEL016', severity: 'high', scope: 'security', title: 'OTLP HTTP receiver allows wildcard CORS (`cors.allowed_origins: ["*"]`)' },
  { id: 'OTEL017', severity: 'medium', scope: 'telemetry', title: '`service.telemetry` internal metrics exposed on `0.0.0.0` or missing structured log config' },
  { id: 'OTEL018', severity: 'high', scope: 'topology', title: 'Empty pipeline or `batch` placed BEFORE `tail_sampling`/`redaction`/`attributes`/`transform`' },
]);

const hasOwn = (obj, k) => Boolean(obj && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, k));
const componentType = (name) => String(name || '').split('/')[0].trim().toLowerCase();

function isLoopbackEndpoint(ep) {
  const s = String(ep || '').trim().toLowerCase();
  return /^(?:https?:\/\/)?(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/.*)?$/.test(s);
}

function isPublicEndpoint(ep) {
  const s = String(ep || '').trim().toLowerCase();
  return /^(?:https?:\/\/)?(?:0\.0\.0\.0|\[::\]|\*)?(?::\d+)(?:\/.*)?$/.test(s) && !isLoopbackEndpoint(s);
}

function isEnvRef(val) {
  return /\$\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*/.test(String(val || ''));
}

const SENSITIVE_HEADER_RE = /^(?:authorization|dd-api-key|x-honeycomb-team|api[-_]?key|x-api-key|x-auth-token|x-sf-token|token|secret)$/i;

export function computeGradeAndScore(findings) {
  let score = 100;
  let critical = 0;
  let high = 0;
  let medium = 0;
  let info = 0;
  for (const f of findings) {
    score -= SEVERITY_WEIGHT[f.severity] ?? 0;
    if (f.severity === 'critical') critical += 1;
    else if (f.severity === 'high') high += 1;
    else if (f.severity === 'medium') medium += 1;
    else info += 1;
  }
  score = Math.max(0, Math.min(100, score));

  let grade = 'F';
  if (score >= 95 && critical === 0 && high === 0) grade = 'A+';
  else if (score >= 85 && critical === 0) grade = 'A';
  else if (score >= 75 && critical === 0) grade = 'B';
  else if (score >= 60 && critical <= 1) grade = 'C';
  else if (score >= 40 && critical <= 1) grade = 'D';

  return { score, grade, counts: { critical, high, medium, info, total: findings.length } };
}

function walkTree(node, fn, path = []) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) walkTree(node[i], fn, [...path, `[${i}]`]);
    return;
  }
  fn(node, path);
  for (const k of Object.keys(node)) walkTree(node[k], fn, [...path, k]);
}

/**
 * Audit OpenTelemetry Collector YAML config against OTEL001–OTEL018 + RAM redline ledger + topology graph.
 */
export function auditOtelConfig(rawText, options = {}) {
  const ramMB = Math.max(128, Math.round(Number(options.ramMB ?? 2048)));
  const parsed = parseOtelConfig(rawText);
  const { receivers, processors, exporters, extensions, service } = parsed;
  const findings = [];
  const push = (f) => findings.push(f);

  const pipelinesObj = service.pipelines && typeof service.pipelines === 'object' ? service.pipelines : {};
  const pipelineNames = Object.keys(pipelinesObj);
  const serviceExtensions = Array.isArray(service.extensions) ? service.extensions.map(String) : [];

  // Track wired components for OTEL010 orphan & broken-reference detection
  const usedReceivers = new Set();
  const usedProcessors = new Set();
  const usedExporters = new Set();
  const usedExtensions = new Set(serviceExtensions);

  // Also mark auth extensions referenced inside receivers/exporters as used
  walkTree(parsed.config, (obj) => {
    if (obj.auth && typeof obj.auth === 'object' && typeof obj.auth.authenticator === 'string') {
      usedExtensions.add(obj.auth.authenticator);
    }
  });

  // ── Cross-cutting Secret Scan (OTEL005) ────────────────────────────────────
  walkTree(parsed.config, (obj, path) => {
    if (obj.headers && typeof obj.headers === 'object' && !Array.isArray(obj.headers)) {
      for (const hk of Object.keys(obj.headers)) {
        const hv = String(obj.headers[hk] ?? '');
        if (SENSITIVE_HEADER_RE.test(hk) && hv.trim() !== '' && !isEnvRef(hv)) {
          push({
            id: 'OTEL005',
            severity: 'critical',
            scope: 'security',
            line: getKeyLine(obj.headers, hk, getNodeLine(obj)),
            target: `${path.join('.')}.headers.${hk}`,
            message: `Hardcoded plaintext credential in \`${hk}\` header — leaks API keys into Git and ConfigMaps!`,
            fix: `Replace literal secret with an environment variable reference (e.g. \`${hk}: "Bearer \${env:OTLP_API_KEY}"\`).`,
          });
        }
      }
    }
    if (typeof obj.token === 'string' && obj.token.trim() !== '' && !isEnvRef(obj.token)) {
      push({
        id: 'OTEL005',
        severity: 'critical',
        scope: 'security',
        line: getKeyLine(obj, 'token'),
        target: `${path.join('.')}.token`,
        message: 'Hardcoded plaintext auth `token` in OTel Collector config.',
        fix: 'Reference a secret via `${env:OTLP_INGEST_TOKEN}` instead of hardcoding.',
      });
    }
  });

  // ── Receivers Inspection (OTEL003, OTEL016) ────────────────────────────────
  for (const rName of Object.keys(receivers)) {
    const rCfg = receivers[rName] || {};
    const rLine = getKeyLine(receivers, rName);
    if (componentType(rName) === 'otlp') {
      const protocols = rCfg.protocols && typeof rCfg.protocols === 'object' ? rCfg.protocols : {};
      for (const proto of ['grpc', 'http']) {
        if (!hasOwn(protocols, proto)) continue;
        const pCfg = protocols[proto] || {};
        const pLine = getKeyLine(protocols, proto, rLine);
        const ep = pCfg.endpoint ? String(pCfg.endpoint) : (proto === 'grpc' ? '0.0.0.0:4317' : '0.0.0.0:4318');
        const hasTls = Boolean(pCfg.tls && typeof pCfg.tls === 'object' && Object.keys(pCfg.tls).length > 0 && pCfg.tls.insecure !== true);
        const hasAuth = Boolean(pCfg.auth && typeof pCfg.auth === 'object' && pCfg.auth.authenticator);

        if (isPublicEndpoint(ep) && (!hasTls || !hasAuth)) {
          push({
            id: 'OTEL003',
            severity: 'critical',
            scope: 'security',
            line: getKeyLine(pCfg, 'endpoint', pLine),
            target: `${rName}.protocols.${proto} (${ep})`,
            message: `Public OTLP ${proto.toUpperCase()} endpoint \`${ep}\` exposed without ${!hasTls && !hasAuth ? 'TLS and auth' : !hasTls ? 'TLS' : 'auth'} — vulnerable to telemetry poisoning & billing flood!`,
            fix: 'Bind to `127.0.0.1` or private VPC IP, enable `tls` (`cert_file`/`key_file`), and attach an `auth` extension (`bearertokenauth`).',
          });
        }

        // OTEL016: Wildcard CORS on HTTP 4318
        if (proto === 'http' && pCfg.cors && Array.isArray(pCfg.cors.allowed_origins)) {
          if (pCfg.cors.allowed_origins.some((o) => String(o).trim() === '*')) {
            push({
              id: 'OTEL016',
              severity: 'high',
              scope: 'security',
              line: getKeyLine(pCfg.cors, 'allowed_origins', pLine),
              target: `${rName}.protocols.http.cors.allowed_origins`,
              message: 'OTLP HTTP receiver allows wildcard CORS `allowed_origins: ["*"]` — any web page can flood your collector.',
              fix: 'Restrict `cors.allowed_origins` to explicit first-party origins (e.g. `["https://app.example.com"]`).',
            });
          }
        }
      }
    }
  }

  // ── Extensions Inspection (OTEL010 broken, OTEL011 health_check & pprof/zpages) ──
  let hasHealthCheck = false;
  for (const extName of serviceExtensions) {
    if (!hasOwn(extensions, extName)) {
      push({
        id: 'OTEL010',
        severity: 'critical',
        scope: 'topology',
        line: getKeyLine(service, 'extensions'),
        target: `service.extensions -> ${extName}`,
        message: `Broken extension reference \`${extName}\` in \`service.extensions\` is not declared under \`extensions:\` — Collector will crash on startup!`,
        fix: `Declare \`${extName}:\` under top-level \`extensions:\` or remove it from \`service.extensions\`.`,
      });
    }
    if (componentType(extName) === 'health_check') hasHealthCheck = true;
  }

  if (pipelineNames.length > 0 && !hasHealthCheck) {
    push({
      id: 'OTEL011',
      severity: 'high',
      scope: 'ops',
      line: getNodeLine(service),
      target: 'service.extensions (missing health_check)',
      message: 'Missing `health_check` extension in `service.extensions` — Kubernetes liveness/readiness probes cannot detect wedged collectors.',
      fix: 'Add `health_check` bound to `127.0.0.1:13133` under `extensions:` and list it in `service.extensions`.',
    });
  }

  for (const extName of Object.keys(extensions)) {
    const t = componentType(extName);
    const eCfg = extensions[extName] || {};
    const eLine = getKeyLine(extensions, extName);
    if (t === 'pprof' || t === 'zpages') {
      const ep = eCfg.endpoint ? String(eCfg.endpoint) : (t === 'pprof' ? 'localhost:1777' : 'localhost:55679');
      if (isPublicEndpoint(ep)) {
        push({
          id: 'OTEL011',
          severity: 'critical',
          scope: 'ops',
          line: getKeyLine(eCfg, 'endpoint', eLine),
          target: `extensions.${extName} (${ep})`,
          message: `Diagnostic extension \`${extName}\` bound to public \`${ep}\` exposes live heap dumps, goroutines, and in-flight spans!`,
          fix: `Bind \`${extName}\` strictly to \`127.0.0.1\` or remove it in production.`,
        });
      }
    }
  }

  // ── Pipelines Inspection (OTEL001, OTEL002, OTEL006, OTEL008, OTEL010, OTEL012, OTEL018) ──
  const topologyPipelines = [];

  for (const pName of pipelineNames) {
    const pCfg = pipelinesObj[pName] || {};
    const pLine = getKeyLine(pipelinesObj, pName, getNodeLine(service));
    const signal = componentType(pName); // traces, metrics, logs
    const pReceivers = Array.isArray(pCfg.receivers) ? pCfg.receivers.map(String) : [];
    const pProcessors = Array.isArray(pCfg.processors) ? pCfg.processors.map(String) : [];
    const pExporters = Array.isArray(pCfg.exporters) ? pCfg.exporters.map(String) : [];

    topologyPipelines.push({
      name: pName,
      signal,
      receivers: pReceivers,
      processors: pProcessors,
      exporters: pExporters,
    });

    // OTEL018: Empty pipeline
    if (pReceivers.length === 0 || pExporters.length === 0) {
      push({
        id: 'OTEL018',
        severity: 'high',
        scope: 'topology',
        line: pLine,
        target: `service.pipelines.${pName}`,
        message: `Pipeline \`${pName}\` is incomplete (missing ${pReceivers.length === 0 ? 'receivers' : 'exporters'}).`,
        fix: 'Wire at least one declared receiver and exporter into every active pipeline.',
      });
    }

    // OTEL010: Broken references
    for (const r of pReceivers) {
      usedReceivers.add(r);
      if (!hasOwn(receivers, r)) {
        push({
          id: 'OTEL010',
          severity: 'critical',
          scope: 'topology',
          line: getKeyLine(pCfg, 'receivers', pLine),
          target: `${pName}.receivers -> ${r}`,
          message: `Broken receiver reference \`${r}\` in pipeline \`${pName}\` is not declared under \`receivers:\` — Collector fails to start!`,
          fix: `Declare \`${r}:\` under \`receivers:\` or fix the typo.`,
        });
      }
    }
    for (const pr of pProcessors) {
      usedProcessors.add(pr);
      if (!hasOwn(processors, pr)) {
        push({
          id: 'OTEL010',
          severity: 'critical',
          scope: 'topology',
          line: getKeyLine(pCfg, 'processors', pLine),
          target: `${pName}.processors -> ${pr}`,
          message: `Broken processor reference \`${pr}\` in pipeline \`${pName}\` is not declared under \`processors:\` — Collector fails to start!`,
          fix: `Declare \`${pr}:\` under \`processors:\` or fix the typo.`,
        });
      }
    }
    for (const ex of pExporters) {
      usedExporters.add(ex);
      if (!hasOwn(exporters, ex)) {
        push({
          id: 'OTEL010',
          severity: 'critical',
          scope: 'topology',
          line: getKeyLine(pCfg, 'exporters', pLine),
          target: `${pName}.exporters -> ${ex}`,
          message: `Broken exporter reference \`${ex}\` in pipeline \`${pName}\` is not declared under \`exporters:\` — Collector fails to start!`,
          fix: `Declare \`${ex}:\` under \`exporters:\` or fix the typo.`,
        });
      }
    }

    const procTypes = pProcessors.map(componentType);

    // OTEL001: memory_limiter first
    const memIdx = procTypes.indexOf('memory_limiter');
    if (memIdx === -1) {
      push({
        id: 'OTEL001',
        severity: 'critical',
        scope: 'memory',
        line: getKeyLine(pCfg, 'processors', pLine),
        target: `${pName}.processors`,
        message: `Pipeline \`${pName}\` is missing \`memory_limiter\` — traffic bursts will OOMKill the OpenTelemetry Collector!`,
        fix: 'Add `memory_limiter` as the VERY FIRST processor in `processors: [memory_limiter, ...]`.',
      });
    } else if (memIdx !== 0) {
      push({
        id: 'OTEL001',
        severity: 'critical',
        scope: 'memory',
        line: getKeyLine(pCfg, 'processors', pLine),
        target: `${pName}.processors[${memIdx}] = ${pProcessors[memIdx]}`,
        message: `\`memory_limiter\` in pipeline \`${pName}\` is at position ${memIdx} instead of index 0 — upstream processors allocate unbounded memory before backpressure engages!`,
        fix: 'Move `memory_limiter` to the first slot of `processors: [memory_limiter, ...]`.',
      });
    }

    // OTEL002: batch missing
    const batchIdx = procTypes.indexOf('batch');
    if (batchIdx === -1) {
      push({
        id: 'OTEL002',
        severity: 'high',
        scope: 'performance',
        line: getKeyLine(pCfg, 'processors', pLine),
        target: `${pName}.processors (missing batch)`,
        message: `Pipeline \`${pName}\` has no \`batch\` processor — per-span/per-metric RPCs saturate CPU and backend ingestion endpoints.`,
        fix: 'Append `batch` (with `send_batch_max_size`) as the final processor in the pipeline.',
      });
    } else {
      // OTEL018: batch placed BEFORE tail_sampling / redaction / attributes / transform / resourcedetection / k8sattributes
      const mustPrecedeBatch = ['tail_sampling', 'probabilistic_sampler', 'redaction', 'attributes', 'transform', 'resourcedetection', 'k8sattributes'];
      const afterBatch = pProcessors.slice(batchIdx + 1).filter((p) => mustPrecedeBatch.includes(componentType(p)));
      if (afterBatch.length > 0) {
        push({
          id: 'OTEL018',
          severity: 'high',
          scope: 'topology',
          line: getKeyLine(pCfg, 'processors', pLine),
          target: `${pName}: batch before ${afterBatch.join(', ')}`,
          message: `Processor ordering bug in \`${pName}\`: \`batch\` runs BEFORE \`${afterBatch.join(', ')}\` — breaks tail sampling trace assembly and/or PII redaction consistency!`,
          fix: 'Place `batch` AFTER `resourcedetection`, `redaction`, and `tail_sampling` (as the last processor).',
        });
      }
    }

    // OTEL006: Traces / Logs missing PII redaction
    if (signal === 'traces' || signal === 'logs') {
      const hasPiiProc = procTypes.some((t) => t === 'redaction' || t === 'attributes' || t === 'transform');
      if (!hasPiiProc) {
        push({
          id: 'OTEL006',
          severity: 'high',
          scope: 'privacy',
          line: getKeyLine(pCfg, 'processors', pLine),
          target: `${pName} (no PII redaction)`,
          message: `Pipeline \`${pName}\` lacks a PII/secret scrubbing processor (\`redaction\`, \`attributes\`, or \`transform\`) — bearer tokens, cookies, and SSNs can leak into telemetry backends.`,
          fix: 'Insert the `redaction` processor before `batch` to scrub authorization headers, cookies, passwords, and PII.',
        });
      }
    }

    // OTEL008: Traces missing sampler
    if (signal === 'traces') {
      const hasSampler = procTypes.some((t) => t === 'tail_sampling' || t === 'probabilistic_sampler');
      if (!hasSampler) {
        push({
          id: 'OTEL008',
          severity: 'high',
          scope: 'cost',
          line: getKeyLine(pCfg, 'processors', pLine),
          target: `${pName} (100% unsampled traces)`,
          message: `Traces pipeline \`${pName}\` has no \`tail_sampling\` or \`probabilistic_sampler\` — ingesting 100% of traces causes runaway Datadog/Grafana Cloud bills!`,
          fix: 'Add `tail_sampling` (100% errors/slow traces + 5–10% baseline probabilistic) before `batch`.',
        });
      }
    }

    // OTEL012: Missing resourcedetection / k8sattributes
    const hasMeta = procTypes.some((t) => t === 'resourcedetection' || t === 'k8sattributes');
    if (!hasMeta) {
      push({
        id: 'OTEL012',
        severity: 'medium',
        scope: 'observability',
        line: getKeyLine(pCfg, 'processors', pLine),
        target: `${pName} (missing resource metadata)`,
        message: `Pipeline \`${pName}\` omits \`resourcedetection\` / \`k8sattributes\` — orphan telemetry cannot be correlated to host/pod/cluster.`,
        fix: 'Add `resourcedetection` or `k8sattributes` immediately after `memory_limiter`.',
      });
    }
  }

  // ── Orphaned Components (OTEL010) ──────────────────────────────────────────
  for (const r of Object.keys(receivers)) {
    if (!usedReceivers.has(r)) {
      push({
        id: 'OTEL010',
        severity: 'medium',
        scope: 'topology',
        line: getKeyLine(receivers, r),
        target: `receivers.${r} (orphaned)`,
        message: `Declared receiver \`${r}\` is never referenced by any pipeline in \`service.pipelines\`.`,
        fix: `Wire \`${r}\` into a pipeline or delete the unused receiver declaration.`,
      });
    }
  }
  for (const pr of Object.keys(processors)) {
    if (!usedProcessors.has(pr)) {
      push({
        id: 'OTEL010',
        severity: 'medium',
        scope: 'topology',
        line: getKeyLine(processors, pr),
        target: `processors.${pr} (orphaned)`,
        message: `Declared processor \`${pr}\` is never referenced by any pipeline in \`service.pipelines\`.`,
        fix: `Wire \`${pr}\` into a pipeline or delete the unused processor declaration.`,
      });
    }
  }
  for (const ex of Object.keys(exporters)) {
    if (!usedExporters.has(ex)) {
      push({
        id: 'OTEL010',
        severity: 'medium',
        scope: 'topology',
        line: getKeyLine(exporters, ex),
        target: `exporters.${ex} (orphaned)`,
        message: `Declared exporter \`${ex}\` is never referenced by any pipeline in \`service.pipelines\`.`,
        fix: `Wire \`${ex}\` into a pipeline or delete the unused exporter declaration.`,
      });
    }
  }
  for (const ext of Object.keys(extensions)) {
    if (!usedExtensions.has(ext)) {
      push({
        id: 'OTEL010',
        severity: 'medium',
        scope: 'topology',
        line: getKeyLine(extensions, ext),
        target: `extensions.${ext} (orphaned)`,
        message: `Declared extension \`${ext}\` is never enabled in \`service.extensions\`.`,
        fix: `Add \`${ext}\` to \`service.extensions\` or delete it.`,
      });
    }
  }

  // ── Processor Deep Checks (OTEL013 memory_limiter math, OTEL014 batch max size) ──
  const maxAllowedMib = Number((ramMB * 0.85).toFixed(1));
  let memLedger = {
    ramMB,
    limitMib: 0,
    spikeLimitMib: 0,
    maxAllowedMib,
    usagePct: 0,
  };

  for (const prName of Object.keys(processors)) {
    const t = componentType(prName);
    const pCfg = processors[prName] || {};
    const pLine = getKeyLine(processors, prName);

    if (t === 'memory_limiter') {
      const lim = Number(pCfg.limit_mib || 0);
      const spike = Number(pCfg.spike_limit_mib || 0);
      const pct = lim > 0 ? Number(((lim / ramMB) * 100).toFixed(1)) : 0;
      memLedger = { ramMB, limitMib: lim, spikeLimitMib: spike, maxAllowedMib, usagePct: pct };

      if (!lim || lim <= 0) {
        push({
          id: 'OTEL013',
          severity: 'critical',
          scope: 'memory',
          line: pLine,
          target: `processors.${prName}.limit_mib`,
          message: `\`${prName}\` does not set a numeric \`limit_mib\` (container RAM = ${ramMB} MiB).`,
          fix: `Set \`limit_mib: ${Math.round(ramMB * 0.75)}\` and \`spike_limit_mib: ${Math.round(ramMB * 0.15)}\`.`,
        });
      } else if (lim > maxAllowedMib) {
        push({
          id: 'OTEL013',
          severity: 'critical',
          scope: 'memory',
          line: getKeyLine(pCfg, 'limit_mib', pLine),
          target: `${prName}.limit_mib=${lim} (${pct}% RAM)`,
          message: `OOMKilled risk: \`limit_mib: ${lim}\` exceeds 85% of ${ramMB} MiB container RAM (${maxAllowedMib} MiB) — Kubernetes will SIGKILL Collector before GC recovers!`,
          fix: `Lower \`limit_mib\` to ~75% RAM (${Math.round(ramMB * 0.75)} MiB) with \`spike_limit_mib\` at ~20% of \`limit_mib\`.`,
        });
      } else if (!spike || spike < lim * 0.1 || spike > lim * 0.4 || (lim + spike) > ramMB) {
        push({
          id: 'OTEL013',
          severity: 'high',
          scope: 'memory',
          line: getKeyLine(pCfg, 'spike_limit_mib', pLine),
          target: `${prName}.spike_limit_mib=${spike}`,
          message: `Imbalanced \`spike_limit_mib: ${spike}\` relative to \`limit_mib: ${lim}\` (container RAM ${ramMB} MiB).`,
          fix: `Set \`spike_limit_mib\` to ~15–25% of \`limit_mib\` (e.g. \`${Math.round(lim * 0.2)}\`) so \`limit_mib + spike_limit_mib <= ${ramMB}\`.`,
        });
      }
    }

    if (t === 'batch') {
      const maxSz = Number(pCfg.send_batch_max_size || 0);
      if (!maxSz || maxSz <= 0) {
        push({
          id: 'OTEL014',
          severity: 'medium',
          scope: 'performance',
          line: pLine,
          target: `processors.${prName}.send_batch_max_size`,
          message: `\`${prName}\` omits \`send_batch_max_size\` — oversized batches exceed the 4MB gRPC frame limit and get silently dropped!`,
          fix: 'Set `send_batch_max_size: 8192` (or <= 2× `send_batch_size`).',
        });
      }
    }
  }

  // ── Exporters Inspection (OTEL004, OTEL007, OTEL009, OTEL015) ──────────────
  for (const exName of Object.keys(exporters)) {
    const t = componentType(exName);
    const exCfg = exporters[exName] || {};
    const exLine = getKeyLine(exporters, exName);

    // OTEL009: debug/logging verbosity: detailed
    if (t === 'debug' || t === 'logging') {
      if (String(exCfg.verbosity || '').toLowerCase() === 'detailed' && usedExporters.has(exName)) {
        push({
          id: 'OTEL009',
          severity: 'high',
          scope: 'performance',
          line: getKeyLine(exCfg, 'verbosity', exLine),
          target: `exporters.${exName}.verbosity: detailed`,
          message: `Active \`${exName}\` exporter uses \`verbosity: detailed\` — floods container stdout & disk I/O with full span/log payloads!`,
          fix: 'Remove `debug`/`logging` exporter from production pipelines or set `verbosity: basic`.',
        });
      }
      continue;
    }

    // OTEL004: tls.insecure or insecure_skip_verify
    const tls = exCfg.tls && typeof exCfg.tls === 'object' ? exCfg.tls : null;
    if (tls && (tls.insecure === true || tls.insecure_skip_verify === true)) {
      push({
        id: 'OTEL004',
        severity: 'critical',
        scope: 'security',
        line: getKeyLine(tls, tls.insecure === true ? 'insecure' : 'insecure_skip_verify', exLine),
        target: `exporters.${exName}.tls`,
        message: `Exporter \`${exName}\` disables TLS or skips certificate verification (\`${tls.insecure === true ? 'insecure: true' : 'insecure_skip_verify: true'}\`).`,
        fix: 'Set `tls.insecure: false` and `tls.insecure_skip_verify: false` with a trusted `ca_file`.',
      });
    }

    // OTEL007: sending_queue & retry_on_failure
    const sq = exCfg.sending_queue && typeof exCfg.sending_queue === 'object' ? exCfg.sending_queue : null;
    const rof = exCfg.retry_on_failure && typeof exCfg.retry_on_failure === 'object' ? exCfg.retry_on_failure : null;
    if (!sq || sq.enabled === false) {
      push({
        id: 'OTEL007',
        severity: 'high',
        scope: 'reliability',
        line: getKeyLine(exCfg, 'sending_queue', exLine),
        target: `exporters.${exName}.sending_queue`,
        message: `Exporter \`${exName}\` lacks an enabled \`sending_queue\` — backend blips drop telemetry immediately.`,
        fix: 'Configure `sending_queue: { enabled: true, num_consumers: 10, queue_size: 5000 }`.',
      });
    } else if (typeof sq.queue_size === 'number' && sq.queue_size > 20000) {
      push({
        id: 'OTEL007',
        severity: 'high',
        scope: 'reliability',
        line: getKeyLine(sq, 'queue_size', exLine),
        target: `exporters.${exName}.sending_queue.queue_size=${sq.queue_size}`,
        message: `Oversized \`queue_size: ${sq.queue_size}\` (> 20000) on exporter \`${exName}\` can OOMKill the collector during backend outages.`,
        fix: 'Cap `sending_queue.queue_size` to 2000–10000 batches (or use persistent file_storage queue).',
      });
    }
    if (!rof || rof.enabled === false) {
      push({
        id: 'OTEL007',
        severity: 'high',
        scope: 'reliability',
        line: getKeyLine(exCfg, 'retry_on_failure', exLine),
        target: `exporters.${exName}.retry_on_failure`,
        message: `Exporter \`${exName}\` lacks \`retry_on_failure: { enabled: true }\` — transient 5xx/network errors lose data.`,
        fix: 'Enable `retry_on_failure: { enabled: true, initial_interval: 5s, max_interval: 30s, max_elapsed_time: 300s }`.',
      });
    }

    // OTEL015: Compression disabled or missing
    const comp = String(exCfg.compression || '').toLowerCase();
    if (!comp || comp === 'none') {
      push({
        id: 'OTEL015',
        severity: 'medium',
        scope: 'cost',
        line: getKeyLine(exCfg, 'compression', exLine),
        target: `exporters.${exName}.compression`,
        message: `Exporter \`${exName}\` ${comp === 'none' ? 'disables compression (`compression: none`)' : 'omits `compression`'} — multiplies cross-AZ/egress bandwidth bills by 4–5×!`,
        fix: 'Set `compression: zstd` (or `gzip`).',
      });
    }
  }

  // ── Service Telemetry Inspection (OTEL017) ─────────────────────────────────
  const telemetry = service.telemetry && typeof service.telemetry === 'object' ? service.telemetry : null;
  if (pipelineNames.length > 0) {
    const tMetrics = telemetry?.metrics && typeof telemetry.metrics === 'object' ? telemetry.metrics : null;
    const tLogs = telemetry?.logs && typeof telemetry.logs === 'object' ? telemetry.logs : null;
    const telIssues = [];
    if (tMetrics?.address && isPublicEndpoint(tMetrics.address)) {
      telIssues.push(`internal metrics bound publicly to ${tMetrics.address}`);
    }
    if (!tLogs || !tLogs.level || String(tLogs.encoding || '').toLowerCase() !== 'json') {
      telIssues.push('service.telemetry.logs missing structured `level` + `encoding: json`');
    }
    if (telIssues.length > 0) {
      push({
        id: 'OTEL017',
        severity: 'medium',
        scope: 'telemetry',
        line: getKeyLine(service, 'telemetry', getNodeLine(service)),
        target: 'service.telemetry',
        message: `Collector self-telemetry issue: ${telIssues.join('; ')}.`,
        fix: 'Set `service.telemetry.metrics.address: "127.0.0.1:8888"` and `service.telemetry.logs: { level: warn, encoding: json }`.',
      });
    }
  }

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) || a.id.localeCompare(b.id) || (a.line - b.line));
  const scoring = computeGradeAndScore(findings);

  return {
    ...scoring,
    ramMB,
    memory: memLedger,
    topology: {
      pipelines: topologyPipelines,
      receivers: Object.keys(receivers),
      processors: Object.keys(processors),
      exporters: Object.keys(exporters),
      extensions: Object.keys(extensions),
    },
    findings,
  };
}

export function shouldFailGate(result, failOn = null) {
  if (!failOn) return false;
  const threshold = SEVERITY_RANK[String(failOn).toLowerCase()];
  if (!threshold) return false;
  return (result.findings || []).some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
}

export function formatMarkdownReport(result, title = 'OTelGuard OpenTelemetry Collector Audit Report') {
  const m = result.memory;
  const lines = [
    `## ${title}`,
    '',
    `- **Reliability & Cost Grade:** **${result.grade}** (${result.score}/100) · **Container RAM:** \`${result.ramMB} MiB\``,
    `- **Memory Limiter Ledger:** limit_mib=\`${m.limitMib} MiB\` (${m.usagePct}% RAM) + spike_limit_mib=\`${m.spikeLimitMib} MiB\` (85% OOM Redline=\`${m.maxAllowedMib} MiB\`)`,
    `- **Topology:** ${result.topology.pipelines.length} Pipelines · ${result.topology.receivers.length} Receivers · ${result.topology.processors.length} Processors · ${result.topology.exporters.length} Exporters`,
    `- **Findings:** ${result.counts.critical} Critical · ${result.counts.high} High · ${result.counts.medium} Medium`,
    '',
  ];
  if (result.findings.length === 0) {
    lines.push('All 18 OpenTelemetry Collector OOM, pipeline topology, security, PII & cost rules passed with 0 findings.');
    return lines.join('\n') + '\n';
  }
  lines.push('| Severity | Rule | Line | Target | Issue | Recommended Fix |');
  lines.push('| --- | --- | ---: | --- | --- | --- |');
  const esc = (s) => String(s || '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
  for (const f of result.findings) {
    lines.push(`| **${f.severity.toUpperCase()}** | \`${f.id}\` | ${f.line} | \`${esc(f.target)}\` | ${esc(f.message)} | ${esc(f.fix)} |`);
  }
  return lines.join('\n') + '\n';
}

export const PRESETS = Object.freeze({
  oomOpenApiKeyDebug: {
    id: 'oomOpenApiKeyDebug',
    labelEn: 'OOM & Open OTLP + Hardcoded API Key + Detailed Debug',
    labelZh: 'OOM 宕机 + 公网 OTLP 裸奔 + 硬编码 API Key + Detailed Debug',
    ramMB: 2048,
    content: `# Dangerous OpenTelemetry Collector Config (2048 MiB container)
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: "0.0.0.0:4317"
      http:
        endpoint: "0.0.0.0:4318"
        cors:
          allowed_origins: ["*"]

exporters:
  otlp/datadog:
    endpoint: "trace-intake.datadoghq.com:4317"
    compression: none
    tls:
      insecure: true
    headers:
      DD-API-KEY: "dd-live-hardcoded-secret-key-99999"
  debug:
    verbosity: detailed

service:
  telemetry:
    metrics:
      address: "0.0.0.0:8888"
  pipelines:
    traces:
      receivers: [otlp]
      processors: []
      exporters: [otlp/datadog, debug]`,
  },
  brokenRefWrongBatch: {
    id: 'brokenRefWrongBatch',
    labelEn: 'Broken Pipeline Ref + Wrong Batch Order + Uncompressed',
    labelZh: '管道断链崩溃 + Batch 顺序反模式 + 无压缩导出',
    ramMB: 2048,
    content: `extensions:
  health_check:
    endpoint: "127.0.0.1:13133"
  unused_ext: {}

receivers:
  otlp:
    protocols:
      grpc:
        endpoint: "127.0.0.1:4317"

processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 1900
    spike_limit_mib: 400
  batch:
    send_batch_size: 4096
  redaction:
    allow_all_keys: false
  tail_sampling:
    decision_wait: 10s
  resourcedetection:
    detectors: [env]

exporters:
  otlp/prod:
    endpoint: "gateway.internal:4317"
    tls:
      insecure: false
      insecure_skip_verify: true
    sending_queue:
      enabled: true
      queue_size: 50000
    retry_on_failure:
      enabled: false

service:
  extensions: [health_check]
  telemetry:
    logs:
      level: info
      encoding: json
    metrics:
      address: "127.0.0.1:8888"
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch, memory_limiter, resourcedetection, redaction, tail_sampling]
      exporters: [otlp/prod, ghost_exporter_missing]`,
  },
  billingBombPublicPprof: {
    id: 'billingBombPublicPprof',
    labelEn: 'No Sampling Billing Bomb + Public pprof',
    labelZh: '100% 全量写入账单炸弹 + 公网 pprof 内存泄露',
    ramMB: 1024,
    content: `extensions:
  health_check:
    endpoint: "127.0.0.1:13133"
  pprof:
    endpoint: "0.0.0.0:1777"

receivers:
  otlp:
    protocols:
      grpc:
        endpoint: "127.0.0.1:4317"

processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 768
    spike_limit_mib: 150
  resourcedetection:
    detectors: [env]
  batch:
    send_batch_size: 2048
    send_batch_max_size: 4096

exporters:
  otlp/cloud:
    endpoint: "ingest.grafana.net:4317"
    compression: zstd
    tls:
      insecure: false
      insecure_skip_verify: false
    headers:
      Authorization: "Bearer \${env:GRAFANA_TOKEN}"
    sending_queue:
      enabled: true
      queue_size: 4000
    retry_on_failure:
      enabled: true

service:
  extensions: [health_check, pprof]
  telemetry:
    logs:
      level: warn
      encoding: json
    metrics:
      address: "127.0.0.1:8888"
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, resourcedetection, batch]
      exporters: [otlp/cloud]`,
  },
  hardenedProd2GB: {
    id: 'hardenedProd2GB',
    labelEn: 'Hardened Production OTel Collector (2GB RAM — Grade A+)',
    labelZh: 'Grade A+ 生产级加固 OTel Collector（2GB RAM · 0 误报）',
    ramMB: 2048,
    content: generateOtelConfig({ ramMB: 2048, env: 'prod', samplingPct: 10 }).yaml.trim(),
  },
});
