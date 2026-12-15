#!/usr/bin/env node
/**
 * OTelGuard CLI — Zero-Dependency OpenTelemetry Collector Pipeline, OOM & Cost Auditor
 *
 * Usage:
 *   otelguard audit <file|-> [--ram-mb 2048] [--fail-on critical|high|medium] [--json] [--md]
 *   otelguard tune [--ram-mb 2048] [--env prod|staging] [--sampling 10] [--json]
 *   otelguard demo [--json] [--md]
 */

import { existsSync, readFileSync } from 'node:fs';
import {
  PRESETS,
  auditOtelConfig,
  formatMarkdownReport,
  generateOtelConfig,
  shouldFailGate,
} from '../src/analyzer.mjs';

const BOOLEAN_FLAGS = new Set(['json', 'md', 'help']);

function parseArgs(argv) {
  const args = argv.slice(2);
  const cmd = args[0] && !args[0].startsWith('-') ? args[0] : 'help';
  const positional = [];
  const flags = {};

  for (let i = cmd === 'help' ? 0 : 1; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === '-h' || tok === '--help') {
      flags.help = true;
    } else if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq >= 0) {
        flags[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else {
        const key = tok.slice(2);
        const next = args[i + 1];
        if (!BOOLEAN_FLAGS.has(key) && next !== undefined && !next.startsWith('-')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(tok);
    }
  }
  return { cmd: flags.help ? 'help' : cmd, positional, flags };
}

function printHelp() {
  console.log(`OTelGuard v1.0.0 — OpenTelemetry Collector Pipeline Topology, Memory OOM, PII & Cost Auditor

Usage:
  otelguard audit <file|-> [--ram-mb 2048] [--fail-on critical|high|medium] [--json] [--md]
  otelguard tune [--ram-mb 2048] [--env prod|staging] [--sampling 10] [--json]
  otelguard demo [--json] [--md]

Options:
  --ram-mb <MiB>      Container RAM limit in MiB for memory_limiter OOM checks (default: 2048)
  --env <name>        Target environment for tune: prod or staging (default: prod)
  --sampling <pct>    Baseline probabilistic tail sampling % for tune (default: 10)
  --fail-on <level>   Exit code 2 if any finding meets/exceeds severity (critical|high|medium)
  --json              Emit structured JSON output
  --md                Emit Markdown audit report
  -h, --help          Show this help message
`);
}

function formatHumanReport(result, label) {
  const m = result.memory;
  const lines = [
    `OTelGuard Audit — ${label}`,
    `Grade: ${result.grade} (${result.score}/100) | Container RAM=${result.ramMB}MiB | Pipelines=${result.topology.pipelines.length} | Receivers=${result.topology.receivers.length}, Processors=${result.topology.processors.length}, Exporters=${result.topology.exporters.length}`,
    `Memory Ledger: limit_mib=${m.limitMib}MiB (${m.usagePct}% RAM) + spike_limit_mib=${m.spikeLimitMib}MiB | 85% OOM Redline=${m.maxAllowedMib}MiB`,
    `Findings: ${result.counts.critical} Critical, ${result.counts.high} High, ${result.counts.medium} Medium`,
    '',
  ];
  if (result.findings.length === 0) {
    lines.push('PASS: All 18 OpenTelemetry Collector OOM, pipeline topology, security, PII & cost rules passed.');
  } else {
    for (const f of result.findings) {
      lines.push(`[${f.severity.toUpperCase()}] ${f.id} · ${f.target} (line ${f.line})`);
      lines.push(`  Issue: ${f.message}`);
      lines.push(`  Fix:   ${f.fix}`);
    }
  }
  return lines.join('\n');
}

function main() {
  const { cmd, positional, flags } = parseArgs(process.argv);

  if (cmd === 'help') {
    printHelp();
    process.exit(0);
  }

  const ramMB = flags['ram-mb'] ? Number(flags['ram-mb']) : 2048;

  if (cmd === 'tune') {
    const tuned = generateOtelConfig({
      ramMB,
      env: flags.env || 'prod',
      samplingPct: flags.sampling ? Number(flags.sampling) : 10,
    });
    if (flags.json) {
      console.log(JSON.stringify(tuned, null, 2));
    } else {
      console.log(tuned.yaml);
    }
    process.exit(0);
  }

  if (cmd === 'audit') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Error: Missing <file> argument (pass "-" to read from stdin).');
      process.exit(1);
    }
    let raw;
    if (filePath === '-') {
      raw = readFileSync(0, 'utf8');
    } else {
      if (!existsSync(filePath)) {
        console.error(`Error: File not found: ${filePath}`);
        process.exit(1);
      }
      raw = readFileSync(filePath, 'utf8');
    }

    const result = auditOtelConfig(raw, { ramMB });
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (flags.md) {
      console.log(formatMarkdownReport(result, `OTelGuard Audit: ${filePath}`));
    } else {
      console.log(formatHumanReport(result, filePath));
    }
    if (flags['fail-on'] && shouldFailGate(result, flags['fail-on'])) {
      process.exit(2);
    }
    process.exit(0);
  }

  if (cmd === 'demo') {
    const scenarios = Object.values(PRESETS).map((preset) => ({
      id: preset.id,
      label: preset.labelEn,
      result: auditOtelConfig(preset.content, { ramMB: preset.ramMB }),
    }));
    if (flags.json) {
      console.log(JSON.stringify(scenarios, null, 2));
    } else if (flags.md) {
      for (const sc of scenarios) console.log(formatMarkdownReport(sc.result, sc.label));
    } else {
      for (let i = 0; i < scenarios.length; i += 1) {
        const sc = scenarios[i];
        console.log(`=== SCENARIO ${i + 1}: ${sc.label} ===`);
        console.log(formatHumanReport(sc.result, sc.id));
        if (i < scenarios.length - 1) console.log('');
      }
    }
    process.exit(0);
  }

  console.error(`Error: Unknown command "${cmd}". Run "otelguard --help" for usage.`);
  process.exit(1);
}

main();
