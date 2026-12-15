# OTelGuard

**Zero-dependency OpenTelemetry Collector (`otel-collector-config.yaml`) pipeline topology, memory OOM, PII redaction, and telemetry cost auditor.**

Catch missing/misordered `memory_limiter` processors, `batch`-before-`tail_sampling`/`redaction` bugs, broken component references that crash on startup, hardcoded Datadog/Honeycomb/OTLP API keys, public `0.0.0.0:4317`/`pprof` exposures, and 100% unsampled billing bombs—completely offline in Node.js CLI or a single-file zero-CDN browser workbench.

---

## Key Capabilities

1. **Zero-Dependency OTel YAML Parser**: Parses `receivers`, `processors`, `exporters`, `extensions`, `service.extensions`, `service.pipelines.<traces|metrics|logs>`, and `service.telemetry` with exact 1-based line numbers and prototype-pollution protection.
2. **18 Production Rules (`OTEL001–OTEL018`)**: Enforces `memory_limiter` first-slot & 85% container RAM redline, `batch` + `send_batch_max_size`, processor order invariants, PII redaction, `tail_sampling`, `${env:...}` secret hygiene, TLS verification, `sending_queue`/`retry_on_failure`, `zstd` compression, and `health_check`.
3. **Container-Scale Hardened Generator**: Deterministically generates `otel-collector-config.yaml` tuned for `512` / `1024` / `2048` / `4096 MiB` containers, `prod`/`staging`, and baseline sampling `%`—guaranteed to round-trip audit at **100/100 Grade A+ (0 findings)**.
4. **Offline Zero-CDN SVG Workbench (`docs/index.html`)**: Interactive container RAM & sampling tuner + inline **SVG Pipeline Topology (`Receivers → Processors → Exporters`) & 85% RAM Redline Chart**, bilingual EN/中文, Dark/Light themes, 4 presets, and Markdown/JSON export.

---

## Quick Start (CLI — Node.js >= 20, Zero Dependencies)

```bash
# Run all 4 built-in production outage & hardened Collector scenarios
node bin/otelguard.mjs demo

# Audit otel-collector-config.yaml against a 2048 MiB container limit in CI (exit 2)
node bin/otelguard.mjs audit otel-collector-config.yaml --ram-mb 2048 --fail-on high

# Pipe from stdin and emit Markdown report
cat otel-collector-config.yaml | node bin/otelguard.mjs audit - --ram-mb 1024 --md

# Generate a Grade A+ hardened Collector config for 2048 MiB prod gateway (10% sampling)
node bin/otelguard.mjs tune --ram-mb 2048 --env prod --sampling 10
```

---

## All 18 Rules (`OTEL001–OTEL018`)

| Rule | Severity | Scope | What It Catches |
| --- | --- | --- | --- |
| `OTEL001` | CRITICAL | Memory | `memory_limiter` missing or not placed at index 0 in `processors` |
| `OTEL002` | HIGH | Performance | Missing `batch` processor (per-span RPC storm) |
| `OTEL003` | CRITICAL | Security | Public OTLP receiver (`0.0.0.0:4317/4318`) exposed without TLS and `auth` extension |
| `OTEL004` | CRITICAL | Security | Exporter `tls.insecure: true` or `insecure_skip_verify: true` |
| `OTEL005` | CRITICAL | Security | Hardcoded API key / Bearer token in `headers`/`token` (must use `${env:...}`) |
| `OTEL006` | HIGH | Privacy | `traces`/`logs` pipeline missing PII redaction (`redaction`/`attributes`/`transform`) |
| `OTEL007` | HIGH | Reliability | Exporter missing `sending_queue`/`retry_on_failure` or oversized `queue_size > 20000` |
| `OTEL008` | HIGH | Cost | `traces` pipeline missing `tail_sampling` / `probabilistic_sampler` (100% billing bomb) |
| `OTEL009` | HIGH | Performance | Active `debug`/`logging` exporter with `verbosity: detailed` |
| `OTEL010` | CRITICAL/MEDIUM | Topology | Broken pipeline/extension component reference or orphaned unused component |
| `OTEL011` | CRITICAL/HIGH | Ops | Missing `health_check` extension or public `0.0.0.0` `pprof`/`zpages` exposure |
| `OTEL012` | MEDIUM | Observability | Missing `resourcedetection` / `k8sattributes` metadata enrichment |
| `OTEL013` | CRITICAL/HIGH | Memory | `memory_limiter` `limit_mib > 85%` container RAM or imbalanced `spike_limit_mib` |
| `OTEL014` | MEDIUM | Performance | `batch` processor missing `send_batch_max_size` (4MB gRPC drop risk) |
| `OTEL015` | MEDIUM | Cost | Exporter disables compression (`compression: none`) or omits `zstd`/`gzip` |
| `OTEL016` | HIGH | Security | OTLP HTTP receiver wildcard CORS (`allowed_origins: ["*"]`) |
| `OTEL017` | MEDIUM | Telemetry | Self-telemetry metrics exposed on `0.0.0.0` or missing structured JSON logs |
| `OTEL018` | HIGH | Topology | Empty pipeline or `batch` placed BEFORE `tail_sampling`/`redaction`/`attributes` |

---

## Verification

```bash
npm test
```

## License

MIT © 2026 zoupeng-ai
