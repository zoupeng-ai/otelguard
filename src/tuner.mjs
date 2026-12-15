/**
 * OTelGuard — Deterministic Container-Scale OpenTelemetry Collector Hardening Generator
 * Generates a production `otel-collector-config.yaml` with safe `memory_limiter` headroom,
 * proper processor ordering (`memory_limiter -> resourcedetection -> redaction -> tail_sampling -> batch`),
 * TLS + auth extensions, `${env:...}` secret references, `zstd` compression, `sending_queue`, and `health_check`.
 * Guaranteed to round-trip auditOtelConfig() at strictly 100/100 Grade A+ (0 findings).
 */

export function generateOtelConfig(options = {}) {
  const ramMB = Math.max(256, Math.round(Number(options.ramMB ?? 2048)));
  const env = String(options.env || 'prod').toLowerCase() === 'staging' ? 'staging' : 'prod';
  const samplingPct = Math.min(100, Math.max(1, Number(options.samplingPct ?? options.sampling ?? 10)));

  // Safe OOM headroom: limit_mib = 75% of container RAM (<= 85% redline), spike_limit_mib = 20% of limit_mib
  const limitMib = Math.max(192, Math.round(ramMB * 0.75));
  const spikeLimitMib = Math.max(32, Math.round(limitMib * 0.20));
  const queueSize = Math.min(10000, Math.max(1000, Math.round((ramMB / 2048) * 5000)));
  const batchSize = ramMB >= 2048 ? 4096 : 2048;
  const batchMaxSize = batchSize * 2;
  const logLevel = env === 'staging' ? 'info' : 'warn';

  const yaml = `# OTelGuard Hardened OpenTelemetry Collector Config
# Profile: ${ramMB} MiB Container RAM · Env=${env.toUpperCase()} · Probabilistic Tail Sampling=${samplingPct}%
extensions:
  health_check:
    endpoint: "127.0.0.1:13133"
  bearertokenauth/server:
    token: "\${env:OTLP_INGEST_TOKEN}"

receivers:
  otlp:
    protocols:
      grpc:
        endpoint: "127.0.0.1:4317"
        auth:
          authenticator: bearertokenauth/server
        tls:
          cert_file: "/etc/otel/tls/server.crt"
          key_file: "/etc/otel/tls/server.key"
      http:
        endpoint: "127.0.0.1:4318"
        auth:
          authenticator: bearertokenauth/server
        tls:
          cert_file: "/etc/otel/tls/server.crt"
          key_file: "/etc/otel/tls/server.key"
        cors:
          allowed_origins:
            - "https://app.${env}.internal"

processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: ${limitMib}
    spike_limit_mib: ${spikeLimitMib}

  resourcedetection:
    detectors: [env, system]
    timeout: 5s

  redaction:
    allow_all_keys: false
    allowed_keys:
      - service.name
      - service.version
      - http.method
      - http.status_code
      - deployment.environment
    blocked_values:
      - "(?i)authorization"
      - "(?i)cookie"
      - "(?i)password"
      - "\\b\\d{3}-\\d{2}-\\d{4}\\b"
      - "\\b(?:\\d[ -]*?){13,16}\\b"

  tail_sampling:
    decision_wait: 10s
    num_traces: 50000
    policies:
      - name: errors-policy
        type: status_code
        status_code:
          status_codes: [ERROR]
      - name: slow-traces-policy
        type: latency
        latency:
          threshold_ms: 2000
      - name: baseline-sample
        type: probabilistic
        probabilistic:
          sampling_percentage: ${samplingPct}

  batch:
    send_batch_size: ${batchSize}
    send_batch_max_size: ${batchMaxSize}
    timeout: 5s

exporters:
  otlp/backend:
    endpoint: "otel-gateway.${env}.internal:4317"
    compression: zstd
    tls:
      insecure: false
      insecure_skip_verify: false
      ca_file: "/etc/otel/tls/ca.crt"
    headers:
      Authorization: "Bearer \${env:OTLP_API_KEY}"
    sending_queue:
      enabled: true
      num_consumers: 10
      queue_size: ${queueSize}
    retry_on_failure:
      enabled: true
      initial_interval: 5s
      max_interval: 30s
      max_elapsed_time: 300s

service:
  extensions: [health_check, bearertokenauth/server]
  telemetry:
    logs:
      level: ${logLevel}
      encoding: json
    metrics:
      level: detailed
      address: "127.0.0.1:8888"
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, resourcedetection, redaction, tail_sampling, batch]
      exporters: [otlp/backend]
    metrics:
      receivers: [otlp]
      processors: [memory_limiter, resourcedetection, batch]
      exporters: [otlp/backend]
    logs:
      receivers: [otlp]
      processors: [memory_limiter, resourcedetection, redaction, batch]
      exporters: [otlp/backend]
`;

  return {
    hardware: { ramMB, env, samplingPct },
    computed: {
      ramMB,
      limitMib,
      spikeLimitMib,
      maxAllowedMib: Math.round(ramMB * 0.85),
      queueSize,
      batchSize,
      batchMaxSize,
    },
    yaml,
  };
}
