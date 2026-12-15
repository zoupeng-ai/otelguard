# OTelGuard — Launch & Distribution Kit (EN / 中文)

## English Launch Copy

### Hacker News / Show HN
**Title:** Show HN: OTelGuard – Zero-dependency OpenTelemetry Collector pipeline, OOM & FinOps auditor

**Body:**
OpenTelemetry Collector deployments routinely fail in production for the same handful of YAML mistakes:
1. Missing `memory_limiter` (or placing it after `batch`, or setting `limit_mib > 85%` container RAM) -> K8s `OOMKilled` loops.
2. Putting `batch` before `tail_sampling` or `redaction` -> broken trace assembly and leaked PII/tokens.
3. Leaving `0.0.0.0:4317/4318` open without TLS/auth, hardcoding `DD-API-KEY` / `Authorization`, or leaving `debug: { verbosity: detailed }` enabled.
4. Shipping 100% unsampled traces with `compression: none` -> 5×–10× observability bill shock.

I built **OTelGuard** (MIT, zero runtime deps, Node.js ESM CLI + single-file zero-CDN SVG browser workbench) with 18 deterministic rules (`OTEL001–OTEL018`), live pipeline topology + 85% RAM budget SVG visualization, and a container-scale hardened generator guaranteed to audit at 100/100 Grade A+.

---

## 中文发布文案（掘金 / V2EX / 公众号 / 即刻）

### 标题
开源了一个零依赖 OpenTelemetry Collector 管道拓扑、防 OOM 与遥测控费审计台 **OTelGuard**

### 核心亮点
生产环境部署 OpenTelemetry Collector，最常见也最致命的配置隐患有四类：
1. **OOMKilled 死循环**：缺少 `memory_limiter`、未放在 `processors` 第一位，或 `limit_mib` 超过容器内存 85% 红线。
2. **管道拓扑与顺序反模式**：`service.pipelines` 引用断链导致启动崩溃，或将 `batch` 放在 `tail_sampling` / `redaction` 之前破坏尾部采样与 PII 脱敏。
3. **安全与数据泄露**：`0.0.0.0:4317/4318` 裸奔、硬编码 `DD-API-KEY` / `Authorization`、公网暴露 `pprof`、生产残留 `debug: { verbosity: detailed }`。
4. **遥测账单爆炸**：Traces 100% 全量写入缺少 `tail_sampling`，以及导出器关闭压缩（`compression: none`）导致跨区带宽费暴增 4–5 倍。

**OTelGuard**（MIT、纯 Node.js ESM 零依赖、单文件零 CDN 离线 HTML）：
- 内置 **18 条真实规则（`OTEL001–OTEL018`）**、原生 **SVG 管道拓扑与 85% 内存红线图**、CI 门禁（`--fail-on high` 退出码 `2`）；
- 根据容器内存（512/1024/2048/4096 MiB）与采样率一键生成往返验真 **100/100 Grade A+（0 误报）** 的生产级 `otel-collector-config.yaml`。
