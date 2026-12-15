/**
 * OTelGuard — Zero-Dependency OpenTelemetry Collector YAML Parser
 * Supports receivers, processors, exporters, extensions, service.extensions,
 * service.pipelines.<traces|metrics|logs>, and service.telemetry with exact 1-based line numbers
 * and prototype-pollution protection. Pure ESM (Node.js >=20 & browser).
 */

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function safeObj(line = 1) {
  const o = Object.create(null);
  Object.defineProperty(o, '__line', { value: line, enumerable: false, writable: true });
  return o;
}

export function getNodeLine(node, fallback = 1) {
  if (node && typeof node === 'object' && typeof node.__line === 'number') return node.__line;
  return fallback;
}

export function getKeyLine(obj, key, fallback = 1) {
  if (obj && typeof obj === 'object') {
    if (typeof obj[`__line_${key}`] === 'number') return obj[`__line_${key}`];
    if (typeof obj.__line === 'number') return obj.__line;
  }
  return fallback;
}

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      if (line[i - 1] !== '\\') inDouble = !inDouble;
      continue;
    }
    if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) return line.slice(0, i);
    }
  }
  return line;
}

function findKeyColon(text) {
  let inS = false;
  let inD = false;
  let depth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inD) inS = !inS;
    else if (ch === '"' && !inS && text[i - 1] !== '\\') inD = !inD;
    else if (!inS && !inD) {
      if (ch === '[' || ch === '{') depth += 1;
      else if (ch === ']' || ch === '}') depth -= 1;
      else if (ch === ':' && depth === 0) {
        const next = text[i + 1];
        if (next === undefined || /\s/.test(next)) return i;
      }
    }
  }
  return -1;
}

function splitTopLevel(str, delim = ',') {
  const parts = [];
  let cur = '';
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === "'" && !inD) inS = !inS;
    else if (ch === '"' && !inS && str[i - 1] !== '\\') inD = !inD;
    else if (!inS && !inD) {
      if (ch === '[' || ch === '{') depth += 1;
      else if (ch === ']' || ch === '}') depth -= 1;
      else if (ch === delim && depth === 0) {
        parts.push(cur);
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim() !== '') parts.push(cur);
  return parts;
}

function parseScalar(raw, lineNo = 1) {
  const s = String(raw ?? '').trim();
  if (s === '') return '';
  if ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))) {
    const inner = s.slice(1, -1);
    return s[0] === '"' ? inner.replace(/\\"/g, '"').replace(/\\\\/g, '\\') : inner.replace(/''/g, "'");
  }
  if (s === 'true' || s === 'True' || s === 'TRUE') return true;
  if (s === 'false' || s === 'False' || s === 'FALSE') return false;
  if (s === 'null' || s === 'Null' || s === '~') return null;
  if (/^[+-]?\d+(?:\.\d+)?$/.test(s)) return Number(s);
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ',').map((item) => parseScalar(item, lineNo));
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const obj = safeObj(lineNo);
    const inner = s.slice(1, -1).trim();
    if (!inner) return obj;
    for (const pair of splitTopLevel(inner, ',')) {
      const idx = findKeyColon(pair);
      if (idx > 0) {
        const k = String(parseScalar(pair.slice(0, idx), lineNo));
        if (!FORBIDDEN_KEYS.has(k)) {
          obj[k] = parseScalar(pair.slice(idx + 1), lineNo);
          Object.defineProperty(obj, `__line_${k}`, { value: lineNo, enumerable: false, writable: true });
        }
      }
    }
    return obj;
  }
  return s;
}

/**
 * Parse OpenTelemetry Collector YAML config (`otel-collector-config.yaml`).
 */
export function parseOtelConfig(rawText) {
  const rawLines = String(rawText || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const entries = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const raw = rawLines[i];
    if (/^---\s*(#.*)?$/.test(raw) || /^\.\.\.\s*(#.*)?$/.test(raw)) continue;
    const stripped = stripYamlComment(raw);
    if (!stripped.trim()) continue;
    entries.push({ lineNo: i + 1, indent: stripped.match(/^ */)[0].length, text: stripped.trim(), raw });
  }

  let idx = 0;

  function readBlockScalar(parentIndent, style) {
    const parts = [];
    let blockIndent = null;
    while (idx < entries.length) {
      const next = entries[idx];
      const rawIndent = next.raw.match(/^ */)[0].length;
      if (rawIndent <= parentIndent) break;
      if (blockIndent === null) blockIndent = rawIndent;
      parts.push(next.raw.slice(Math.min(blockIndent, rawIndent)));
      idx += 1;
    }
    return style.startsWith('>') ? parts.join(' ').trim() : parts.join('\n').trim();
  }

  function parseBlock(minIndent) {
    if (idx >= entries.length || entries[idx].indent < minIndent) return null;
    const first = entries[idx];
    if (first.text === '-' || first.text.startsWith('- ')) return parseSequence(first.indent);
    return parseMapping(first.indent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    Object.defineProperty(arr, '__line', { value: entries[idx]?.lineNo ?? 1, enumerable: false });
    while (idx < entries.length) {
      const cur = entries[idx];
      if (cur.indent !== seqIndent || !(cur.text === '-' || cur.text.startsWith('- '))) break;
      const rest = cur.text.slice(1).trim();
      const itemLine = cur.lineNo;
      idx += 1;

      if (!rest) {
        arr.push(parseBlock(seqIndent + 1));
        continue;
      }

      const ci = findKeyColon(rest);
      if (ci > 0) {
        const obj = safeObj(itemLine);
        const key = String(parseScalar(rest.slice(0, ci), itemLine));
        const valStr = rest.slice(ci + 1).trim();
        let val;
        if (!valStr) val = parseBlock(seqIndent + 2);
        else if (/^[|>][+-]?$/.test(valStr)) val = readBlockScalar(seqIndent + 1, valStr);
        else val = parseScalar(valStr, itemLine);
        if (!FORBIDDEN_KEYS.has(key)) {
          obj[key] = val;
          Object.defineProperty(obj, `__line_${key}`, { value: itemLine, enumerable: false, writable: true });
        }
        if (idx < entries.length && entries[idx].indent > seqIndent && !(entries[idx].text === '-' || entries[idx].text.startsWith('- '))) {
          parseMappingInto(obj, entries[idx].indent);
        }
        arr.push(obj);
      } else {
        arr.push(parseScalar(rest, itemLine));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = safeObj(entries[idx]?.lineNo ?? 1);
    parseMappingInto(obj, mapIndent);
    return obj;
  }

  function parseMappingInto(obj, mapIndent) {
    while (idx < entries.length) {
      const cur = entries[idx];
      if (cur.indent !== mapIndent || cur.text === '-' || cur.text.startsWith('- ')) break;
      const ci = findKeyColon(cur.text);
      if (ci <= 0) {
        idx += 1;
        continue;
      }
      const key = String(parseScalar(cur.text.slice(0, ci), cur.lineNo));
      const valStr = cur.text.slice(ci + 1).trim();
      const keyLine = cur.lineNo;
      idx += 1;

      let val;
      if (!valStr) {
        if (idx < entries.length && entries[idx].indent === mapIndent && (entries[idx].text === '-' || entries[idx].text.startsWith('- '))) {
          val = parseSequence(mapIndent);
        } else if (idx < entries.length && entries[idx].indent > mapIndent) {
          val = parseBlock(mapIndent + 1);
        } else {
          // Empty YAML mapping entry (common in OTel Collector e.g. `health_check:` or `grpc:`)
          val = safeObj(keyLine);
        }
      } else if (/^[|>][+-]?$/.test(valStr)) {
        val = readBlockScalar(mapIndent, valStr);
      } else {
        val = parseScalar(valStr, keyLine);
      }

      if (!FORBIDDEN_KEYS.has(key)) {
        obj[key] = val;
        Object.defineProperty(obj, `__line_${key}`, { value: keyLine, enumerable: false, writable: true });
      }
    }
  }

  const root = entries.length > 0 ? parseBlock(entries[0].indent) : safeObj(1);
  const config = root && typeof root === 'object' && !Array.isArray(root) ? root : safeObj(1);

  return {
    config,
    receivers: config.receivers && typeof config.receivers === 'object' ? config.receivers : safeObj(1),
    processors: config.processors && typeof config.processors === 'object' ? config.processors : safeObj(1),
    exporters: config.exporters && typeof config.exporters === 'object' ? config.exporters : safeObj(1),
    extensions: config.extensions && typeof config.extensions === 'object' ? config.extensions : safeObj(1),
    service: config.service && typeof config.service === 'object' ? config.service : safeObj(1),
  };
}
