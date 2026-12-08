import type {
  Cassette,
  CassetteExchange,
  RedactionFinding,
  RedactionOptions,
  RedactionResult,
  SseFrame,
} from "./types.js";

interface SecretPattern {
  readonly rule: string;
  readonly regex: RegExp;
  readonly preservePrefixGroup?: number;
}

const REDACTED_MARKER = "[REDACTED:";
const FULL_REDACTED_VALUE_RE =
  /^(?:[A-Za-z0-9_-]+\s+)?\[REDACTED:[a-z0-9_-]+\]$/i;

function isAlreadyFullyRedacted(value: string): boolean {
  return FULL_REDACTED_VALUE_RE.test(value.trim());
}

const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    rule: "private-key",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    rule: "bearer-token",
    regex: /\b(Bearer)\s+(?!\[REDACTED:)([A-Za-z0-9\-._~+/]{8,}=*)/gi,
    preservePrefixGroup: 1,
  },
  {
    rule: "basic-auth",
    regex: /\b(Basic)\s+(?!\[REDACTED:)([A-Za-z0-9+/]{8,}={0,2})/gi,
    preservePrefixGroup: 1,
  },
  {
    rule: "jwt",
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g,
  },
  {
    rule: "sk-key",
    regex: /\b(?:sk-(?:proj-|ant-|live-|test-|svcacct-|or-v1-)?[A-Za-z0-9_-]{12,}|sk_(?:live|test)_[A-Za-z0-9]{12,})(?![A-Za-z0-9_-])/g,
  },
  {
    rule: "github-token",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}(?![A-Za-z0-9])/g,
  },
  {
    rule: "github-pat",
    regex: /\bgithub_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])/g,
  },
  {
    rule: "google-api-key",
    regex: /\bAIza[0-9A-Za-z_-]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    rule: "aws-access-key",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])/g,
  },
  {
    rule: "slack-token",
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}(?![0-9A-Za-z-])/g,
  },
  {
    rule: "url-credentials",
    regex: /(\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?):\/\/[^:\s/@]+:)(?!\[REDACTED:)([^@\s/]+)(?=@)/gi,
    preservePrefixGroup: 1,
  },
];

const ALWAYS_REDACT_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-access-token",
  "x-secret-key",
  "x-session-token",
  "x-csrf-token",
  "x-xsrf-token",
  "mcp-auth-token",
  "x-amz-security-token",
  "x-goog-api-key",
]);

/** Protocol headers that must NOT be blanket-redacted by name heuristics (values are still pattern-scanned). */
const SAFE_PROTOCOL_HEADERS = new Set([
  "mcp-session-id",
  "mcp-protocol-version",
  "mcp-method",
  "mcp-name",
  "last-event-id",
  "www-authenticate",
  "x-mcp-header",
  "content-type",
  "accept",
  "cache-control",
  "user-agent",
  "host",
  "origin",
  "sec-websocket-key",
  "sec-websocket-accept",
]);

const SENSITIVE_HEADER_NAME_RE =
  /(^|[-_])(auth|token|secret|key|password|passwd|credential|cookie)([-_]|$)/i;

/** Normalized lowercase (alphanumeric only) JSON keys whose string values are always redacted. */
const ALWAYS_REDACT_JSON_KEYS = new Set([
  "password",
  "passwd",
  "pwd",
  "secret",
  "clientsecret",
  "apikey",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "privatekey",
  "sessionsecret",
  "signingkey",
  "encryptionkey",
  "bearertoken",
  "credential",
  "credentials",
  "secretkey",
  "apitoken",
  "token",
]);

/** Safe MCP / pagination / budget keys that must NOT be blanket-redacted by key name. */
const SAFE_JSON_KEYS = new Set([
  "progresstoken",
  "continuationtoken",
  "nextcursor",
  "estimatedtokens",
  "totaltokens",
  "maxtokens",
  "maxresponsetokens",
  "maxtotaltokens",
  "idempotencykey",
  "cachescope",
  "keyid",
  "publickey",
  "tokenusage",
]);

const SENSITIVE_JSON_KEY_SUFFIXES = [
  "password",
  "passwd",
  "secret",
  "apikey",
  "privatekey",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "apitoken",
  "sessiontoken",
  "bearertoken",
  "signingkey",
  "encryptionkey",
  "secretkey",
] as const;

const SENSITIVE_QUERY_KEYS = new Set(["auth", "key", "sig", "signature"]);

const STRUCTURAL_SSE_LEAF_KEYS = new Set([
  "jsonrpc",
  "method",
  "id",
  "type",
  "role",
  "level",
  "event",
  "uri",
  "mimeType",
  "name",
  "toolName",
  "resultType",
  "cacheScope",
]);

function isSensitiveJsonKey(normalizedKey: string): boolean {
  if (SAFE_JSON_KEYS.has(normalizedKey)) {
    return false;
  }
  if (ALWAYS_REDACT_JSON_KEYS.has(normalizedKey)) {
    return true;
  }
  return SENSITIVE_JSON_KEY_SUFFIXES.some((suffix) => normalizedKey.endsWith(suffix));
}

const ENTROPY_CANDIDATE_KEY_RE =
  /(token|secret|key|auth|pass|cred|sig|digest)/i;

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, "");
}

export function shannonEntropy(value: string): number {
  if (value.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isHighEntropySecret(value: string): boolean {
  if (value.length < 16 || value.includes(" ") || value.includes(REDACTED_MARKER)) {
    return false;
  }
  return shannonEntropy(value) >= 3.4;
}

function addRule(rules: Set<string>, rule: string): void {
  rules.add(rule);
}

export function redactString(input: string): RedactionResult<string> {
  if (input.length === 0) {
    return { value: input, redactions: 0, rulesTriggered: [] };
  }
  let current = input;
  let redactions = 0;
  const rules = new Set<string>();

  for (const pattern of SECRET_PATTERNS) {
    const re = new RegExp(pattern.regex.source, pattern.regex.flags);
    current = current.replace(re, (...args) => {
      const fullMatch = String(args[0]);
      if (fullMatch.includes(REDACTED_MARKER)) {
        return fullMatch;
      }
      redactions++;
      addRule(rules, pattern.rule);
      if (pattern.preservePrefixGroup !== undefined) {
        const prefix = String(args[pattern.preservePrefixGroup] ?? "");
        const spacer = prefix.endsWith(":") || prefix.endsWith(" ") ? "" : " ";
        return `${prefix}${spacer}[REDACTED:${pattern.rule}]`;
      }
      return `[REDACTED:${pattern.rule}]`;
    });
  }

  return {
    value: current,
    redactions,
    rulesTriggered: [...rules],
  };
}

function splitSetCookieHeader(value: string): string[] {
  // Split multiple Set-Cookie headers joined by ", " without splitting dates in Expires=Wed, 21 Oct ...
  return value.split(/,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/);
}

function redactSingleSetCookie(entry: string): { value: string; redacted: boolean } {
  const trimmed = entry.trim();
  if (trimmed === "") {
    return { value: entry, redacted: false };
  }
  const parts = trimmed.split(";");
  const first = parts[0] ?? "";
  const eq = first.indexOf("=");
  if (eq > 0) {
    const name = first.slice(0, eq).trim();
    const rawCookieVal = first.slice(eq + 1).trim();
    if (isAlreadyFullyRedacted(rawCookieVal)) {
      return { value: trimmed, redacted: false };
    }
    const rest = parts.slice(1).join(";");
    return {
      value: `${name}=[REDACTED:cookie]${rest ? `;${rest}` : ""}`,
      redacted: true,
    };
  }
  if (isAlreadyFullyRedacted(first)) {
    return { value: trimmed, redacted: false };
  }
  return { value: "[REDACTED:cookie]", redacted: true };
}

function redactCookieHeaderValue(value: string, isSetCookie: boolean): { value: string; redacted: boolean } {
  if (value.trim() === "") {
    return { value, redacted: false };
  }
  if (isSetCookie) {
    const entries = splitSetCookieHeader(value);
    let anyRedacted = false;
    const processed = entries.map((entry) => {
      const res = redactSingleSetCookie(entry);
      if (res.redacted) {
        anyRedacted = true;
      }
      return res.value;
    });
    return { value: processed.join(", "), redacted: anyRedacted };
  }

  let redacted = false;
  const pairs = value.split(";").map((part) => {
    const trimmed = part.trim();
    if (!trimmed) return "";
    const eq = trimmed.indexOf("=");
    if (eq > 0) {
      const name = trimmed.slice(0, eq).trim();
      const rawCookieVal = trimmed.slice(eq + 1).trim();
      if (isAlreadyFullyRedacted(rawCookieVal)) {
        return trimmed;
      }
      redacted = true;
      return `${name}=[REDACTED:cookie]`;
    }
    if (isAlreadyFullyRedacted(trimmed)) {
      return trimmed;
    }
    redacted = true;
    return "[REDACTED:cookie]";
  });
  return { value: pairs.filter(Boolean).join("; "), redacted };
}

export function redactHeaders(
  headers: Record<string, string> | undefined,
  options: RedactionOptions = {},
): RedactionResult<Record<string, string> | undefined> {
  if (!headers) {
    return { value: headers, redactions: 0, rulesTriggered: [] };
  }
  if (options.allowUnredacted) {
    return { value: { ...headers }, redactions: 0, rulesTriggered: [] };
  }

  const extra = new Set((options.extraHeaders ?? []).map((h) => h.toLowerCase()));
  const out: Record<string, string> = {};
  let redactions = 0;
  const rules = new Set<string>();

  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const lower = rawKey.toLowerCase();
    if (rawVal === "" || isAlreadyFullyRedacted(rawVal)) {
      out[rawKey] = rawVal;
      continue;
    }

    if (lower === "authorization" || lower === "proxy-authorization") {
      const schemeMatch = /^([A-Za-z0-9_-]+)\s+(.+)$/.exec(rawVal.trim());
      if (schemeMatch) {
        out[rawKey] = `${schemeMatch[1]} [REDACTED:header-${lower}]`;
      } else {
        out[rawKey] = `[REDACTED:header-${lower}]`;
      }
      redactions++;
      addRule(rules, `header-${lower}`);
      continue;
    }

    if (lower === "cookie" || lower === "set-cookie") {
      const res = redactCookieHeaderValue(rawVal, lower === "set-cookie");
      out[rawKey] = res.value;
      if (res.redacted) {
        redactions++;
        addRule(rules, `header-${lower}`);
      }
      continue;
    }

    if (
      ALWAYS_REDACT_HEADERS.has(lower) ||
      extra.has(lower) ||
      (!SAFE_PROTOCOL_HEADERS.has(lower) && SENSITIVE_HEADER_NAME_RE.test(lower))
    ) {
      out[rawKey] = `[REDACTED:header-${lower}]`;
      redactions++;
      addRule(rules, `header-${lower}`);
      continue;
    }

    // Value-level pattern scan even for safe/custom headers (e.g. x-mcp-header)
    const scanned = redactString(rawVal);
    out[rawKey] = scanned.value;
    redactions += scanned.redactions;
    for (const r of scanned.rulesTriggered) {
      addRule(rules, r);
    }
  }

  return {
    value: out,
    redactions,
    rulesTriggered: [...rules],
  };
}

export function redactJsonValue<T>(
  input: T,
  options: RedactionOptions = {},
): RedactionResult<T> {
  if (options.allowUnredacted) {
    return { value: input, redactions: 0, rulesTriggered: [] };
  }

  const extraFields = new Set((options.extraFields ?? []).map(normalizeKey));
  let redactions = 0;
  const rules = new Set<string>();

  function walk(val: unknown, parentKey?: string): unknown {
    if (val === null || val === undefined) {
      return val;
    }
    if (typeof val === "string") {
      if (isAlreadyFullyRedacted(val)) {
        return val;
      }
      if (parentKey !== undefined) {
        const norm = normalizeKey(parentKey);
        if (!SAFE_JSON_KEYS.has(norm)) {
          if (isSensitiveJsonKey(norm) || extraFields.has(norm)) {
            if (val.length > 0) {
              redactions++;
              addRule(rules, `field-${norm}`);
              return `[REDACTED:field-${norm}]`;
            }
            return val;
          }
          if (ENTROPY_CANDIDATE_KEY_RE.test(parentKey) && isHighEntropySecret(val)) {
            redactions++;
            addRule(rules, "high-entropy-field");
            return "[REDACTED:high-entropy-field]";
          }
        }
      }
      const res = redactString(val);
      redactions += res.redactions;
      for (const r of res.rulesTriggered) {
        addRule(rules, r);
      }
      return res.value;
    }

    if (Array.isArray(val)) {
      return val.map((item) => (typeof item === "string" ? walk(item, parentKey) : walk(item)));
    }

    if (typeof val === "object") {
      const obj = val as Record<string, unknown>;
      const cloned: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(obj)) {
        cloned[k] = walk(v, k);
      }
      return cloned;
    }

    return val;
  }

  return {
    value: walk(input) as T,
    redactions,
    rulesTriggered: [...rules],
  };
}

interface StringLeafRef {
  frameIdx: number;
  pathKey: string;
  segments: Array<string | number>;
  value: string;
}

function collectStringLeaves(
  root: unknown,
  frameIdx: number,
): StringLeafRef[] {
  const refs: StringLeafRef[] = [];

  function visit(node: unknown, segments: Array<string | number>): void {
    if (typeof node === "string") {
      refs.push({
        frameIdx,
        pathKey: segments.map((s) => (typeof s === "number" ? `[${s}]` : `.${s}`)).join(""),
        segments: [...segments],
        value: node,
      });
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        visit(node[i], [...segments, i]);
      }
      return;
    }
    if (node !== null && typeof node === "object") {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        visit(v, [...segments, k]);
      }
    }
  }

  visit(root, []);
  return refs;
}

function setAtPath(root: unknown, segments: Array<string | number>, newValue: string): void {
  let cursor: unknown = root;
  for (let i = 0; i < segments.length - 1; i++) {
    const seg = segments[i]!;
    if (cursor !== null && typeof cursor === "object") {
      cursor = (cursor as Record<string | number, unknown>)[seg];
    } else {
      return;
    }
  }
  const last = segments[segments.length - 1];
  if (last !== undefined && cursor !== null && typeof cursor === "object") {
    (cursor as Record<string | number, unknown>)[last] = newValue;
  }
}

interface SpanEdit {
  spanIdx: number;
  localStart: number;
  localEnd: number;
  replacement: string;
}

interface IndexedSpan {
  start: number;
  end: number;
  text: string;
}

function findCrossSpanMatches(
  spans: IndexedSpan[],
  joiner: string,
): { edits: SpanEdit[]; rules: string[]; matchCount: number } {
  if (spans.length < 2) {
    return { edits: [], rules: [], matchCount: 0 };
  }

  let combined = "";
  const positioned: Array<{ idx: number; start: number; end: number }> = [];
  for (let i = 0; i < spans.length; i++) {
    if (i > 0 && joiner.length > 0) {
      combined += joiner;
    }
    const start = combined.length;
    combined += spans[i]!.text;
    const end = combined.length;
    positioned.push({ idx: i, start, end });
  }

  const matches: Array<{
    start: number;
    end: number;
    rule: string;
    replacement: string;
  }> = [];

  for (const pattern of SECRET_PATTERNS) {
    const re = new RegExp(pattern.regex.source, pattern.regex.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(combined)) !== null) {
      const fullMatch = m[0];
      if (!fullMatch || fullMatch.includes(REDACTED_MARKER)) {
        if (m.index === re.lastIndex) {
          re.lastIndex++;
        }
        continue;
      }
      const mStart = m.index;
      const mEnd = mStart + fullMatch.length;

      // Only handle matches that span >= 2 spans here; single-span matches are handled by per-frame redaction
      const overlapping = positioned.filter((p) => p.end > mStart && p.start < mEnd);
      if (overlapping.length < 2) {
        continue;
      }

      let replacement = `[REDACTED:${pattern.rule}]`;
      if (pattern.preservePrefixGroup !== undefined) {
        const prefix = m[pattern.preservePrefixGroup] ?? "";
        const spacer = prefix.endsWith(":") || prefix.endsWith(" ") ? "" : " ";
        replacement = `${prefix}${spacer}[REDACTED:${pattern.rule}]`;
      }

      matches.push({ start: mStart, end: mEnd, rule: pattern.rule, replacement });
    }
  }

  if (matches.length === 0) {
    return { edits: [], rules: [], matchCount: 0 };
  }

  // Deduplicate overlapping matches by keeping earliest/longest first
  matches.sort((a, b) => a.start - b.start || b.end - a.end);
  const nonOverlapping: typeof matches = [];
  let cursorEnd = -1;
  for (const m of matches) {
    if (m.start >= cursorEnd) {
      nonOverlapping.push(m);
      cursorEnd = m.end;
    }
  }

  const edits: SpanEdit[] = [];
  const rules = new Set<string>();

  for (const match of nonOverlapping) {
    const overlapping = positioned.filter((p) => p.end > match.start && p.start < match.end);
    if (overlapping.length === 0) {
      continue;
    }
    rules.add(match.rule);
    overlapping.forEach((spanPos, posIdx) => {
      const localStart = Math.max(0, match.start - spanPos.start);
      const localEnd = Math.min(spanPos.end - spanPos.start, match.end - spanPos.start);
      edits.push({
        spanIdx: spanPos.idx,
        localStart,
        localEnd,
        replacement: posIdx === 0 ? match.replacement : "",
      });
    });
  }

  return {
    edits,
    rules: [...rules],
    matchCount: nonOverlapping.length,
  };
}

function applySpanEdits(texts: string[], edits: SpanEdit[]): string[] {
  const bySpan = new Map<number, SpanEdit[]>();
  for (const edit of edits) {
    const list = bySpan.get(edit.spanIdx) ?? [];
    list.push(edit);
    bySpan.set(edit.spanIdx, list);
  }

  return texts.map((text, idx) => {
    const spanEdits = bySpan.get(idx);
    if (!spanEdits || spanEdits.length === 0) {
      return text;
    }
    // Apply from end to start so offsets stay valid
    const sorted = [...spanEdits].sort((a, b) => b.localStart - a.localStart);
    let out = text;
    for (const edit of sorted) {
      out = out.slice(0, edit.localStart) + edit.replacement + out.slice(edit.localEnd);
    }
    return out;
  });
}

/**
 * Redacts SSE frames individually AND across consecutive SSE `data:` frame boundaries.
 * Handles both:
 *   1. Structured JSON delta SSE streams (e.g. `{"delta":"sk-test-de"}` + `{"delta":"mo-000..."}`)
 *   2. Raw / split-text SSE `data:` chunks (e.g. `data: sk-test-de` + `data: mo-000...`)
 */
export function redactSseFrames(
  frames: SseFrame[] | undefined,
  options: RedactionOptions = {},
): RedactionResult<SseFrame[] | undefined> {
  if (!frames) {
    return { value: frames, redactions: 0, rulesTriggered: [] };
  }
  if (options.allowUnredacted) {
    return {
      value: frames.map((f) => ({ ...f })),
      redactions: 0,
      rulesTriggered: [],
    };
  }

  let redactions = 0;
  const rules = new Set<string>();
  const working: SseFrame[] = frames.map((frame) => ({ ...frame }));

  // Step 1 (FIRST): Cross-frame JSON text-leaf stream redaction so single-frame patterns
  // never prematurely truncate a secret prefix and leave trailing chunks unredacted.
  const parsedFrames: Array<unknown | null> = working.map((f) => {
    const trimmed = f.data.trim();
    if (
      (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))
    ) {
      try {
        return JSON.parse(f.data);
      } catch {
        return null;
      }
    }
    return null;
  });

  const leavesByPath = new Map<string, StringLeafRef[]>();
  const dirtyJsonFrames = new Set<number>();

  const orderedTextLeaves: StringLeafRef[] = [];
  for (let i = 0; i < parsedFrames.length; i++) {
    const parsed = parsedFrames[i];
    if (parsed === null) {
      continue;
    }
    for (const leaf of collectStringLeaves(parsed, i)) {
      const list = leavesByPath.get(leaf.pathKey) ?? [];
      list.push(leaf);
      leavesByPath.set(leaf.pathKey, list);
      const lastSeg = leaf.segments[leaf.segments.length - 1];
      if (typeof lastSeg !== "string" || !STRUCTURAL_SSE_LEAF_KEYS.has(lastSeg)) {
        orderedTextLeaves.push(leaf);
      }
    }
  }

  const runLeafGroupRedaction = (leafGroup: StringLeafRef[]): void => {
    if (leafGroup.length < 2) {
      return;
    }
    const spans: IndexedSpan[] = leafGroup.map((l) => ({
      start: 0,
      end: l.value.length,
      text: l.value,
    }));
    for (const joiner of ["", "\n"]) {
      const { edits, rules: matchedRules, matchCount } = findCrossSpanMatches(spans, joiner);
      if (matchCount > 0) {
        const updated = applySpanEdits(
          leafGroup.map((l) => l.value),
          edits,
        );
        for (let i = 0; i < leafGroup.length; i++) {
          const leaf = leafGroup[i]!;
          const nextVal = updated[i]!;
          if (nextVal !== leaf.value) {
            leaf.value = nextVal;
            spans[i]!.text = nextVal;
            setAtPath(parsedFrames[leaf.frameIdx], leaf.segments, nextVal);
            dirtyJsonFrames.add(leaf.frameIdx);
          }
        }
        redactions += matchCount;
        matchedRules.forEach((r) => addRule(rules, `sse-split-${r}`));
      }
    }
  };

  // Step 1a: Same-path JSON leaf stream redaction
  for (const leafGroup of leavesByPath.values()) {
    runLeafGroupRedaction(leafGroup);
  }

  // Step 1b: Cross-path ordered JSON text-leaf redaction (catches secrets split across different keys)
  runLeafGroupRedaction(orderedTextLeaves);

  for (const frameIdx of dirtyJsonFrames) {
    working[frameIdx]!.data = JSON.stringify(parsedFrames[frameIdx]);
  }

  // Step 2: Cross-frame raw SSE `data:` concatenation (catches raw text & split JSON chunks)
  const rawSpans: IndexedSpan[] = working.map((f) => ({
    start: 0,
    end: f.data.length,
    text: f.data,
  }));
  for (const joiner of ["", "\n"]) {
    const { edits, rules: matchedRules, matchCount } = findCrossSpanMatches(rawSpans, joiner);
    if (matchCount > 0) {
      const updated = applySpanEdits(
        working.map((f) => f.data),
        edits,
      );
      for (let i = 0; i < working.length; i++) {
        working[i]!.data = updated[i]!;
        rawSpans[i]!.text = updated[i]!;
      }
      redactions += matchCount;
      matchedRules.forEach((r) => addRule(rules, `sse-split-${r}`));
    }
  }

  // Step 3: Per-frame redaction (sensitive JSON keys, high-entropy fields, single-frame patterns, comments)
  for (const copy of working) {
    if (copy.comment) {
      const r = redactString(copy.comment);
      copy.comment = r.value;
      redactions += r.redactions;
      r.rulesTriggered.forEach((rule) => addRule(rules, rule));
    }
    if (copy.data) {
      const trimmed = copy.data.trim();
      if (
        (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
        (trimmed.startsWith("[") && trimmed.endsWith("]"))
      ) {
        try {
          const parsed: unknown = JSON.parse(copy.data);
          const r = redactJsonValue(parsed, options);
          if (r.redactions > 0) {
            copy.data = JSON.stringify(r.value);
            redactions += r.redactions;
            r.rulesTriggered.forEach((rule) => addRule(rules, rule));
          }
        } catch {
          const r = redactString(copy.data);
          copy.data = r.value;
          redactions += r.redactions;
          r.rulesTriggered.forEach((rule) => addRule(rules, rule));
        }
      } else {
        const r = redactString(copy.data);
        copy.data = r.value;
        redactions += r.redactions;
        r.rulesTriggered.forEach((rule) => addRule(rules, rule));
      }
    }
  }

  return {
    value: working,
    redactions,
    rulesTriggered: [...rules],
  };
}

export function redactPath(
  path: string | undefined,
  options: RedactionOptions = {},
): RedactionResult<string | undefined> {
  if (path === undefined || path === "" || options.allowUnredacted) {
    return { value: path, redactions: 0, rulesTriggered: [] };
  }

  const extraFields = new Set((options.extraFields ?? []).map(normalizeKey));
  const rules = new Set<string>();
  let redactions = 0;

  const hashIdx = path.indexOf("#");
  const withoutHash = hashIdx >= 0 ? path.slice(0, hashIdx) : path;
  const fragment = hashIdx >= 0 ? path.slice(hashIdx + 1) : undefined;

  const qIdx = withoutHash.indexOf("?");
  const rawPathname = qIdx >= 0 ? withoutHash.slice(0, qIdx) : withoutHash;
  const rawQuery = qIdx >= 0 ? withoutHash.slice(qIdx + 1) : undefined;

  const pathRes = redactString(rawPathname);
  let out = pathRes.value;
  redactions += pathRes.redactions;
  pathRes.rulesTriggered.forEach((r) => addRule(rules, r));

  if (rawQuery !== undefined) {
    const pairs = rawQuery.split("&").map((pair) => {
      if (!pair) return pair;
      const eq = pair.indexOf("=");
      if (eq === -1) {
        const r = redactString(pair);
        redactions += r.redactions;
        r.rulesTriggered.forEach((rule) => addRule(rules, rule));
        return r.value;
      }
      const rawKey = pair.slice(0, eq);
      const rawVal = pair.slice(eq + 1);
      let decodedKey = rawKey;
      let decodedVal = rawVal;
      try {
        decodedKey = decodeURIComponent(rawKey);
      } catch {
        // leave rawKey
      }
      try {
        decodedVal = decodeURIComponent(rawVal);
      } catch {
        // leave rawVal
      }

      if (rawVal === "" || isAlreadyFullyRedacted(decodedVal)) {
        return pair;
      }

      const norm = normalizeKey(decodedKey);
      if (
        isSensitiveJsonKey(norm) ||
        SENSITIVE_QUERY_KEYS.has(norm) ||
        extraFields.has(norm)
      ) {
        redactions++;
        addRule(rules, `query-${norm}`);
        return `${rawKey}=[REDACTED:query-${norm}]`;
      }

      const scannedRaw = redactString(rawVal);
      if (scannedRaw.redactions > 0) {
        redactions += scannedRaw.redactions;
        scannedRaw.rulesTriggered.forEach((rule) => addRule(rules, rule));
        return `${rawKey}=${scannedRaw.value}`;
      }
      if (decodedVal !== rawVal) {
        const scannedDecoded = redactString(decodedVal);
        if (scannedDecoded.redactions > 0) {
          redactions += scannedDecoded.redactions;
          scannedDecoded.rulesTriggered.forEach((rule) => addRule(rules, rule));
          return `${rawKey}=${scannedDecoded.value}`;
        }
      }
      return pair;
    });
    out += `?${pairs.join("&")}`;
  }

  if (fragment !== undefined) {
    const fragRes = redactString(fragment);
    redactions += fragRes.redactions;
    fragRes.rulesTriggered.forEach((r) => addRule(rules, r));
    out += `#${fragRes.value}`;
  }

  return { value: out, redactions, rulesTriggered: [...rules] };
}

function redactStringsOnly(value: unknown): RedactionResult<unknown> {
  let redactions = 0;
  const rules = new Set<string>();

  function walk(val: unknown): unknown {
    if (typeof val === "string") {
      const res = redactString(val);
      redactions += res.redactions;
      res.rulesTriggered.forEach((r) => addRule(rules, r));
      return res.value;
    }
    if (Array.isArray(val)) {
      return val.map(walk);
    }
    if (val !== null && typeof val === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        out[k] = walk(v);
      }
      return out;
    }
    return val;
  }

  return { value: walk(value), redactions, rulesTriggered: [...rules] };
}

export function redactCassetteMetadata(
  metadata: Record<string, unknown> | undefined,
  options: RedactionOptions = {},
): RedactionResult<Record<string, unknown> | undefined> {
  if (!metadata || options.allowUnredacted) {
    return {
      value: metadata ? structuredClone(metadata) : metadata,
      redactions: 0,
      rulesTriggered: [],
    };
  }

  const out: Record<string, unknown> = {};
  let redactions = 0;
  const rules = new Set<string>();

  for (const [k, v] of Object.entries(metadata)) {
    if (k === "chaosReport") {
      // Preserve structural ChaosReport fields (like hashed toolExecutions[].key) while still pattern-scanning strings
      const scanned = redactStringsOnly(v);
      out[k] = scanned.value;
      redactions += scanned.redactions;
      scanned.rulesTriggered.forEach((r) => addRule(rules, r));
    } else {
      const scanned = redactJsonValue({ [k]: v }, options);
      out[k] = scanned.value[k];
      redactions += scanned.redactions;
      scanned.rulesTriggered.forEach((r) => addRule(rules, r));
    }
  }

  return { value: out, redactions, rulesTriggered: [...rules] };
}

export function redactExchange(
  exchange: CassetteExchange,
  options: RedactionOptions = {},
): RedactionResult<CassetteExchange> {
  if (options.allowUnredacted) {
    return {
      value: structuredClone(exchange),
      redactions: 0,
      rulesTriggered: [],
    };
  }

  const rules = new Set<string>();
  let total = 0;

  const pathRes = redactPath(exchange.path, options);
  total += pathRes.redactions;
  pathRes.rulesTriggered.forEach((r) => addRule(rules, r));

  const reqHeaders = redactHeaders(exchange.headers, options);
  total += reqHeaders.redactions;
  reqHeaders.rulesTriggered.forEach((r) => addRule(rules, r));

  const resHeaders = redactHeaders(exchange.responseHeaders, options);
  total += resHeaders.redactions;
  resHeaders.rulesTriggered.forEach((r) => addRule(rules, r));

  const reqBody = redactJsonValue(exchange.request, options);
  total += reqBody.redactions;
  reqBody.rulesTriggered.forEach((r) => addRule(rules, r));

  const resBody = redactJsonValue(exchange.response, options);
  total += resBody.redactions;
  resBody.rulesTriggered.forEach((r) => addRule(rules, r));

  const sseFrames = redactSseFrames(exchange.sseFrames, options);
  total += sseFrames.redactions;
  sseFrames.rulesTriggered.forEach((r) => addRule(rules, r));

  const meta = redactJsonValue(exchange.meta, options);
  total += meta.redactions;
  meta.rulesTriggered.forEach((r) => addRule(rules, r));

  return {
    value: {
      ...exchange,
      ...(pathRes.value !== undefined ? { path: pathRes.value } : {}),
      headers: reqHeaders.value,
      responseHeaders: resHeaders.value,
      request: reqBody.value,
      response: resBody.value,
      sseFrames: sseFrames.value,
      meta: meta.value,
    },
    redactions: total,
    rulesTriggered: [...rules],
  };
}

/**
 * Scans an exchange for any unredacted secret across headers, bodies, and SSE frames
 * (including secrets split across consecutive SSE `data:` chunks).
 */
export function scanExchangeForSecrets(
  exchange: CassetteExchange,
  options: Omit<RedactionOptions, "allowUnredacted"> = {},
): RedactionFinding[] {
  const findings: RedactionFinding[] = [];

  const checkHeaders = (headers: Record<string, string> | undefined, locPrefix: string): void => {
    if (!headers) return;
    const res = redactHeaders(headers, options);
    if (res.redactions > 0) {
      for (const rule of res.rulesTriggered) {
        findings.push({
          rule,
          location: `${exchange.id}.${locPrefix}`,
          excerpt: `Unredacted sensitive header detected (${rule})`,
        });
      }
    }
  };

  const pathScan = redactPath(exchange.path, options);
  for (const rule of pathScan.rulesTriggered) {
    findings.push({
      rule,
      location: `${exchange.id}.path`,
      excerpt: `Unredacted secret in request path/query (${rule})`,
    });
  }

  checkHeaders(exchange.headers, "headers");
  checkHeaders(exchange.responseHeaders, "responseHeaders");

  const reqScan = redactJsonValue(exchange.request, options);
  for (const rule of reqScan.rulesTriggered) {
    findings.push({
      rule,
      location: `${exchange.id}.request`,
      excerpt: `Unredacted secret in request body (${rule})`,
    });
  }

  const resScan = redactJsonValue(exchange.response, options);
  for (const rule of resScan.rulesTriggered) {
    findings.push({
      rule,
      location: `${exchange.id}.response`,
      excerpt: `Unredacted secret in response body (${rule})`,
    });
  }

  const sseScan = redactSseFrames(exchange.sseFrames, options);
  for (const rule of sseScan.rulesTriggered) {
    findings.push({
      rule,
      location: `${exchange.id}.sseFrames`,
      excerpt: `Unredacted secret in SSE frames (${rule})`,
    });
  }

  const metaScan = redactJsonValue(exchange.meta, options);
  for (const rule of metaScan.rulesTriggered) {
    findings.push({
      rule,
      location: `${exchange.id}.meta`,
      excerpt: `Unredacted secret in exchange metadata (${rule})`,
    });
  }

  return findings;
}

export function scanCassetteForSecrets(
  cassette: Cassette,
  options: Omit<RedactionOptions, "allowUnredacted"> = {},
): RedactionFinding[] {
  const findings: RedactionFinding[] = [];
  const headerMetaScan = redactCassetteMetadata(cassette.header.metadata, options);
  for (const rule of headerMetaScan.rulesTriggered) {
    findings.push({
      rule,
      location: `header.metadata`,
      excerpt: `Unredacted secret in cassette header metadata (${rule})`,
    });
  }
  for (const exchange of cassette.exchanges) {
    findings.push(...scanExchangeForSecrets(exchange, options));
  }
  return findings;
}

export function warnUnredactedEnabled(): void {
  process.stderr.write(
    "WARNING: Secret redaction is DISABLED (--allow-unredacted). Unredacted credentials may be written to disk.\n",
  );
}
