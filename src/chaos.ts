import { createHash } from "node:crypto";
import {
  FAULT_NAMES,
  type ChaosReport,
  type FaultName,
  type FaultSpec,
  type SseFrame,
  type ToolExecutionRecord,
} from "./types.js";

const FAULT_SET = new Set<string>(FAULT_NAMES);

export function parseFaultSpec(raw: string): FaultSpec {
  const trimmed = raw.trim();
  const parts = trimmed.split(":");
  if (parts.length > 2) {
    throw new Error(
      `Invalid fault specification "${raw}". Expected "<name>" or "<name>:<non-negative-int>".`,
    );
  }
  const [namePart, paramPart] = parts;
  if (!namePart || !FAULT_SET.has(namePart)) {
    throw new Error(
      `Unknown fault "${raw}". Valid faults: ${FAULT_NAMES.join(", ")}.`,
    );
  }
  const spec: FaultSpec = { name: namePart as FaultName };
  if (paramPart !== undefined && paramPart !== "") {
    if (!/^\d+$/.test(paramPart)) {
      throw new Error(
        `Invalid numeric parameter "${paramPart}" for fault "${namePart}". Expected non-negative integer.`,
      );
    }
    const parsed = Number.parseInt(paramPart, 10);
    if (!Number.isSafeInteger(parsed) || parsed < 0) {
      throw new Error(
        `Invalid numeric parameter "${paramPart}" for fault "${namePart}". Expected non-negative integer.`,
      );
    }
    spec.param = parsed;
  }
  return spec;
}

export function parseFaultList(rawValues: string[] | undefined): FaultSpec[] {
  if (!rawValues || rawValues.length === 0) {
    return [];
  }
  const specs: FaultSpec[] = [];
  for (const entry of rawValues) {
    for (const part of entry.split(",")) {
      const trimmed = part.trim();
      if (trimmed) {
        specs.push(parseFaultSpec(trimmed));
      }
    }
  }
  return specs;
}

function stableArgsHash(args: unknown): string {
  const canonical = canonicalJson(args);
  return createHash("sha256").update(canonical).digest("hex").slice(0, 12);
}

function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export interface CachedToolResult {
  eventId: string;
  toolName: string;
  key: string;
  frames: SseFrame[];
  response: unknown;
}

export class ChaosEngine {
  private readonly faults: FaultSpec[];
  private readonly faultByName: Map<FaultName, FaultSpec>;
  private readonly triggered: ChaosReport["faultsTriggered"] = [];
  private readonly toolExecutions = new Map<string, ToolExecutionRecord>();
  private readonly cachedResultsByKey = new Map<string, CachedToolResult>();
  private readonly cachedResultsByEventId = new Map<string, CachedToolResult>();
  private readonly invalidatedSessions = new Set<string>();
  private seq = 0;

  private midStreamDrops = 0;
  private afterToolExecDrops = 0;
  private session404Injected = 0;
  private staleSessionRetries = 0;
  private sessionRecovered = false;
  private oauth401Injected = 0;
  private oauthRecovered = false;
  private owsHeaderViolations = 0;
  private subscriptionsCancelled = 0;

  constructor(faults: FaultSpec[] = []) {
    this.faults = [...faults];
    this.faultByName = new Map();
    for (const f of faults) {
      this.faultByName.set(f.name, f);
    }
  }

  hasFault(name: FaultName): boolean {
    return this.faultByName.has(name);
  }

  getFault(name: FaultName): FaultSpec | undefined {
    return this.faultByName.get(name);
  }

  private recordTrigger(
    fault: FaultName,
    detail: string,
    method?: string,
    toolName?: string,
  ): void {
    this.seq++;
    this.triggered.push({
      fault,
      seq: this.seq,
      ...(method ? { method } : {}),
      ...(toolName ? { toolName } : {}),
      detail,
    });
  }

  /**
   * 1. `sse-drop-mid-stream`: drops SSE mid-response up to `param ?? 1` times
   *    (set `sse-drop-mid-stream:3` to test `maxRetries: 2` exhaustion).
   */
  shouldDropMidStream(method?: string): boolean {
    const spec = this.faultByName.get("sse-drop-mid-stream");
    if (!spec) {
      return false;
    }
    const maxDrops = spec.param ?? 1;
    if (this.midStreamDrops < maxDrops) {
      this.midStreamDrops++;
      this.recordTrigger(
        "sse-drop-mid-stream",
        `Dropped SSE stream mid-response (drop ${this.midStreamDrops}/${maxDrops})`,
        method,
      );
      return true;
    }
    return false;
  }

  /**
   * 2. `sse-drop-after-tool-exec`: lets `tools/call` execute first, caches the
   *    completed event for safe `Last-Event-ID` resume, then drops the SSE response
   *    before the client receives the result.
   */
  makeToolExecutionKey(
    toolName: string,
    args: unknown,
    idempotencyKey?: string,
  ): string {
    if (idempotencyKey) {
      return `${toolName}:idem:${idempotencyKey}`;
    }
    return `${toolName}:args:${stableArgsHash(args)}`;
  }

  recordToolExecution(params: {
    toolName: string;
    args: unknown;
    requestId: string | number | null;
    idempotencyKey?: string;
  }): { record: ToolExecutionRecord; isDuplicate: boolean } {
    const key = this.makeToolExecutionKey(
      params.toolName,
      params.args,
      params.idempotencyKey,
    );
    let rec = this.toolExecutions.get(key);
    if (!rec) {
      rec = {
        key,
        toolName: params.toolName,
        executions: 0,
        requestIds: [],
        droppedAfterExec: 0,
      };
      this.toolExecutions.set(key, rec);
    }
    rec.executions++;
    rec.requestIds.push(params.requestId);
    const isDuplicate =
      rec.executions > 1 &&
      (rec.droppedAfterExec > 0 || params.idempotencyKey !== undefined);
    return { record: rec, isDuplicate };
  }

  cacheCompletedToolResult(entry: CachedToolResult): void {
    this.cachedResultsByKey.set(entry.key, entry);
    this.cachedResultsByEventId.set(entry.eventId, entry);
  }

  getCachedResultByKey(key: string): CachedToolResult | undefined {
    return this.cachedResultsByKey.get(key);
  }

  getCachedResultByEventId(eventId: string): CachedToolResult | undefined {
    return this.cachedResultsByEventId.get(eventId);
  }

  shouldDropAfterToolExec(toolName: string, key: string): boolean {
    const spec = this.faultByName.get("sse-drop-after-tool-exec");
    if (!spec) {
      return false;
    }
    const maxDrops = spec.param ?? 1;
    if (this.afterToolExecDrops < maxDrops) {
      this.afterToolExecDrops++;
      const rec = this.toolExecutions.get(key);
      if (rec) {
        rec.droppedAfterExec++;
      }
      this.recordTrigger(
        "sse-drop-after-tool-exec",
        `Executed tool "${toolName}" on server then dropped SSE before client received result (drop ${this.afterToolExecDrops}/${maxDrops})`,
        "tools/call",
        toolName,
      );
      return true;
    }
    return false;
  }

  /**
   * 3. `session-404`: injects HTTP 404 on an active `Mcp-Session-Id` request,
   *    tracks stale-session retries, and verifies clean re-initialization.
   */
  checkSession404(
    sessionId: string | undefined,
    method: string | undefined,
  ): { inject404: boolean; reason?: string } {
    const spec = this.faultByName.get("session-404");
    if (!spec) {
      return { inject404: false };
    }

    // Client initiated clean re-initialize after a 404
    if (method === "initialize") {
      if (this.session404Injected > 0 && (!sessionId || !this.invalidatedSessions.has(sessionId))) {
        this.sessionRecovered = true;
      }
      return { inject404: false };
    }

    if (!sessionId) {
      return { inject404: false };
    }

    // Client kept looping with the invalidated session ID!
    if (this.invalidatedSessions.has(sessionId)) {
      this.staleSessionRetries++;
      this.recordTrigger(
        "session-404",
        `Client retried invalidated Mcp-Session-Id "${sessionId}" (stale retry #${this.staleSessionRetries})`,
        method,
      );
      return {
        inject404: true,
        reason: "stale-session-retry",
      };
    }

    const maxInjections = spec.param ?? 1;
    if (this.session404Injected < maxInjections && method !== "notifications/initialized") {
      this.session404Injected++;
      this.invalidatedSessions.add(sessionId);
      this.recordTrigger(
        "session-404",
        `Injected HTTP 404 for active Mcp-Session-Id "${sessionId}" (${this.session404Injected}/${maxInjections})`,
        method,
      );
      return {
        inject404: true,
        reason: "injected-session-expired",
      };
    }

    return { inject404: false };
  }

  /**
   * 4. `ows-header`: tracks & triggers RFC 9110 OWS header violations (`-32020`).
   */
  shouldInjectOwsHeader(method?: string): boolean {
    const spec = this.faultByName.get("ows-header");
    if (!spec) {
      return false;
    }
    const maxInjections = spec.param ?? 1;
    if (this.owsHeaderViolations < maxInjections && method !== "initialize") {
      this.owsHeaderViolations++;
      this.recordTrigger(
        "ows-header",
        `Injected RFC 9110 OWS header mismatch (-32020 HeaderMismatch) (${this.owsHeaderViolations}/${maxInjections})`,
        method,
      );
      return true;
    }
    return false;
  }

  recordOwsHeaderViolation(detail: string, method?: string): void {
    this.owsHeaderViolations++;
    this.recordTrigger("ows-header", detail, method);
  }

  /**
   * 5. `oauth-401`: injects HTTP 401 with RFC 9728 `WWW-Authenticate` Bearer challenge
   *    until the client supplies an `Authorization: Bearer ...` header.
   */
  checkOauth401(
    authHeader: string | undefined,
    method?: string,
  ): { inject401: boolean } {
    const spec = this.faultByName.get("oauth-401");
    if (!spec) {
      return { inject401: false };
    }
    const hasBearer =
      typeof authHeader === "string" && /^Bearer\s+\S+/i.test(authHeader.trim());
    const maxInjections = spec.param ?? 1;

    if (this.oauth401Injected < maxInjections) {
      this.oauth401Injected++;
      this.recordTrigger(
        "oauth-401",
        `Injected HTTP 401 Bearer challenge (RFC 9728 resource_metadata) (${this.oauth401Injected}/${maxInjections})`,
        method,
      );
      return { inject401: true };
    }

    if (!hasBearer) {
      this.oauth401Injected++;
      this.recordTrigger(
        "oauth-401",
        `Client retried without Authorization Bearer header (#${this.oauth401Injected})`,
        method,
      );
      return { inject401: true };
    }

    this.oauthRecovered = true;
    return { inject401: false };
  }

  /**
   * 6. `slow-chunk`: returns deterministic per-chunk delay in milliseconds (default 150ms).
   */
  getSlowChunkDelayMs(method?: string): number {
    const spec = this.faultByName.get("slow-chunk");
    if (!spec) {
      return 0;
    }
    const delay = spec.param ?? 150;
    this.recordTrigger(
      "slow-chunk",
      `Injected deterministic slow-chunk latency (${delay}ms per chunk)`,
      method,
    );
    return delay;
  }

  recordSubscriptionCancelled(): void {
    this.subscriptionsCancelled++;
  }

  getReport(): ChaosReport {
    const executions = [...this.toolExecutions.values()].map((r) => ({
      ...r,
      requestIds: [...r.requestIds],
    }));
    const duplicateExecutionDetected = executions.some(
      (e) => e.executions > 1 && (e.droppedAfterExec > 0 || e.key.includes(":idem:")),
    );

    return {
      faultsConfigured: [...this.faults],
      faultsTriggered: [...this.triggered],
      toolExecutions: executions,
      duplicateExecutionDetected,
      session404Injected: this.session404Injected,
      staleSessionRetries: this.staleSessionRetries,
      sessionRecovered: this.sessionRecovered,
      oauth401Injected: this.oauth401Injected,
      oauthRecovered: this.oauthRecovered,
      owsHeaderViolations: this.owsHeaderViolations,
      sseDrops: this.midStreamDrops + this.afterToolExecDrops,
      subscriptionsCancelled: this.subscriptionsCancelled,
    };
  }
}

export function buildOauthChallengeHeader(origin: string): string {
  return `Bearer realm="mcp", resource_metadata="${origin}/.well-known/oauth-protected-resource", error="invalid_token", error_description="Access token required"`;
}

export function buildProtectedResourceMetadata(origin: string): Record<string, unknown> {
  return {
    resource: `${origin}/mcp`,
    authorization_servers: [`${origin}/oauth`],
    bearer_methods_supported: ["header"],
    scopes_supported: ["mcp:tools", "mcp:resources"],
  };
}
