export const TOOL_VERSION = "0.1.0";

export type ProtocolProfile = "2025-11-25" | "2026-07-28";

export const DEFAULT_PROTOCOL_PROFILE: ProtocolProfile = "2025-11-25";

export const SPEC_SNAPSHOTS: Readonly<Record<ProtocolProfile, string>> = {
  "2025-11-25": "2025-11-25",
  "2026-07-28": "2026-07-28 draft as of 2026-12-08",
};

export type TransportKind = "streamable-http" | "stdio";

export type ExchangeDirection = "client->server" | "server->client";

export const FAULT_NAMES = [
  "sse-drop-mid-stream",
  "sse-drop-after-tool-exec",
  "session-404",
  "ows-header",
  "oauth-401",
  "slow-chunk",
] as const;

export type FaultName = (typeof FAULT_NAMES)[number];

export interface FaultSpec {
  name: FaultName;
  /**
   * Optional numeric parameter parsed from `<name>:<number>`:
   * - sse-drop-mid-stream: max drops before succeeding (default 1; use 3 to exhaust maxRetries: 2)
   * - sse-drop-after-tool-exec: max post-exec drops (default 1)
   * - session-404: number of 404 injections (default 1)
   * - ows-header: number of injections (default 1)
   * - oauth-401: number of 401 injections (default 1)
   * - slow-chunk: deterministic per-chunk delay in ms (default 150)
   */
  param?: number;
  targetMethod?: string;
  targetTool?: string;
}

export interface SseFrame {
  id?: string;
  event?: string;
  data: string;
  retry?: number;
  comment?: string;
}

export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown> | unknown[];
  result?: unknown;
  error?: JsonRpcError;
}

export interface CassetteHeader {
  type: "header";
  format: "mcp-replay-ci/cassette";
  formatVersion: 1;
  createdAt: string;
  protocolProfile: ProtocolProfile;
  specSnapshot: string;
  transport: TransportKind;
  redacted: boolean;
  redactionCount: number;
  toolVersion: string;
  metadata?: Record<string, unknown>;
}

export interface CassetteExchange {
  type: "exchange";
  id: string;
  seq: number;
  timestamp: string;
  transport: TransportKind;
  protocolProfile: ProtocolProfile;
  direction: ExchangeDirection;
  httpMethod?: string;
  path?: string;
  method?: string;
  toolName?: string;
  request?: unknown;
  headers?: Record<string, string>;
  responseHeaders?: Record<string, string>;
  status?: number;
  response?: unknown;
  sseFrames?: SseFrame[];
  estimatedTokens: number;
  latencyMs: number;
  faultInjected?: string | null;
  meta?: Record<string, unknown>;
}

export interface Cassette {
  header: CassetteHeader;
  exchanges: CassetteExchange[];
}

export type TokenCounter = (text: string) => number;

export interface RedactionOptions {
  /** Extra HTTP header names to redact unconditionally (case-insensitive). */
  extraHeaders?: string[];
  /** Extra JSON field names to redact unconditionally (case-insensitive). */
  extraFields?: string[];
  /** Disable redaction (unsafe; must be explicitly requested). */
  allowUnredacted?: boolean;
}

export interface RedactionFinding {
  rule: string;
  location: string;
  excerpt: string;
}

export interface RedactionResult<T> {
  value: T;
  redactions: number;
  rulesTriggered: string[];
}

export interface ToolExecutionRecord {
  key: string;
  toolName: string;
  executions: number;
  requestIds: Array<string | number | null>;
  droppedAfterExec: number;
}

export interface ChaosReport {
  faultsConfigured: FaultSpec[];
  faultsTriggered: Array<{
    fault: FaultName;
    seq: number;
    method?: string;
    toolName?: string;
    detail: string;
  }>;
  toolExecutions: ToolExecutionRecord[];
  duplicateExecutionDetected: boolean;
  session404Injected: number;
  staleSessionRetries: number;
  sessionRecovered: boolean;
  oauth401Injected: number;
  oauthRecovered: boolean;
  owsHeaderViolations: number;
  sseDrops: number;
  subscriptionsCancelled: number;
}

export type OutputFormat = "text" | "json" | "github";

export interface VerifyOptions {
  checkRedaction?: boolean;
  allowUnredacted?: boolean;
  allowErrors?: boolean;
  allowErrorCodes?: number[];
  expectTools?: string[];
  expectMethods?: string[];
  maxResponseTokens?: number;
  maxTotalTokens?: number;
  checkSchema?: boolean;
  checkIdempotency?: boolean;
  checkProtocol?: boolean;
  baselinePath?: string;
  tokenCounter?: TokenCounter;
}

export interface VerifyIssue {
  severity: "error" | "warning";
  code: string;
  message: string;
  line?: number;
  exchangeId?: string;
}

export interface VerifyResult {
  passed: boolean;
  cassettePath: string;
  protocolProfile: ProtocolProfile;
  specSnapshot: string;
  exchangeCount: number;
  totalTokens: number;
  maxResponseTokensObserved: number;
  toolsObserved: string[];
  methodsObserved: string[];
  issues: VerifyIssue[];
}

export interface InspectSummary {
  cassettePath: string;
  format: string;
  formatVersion: number;
  protocolProfile: ProtocolProfile;
  specSnapshot: string;
  transport: TransportKind;
  redacted: boolean;
  redactionCount: number;
  exchangeCount: number;
  sseFrameCount: number;
  totalEstimatedTokens: number;
  maxExchangeTokens: number;
  totalLatencyMs: number;
  methods: Record<string, number>;
  tools: string[];
  faults: string[];
  errors: Array<{ exchangeId: string; code: number; message: string }>;
}
