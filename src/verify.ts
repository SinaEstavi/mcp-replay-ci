import { readCassetteFile } from "./cassette.js";
import { extractJsonRpcInfo, validateExchangeProtocol } from "./protocol.js";
import { scanCassetteForSecrets } from "./redact.js";
import { estimateExchangeTokens } from "./tokens.js";
import type {
  Cassette,
  CassetteExchange,
  ChaosReport,
  OutputFormat,
  VerifyIssue,
  VerifyOptions,
  VerifyResult,
} from "./types.js";

function getEffectiveResponse(exchange: CassetteExchange): unknown {
  if (exchange.response !== undefined) {
    return exchange.response;
  }
  if (exchange.sseFrames) {
    for (let i = exchange.sseFrames.length - 1; i >= 0; i--) {
      const data = exchange.sseFrames[i]!.data.trim();
      if (!data.startsWith("{")) continue;
      try {
        const parsed = JSON.parse(data) as Record<string, unknown>;
        if (
          Object.prototype.hasOwnProperty.call(parsed, "result") ||
          Object.prototype.hasOwnProperty.call(parsed, "error")
        ) {
          return parsed;
        }
      } catch {
        // ignore non-JSON SSE frames
      }
    }
  }
  return undefined;
}

function extractToolDefinitions(
  cassette: Cassette,
): Map<string, { required: string[]; properties: string[] }> {
  const defs = new Map<string, { required: string[]; properties: string[] }>();
  for (const ex of cassette.exchanges) {
    if (ex.method !== "tools/list") continue;
    const result = getResultRecord(getEffectiveResponse(ex));
    if (!result || !Array.isArray(result.tools)) continue;
    for (const item of result.tools) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const tool = item as Record<string, unknown>;
      if (typeof tool.name !== "string" || !tool.name) continue;
      const schema =
        tool.inputSchema && typeof tool.inputSchema === "object" && !Array.isArray(tool.inputSchema)
          ? (tool.inputSchema as Record<string, unknown>)
          : undefined;
      const required = Array.isArray(schema?.required)
        ? schema.required.filter((x): x is string => typeof x === "string").sort()
        : [];
      const properties =
        schema?.properties &&
        typeof schema.properties === "object" &&
        !Array.isArray(schema.properties)
          ? Object.keys(schema.properties as Record<string, unknown>).sort()
          : [];
      defs.set(tool.name, { required, properties });
    }
  }
  return defs;
}

function getResultRecord(response: unknown): Record<string, unknown> | undefined {
  if (!response || typeof response !== "object" || Array.isArray(response)) {
    return undefined;
  }
  const msg = response as Record<string, unknown>;
  if (msg.result && typeof msg.result === "object" && !Array.isArray(msg.result)) {
    return msg.result as Record<string, unknown>;
  }
  return undefined;
}

function getResponseErrors(
  exchange: CassetteExchange,
): Array<{ code: number; message: string }> {
  const errors: Array<{ code: number; message: string }> = [];
  const mainInfo = extractJsonRpcInfo(exchange.response);
  if (mainInfo.error) {
    errors.push({ code: mainInfo.error.code, message: mainInfo.error.message });
  }
  if (exchange.sseFrames) {
    for (const frame of exchange.sseFrames) {
      const trimmed = frame.data.trim();
      if (!trimmed.startsWith("{")) continue;
      try {
        const parsed = JSON.parse(trimmed);
        const info = extractJsonRpcInfo(parsed);
        if (info.error) {
          const alreadySeen = errors.some(
            (e) => e.code === info.error!.code && e.message === info.error!.message,
          );
          if (!alreadySeen) {
            errors.push({ code: info.error.code, message: info.error.message });
          }
        }
      } catch {
        // non-JSON frame
      }
    }
  }
  return errors;
}

export function verifyCassette(
  cassette: Cassette,
  cassettePath: string,
  options: VerifyOptions = {},
): VerifyResult {
  const issues: VerifyIssue[] = [];
  const checkRedaction = options.checkRedaction !== false;
  const allowErrors = options.allowErrors === true;
  const allowErrorCodes = new Set(options.allowErrorCodes ?? []);
  const checkSchema = options.checkSchema !== false;
  const checkIdempotency = options.checkIdempotency !== false;
  const checkProtocol = options.checkProtocol !== false;

  // 1. Redaction checks
  if (checkRedaction) {
    if (cassette.header.redacted === false && !options.allowUnredacted) {
      issues.push({
        severity: "error",
        code: "unredacted-cassette",
        line: 1,
        message:
          "Cassette header marks redacted=false. Re-record with default redaction enabled before committing.",
      });
    }
    const findings = scanCassetteForSecrets(cassette);
    for (const finding of findings) {
      if (finding.location.startsWith("header.")) {
        issues.push({
          severity: "error",
          code: "secret-leaked",
          line: 1,
          message: `Potential unredacted secret at ${finding.location}: ${finding.excerpt}`,
        });
        continue;
      }
      const exId = finding.location.split(".")[0];
      const exIdx = cassette.exchanges.findIndex((e) => e.id === exId);
      issues.push({
        severity: "error",
        code: "secret-leaked",
        line: exIdx >= 0 ? exIdx + 2 : undefined,
        exchangeId: exId,
        message: `Potential unredacted secret at ${finding.location}: ${finding.excerpt}`,
      });
    }
  }

  // 2. Per-exchange checks: tokens, errors, protocol, schema, idempotency
  let totalTokens = 0;
  let maxResponseTokensObserved = 0;
  const toolsObserved: string[] = [];
  const methodsObserved: string[] = [];
  const resultShapeByTool = new Map<string, string>();

  for (let exIdx = 0; exIdx < cassette.exchanges.length; exIdx++) {
    const ex = cassette.exchanges[exIdx]!;
    const line = exIdx + 2;

    if (ex.method) {
      methodsObserved.push(ex.method);
    }
    if (ex.method === "tools/call" && ex.toolName) {
      toolsObserved.push(ex.toolName);
    }

    // Token budgets
    const tokens = estimateExchangeTokens(ex, options.tokenCounter);
    totalTokens += tokens;
    if (tokens > maxResponseTokensObserved) {
      maxResponseTokensObserved = tokens;
    }
    if (
      options.maxResponseTokens !== undefined &&
      tokens > options.maxResponseTokens
    ) {
      issues.push({
        severity: "error",
        code: "response-token-budget-exceeded",
        line,
        exchangeId: ex.id,
        message: `Exchange ${ex.id} (${ex.method ?? "unknown"}) estimated ${tokens} tokens, exceeding ceiling of ${options.maxResponseTokens}.`,
      });
    }

    // JSON-RPC & HTTP error checks
    const rpcErrors = getResponseErrors(ex);
    if (!allowErrors) {
      for (const err of rpcErrors) {
        if (!allowErrorCodes.has(err.code)) {
          issues.push({
            severity: "error",
            code: "jsonrpc-error",
            line,
            exchangeId: ex.id,
            message: `Exchange ${ex.id} returned JSON-RPC error ${err.code}: ${err.message}`,
          });
        }
      }
      if (
        ex.status !== undefined &&
        ex.status >= 400 &&
        rpcErrors.every((e) => !allowErrorCodes.has(e.code)) &&
        rpcErrors.length === 0
      ) {
        issues.push({
          severity: "error",
          code: "http-error-status",
          line,
          exchangeId: ex.id,
          message: `Exchange ${ex.id} returned HTTP status ${ex.status}.`,
        });
      }
    }

    // Protocol conformance
    if (checkProtocol) {
      const protoIssues = validateExchangeProtocol(ex);
      for (const pi of protoIssues) {
        issues.push({
          severity: pi.severity,
          code: pi.code,
          line,
          exchangeId: ex.id,
          message: pi.message,
        });
      }
    }

    // Schema stability checks
    if (checkSchema) {
      if (ex.method === "tools/list" && rpcErrors.length === 0) {
        const result = getResultRecord(getEffectiveResponse(ex));
        if (!result || !Array.isArray(result.tools)) {
          issues.push({
            severity: "error",
            code: "schema-invalid-tools-list",
            line,
            exchangeId: ex.id,
            message: `Exchange ${ex.id}: tools/list response missing array result.tools.`,
          });
        } else {
          for (const item of result.tools) {
            if (!item || typeof item !== "object" || Array.isArray(item)) {
              issues.push({
                severity: "error",
                code: "schema-invalid-tool-entry",
                line,
                exchangeId: ex.id,
                message: `Exchange ${ex.id}: tools/list contains non-object tool entry.`,
              });
              continue;
            }
            const t = item as Record<string, unknown>;
            if (typeof t.name !== "string" || t.name.trim() === "") {
              issues.push({
                severity: "error",
                code: "schema-missing-tool-name",
                line,
                exchangeId: ex.id,
                message: `Exchange ${ex.id}: tool definition missing non-empty string name.`,
              });
            }
            if (
              !t.inputSchema ||
              typeof t.inputSchema !== "object" ||
              Array.isArray(t.inputSchema)
            ) {
              issues.push({
                severity: "error",
                code: "schema-missing-input-schema",
                line,
                exchangeId: ex.id,
                message: `Exchange ${ex.id}: tool "${String(t.name)}" missing object inputSchema.`,
              });
            }
          }
        }
      }

      if (ex.method === "tools/call" && ex.toolName && rpcErrors.length === 0) {
        const result = getResultRecord(getEffectiveResponse(ex));
        if (result) {
          const shape = Object.keys(result).sort().join(",");
          const prev = resultShapeByTool.get(ex.toolName);
          if (prev !== undefined && prev !== shape) {
            issues.push({
              severity: "error",
              code: "schema-response-drift",
              line,
              exchangeId: ex.id,
              message: `Tool "${ex.toolName}" result shape drifted from [${prev}] to [${shape}].`,
            });
          } else {
            resultShapeByTool.set(ex.toolName, shape);
          }
        }
      }
    }

    // Per-exchange idempotency metadata check
    if (checkIdempotency && ex.meta) {
      const execCount =
        typeof ex.meta.toolExecutions === "number" ? ex.meta.toolExecutions : 0;
      const droppedCount =
        typeof ex.meta.droppedAfterExec === "number" ? ex.meta.droppedAfterExec : undefined;
      const hasIdempotencyKey =
        typeof ex.meta.idempotencyKey === "string" && ex.meta.idempotencyKey.length > 0;
      const isDuplicate =
        ex.meta.duplicateExecution === true ||
        (execCount > 1 &&
          (droppedCount === undefined || droppedCount > 0 || hasIdempotencyKey));
      if (isDuplicate) {
        issues.push({
          severity: "error",
          code: "non-idempotent-duplicate-execution",
          line,
          exchangeId: ex.id,
          message: `Duplicate server execution detected for tool "${ex.toolName ?? "unknown"}" (executions=${execCount || 2}).`,
        });
      }
    }
  }

  // Cassette-level chaos idempotency check
  if (checkIdempotency && cassette.header.metadata?.chaosReport) {
    const report = cassette.header.metadata.chaosReport as Partial<ChaosReport>;
    if (report.duplicateExecutionDetected && Array.isArray(report.toolExecutions)) {
      for (const exec of report.toolExecutions) {
        const violatesIdempotency =
          exec.executions > 1 &&
          (exec.droppedAfterExec > 0 ||
            (typeof exec.key === "string" && exec.key.includes(":idem:")));
        if (violatesIdempotency) {
          const alreadyFlagged = issues.some(
            (i) =>
              i.code === "non-idempotent-duplicate-execution" &&
              i.message.includes(`"${exec.toolName}"`),
          );
          if (!alreadyFlagged) {
            issues.push({
              severity: "error",
              code: "non-idempotent-duplicate-execution",
              line: 1,
              message: `Duplicate server execution detected for tool "${exec.toolName}" (executions=${exec.executions}, key=${exec.key}).`,
            });
          }
        }
      }
    }
  }

  // Total token ceiling check
  if (
    options.maxTotalTokens !== undefined &&
    totalTokens > options.maxTotalTokens
  ) {
    issues.push({
      severity: "error",
      code: "total-token-budget-exceeded",
      line: 1,
      message: `Total cassette estimated tokens (${totalTokens}) exceed ceiling of ${options.maxTotalTokens}.`,
    });
  }

  // Expected tool sequence assertion
  if (options.expectTools !== undefined) {
    const expected = options.expectTools;
    const matches =
      expected.length === toolsObserved.length &&
      expected.every((t, i) => t === toolsObserved[i]);
    if (!matches) {
      issues.push({
        severity: "error",
        code: "tool-sequence-mismatch",
        line: 1,
        message: `Tool call sequence mismatch. Expected [${expected.join(", ")}], observed [${toolsObserved.join(", ")}].`,
      });
    }
  }

  // Expected method sequence assertion
  if (options.expectMethods !== undefined) {
    const expected = options.expectMethods;
    const matches =
      expected.length === methodsObserved.length &&
      expected.every((m, i) => m === methodsObserved[i]);
    if (!matches) {
      issues.push({
        severity: "error",
        code: "method-sequence-mismatch",
        line: 1,
        message: `Method sequence mismatch. Expected [${expected.join(", ")}], observed [${methodsObserved.join(", ")}].`,
      });
    }
  }

  // Optional baseline schema regression comparison
  if (checkSchema && options.baselinePath) {
    const baseline = readCassetteFile(options.baselinePath);
    const baseTools = extractToolDefinitions(baseline);
    const currentTools = extractToolDefinitions(cassette);
    for (const [toolName, baseDef] of baseTools.entries()) {
      const currDef = currentTools.get(toolName);
      if (!currDef) {
        issues.push({
          severity: "error",
          code: "schema-baseline-tool-removed",
          line: 1,
          message: `Baseline tool "${toolName}" is missing from current tools/list.`,
        });
        continue;
      }
      for (const reqField of currDef.required) {
        if (!baseDef.required.includes(reqField)) {
          issues.push({
            severity: "error",
            code: "schema-baseline-new-required-field",
            line: 1,
            message: `Breaking schema change on tool "${toolName}": newly required input field "${reqField}".`,
          });
        }
      }
      for (const prop of baseDef.properties) {
        if (!currDef.properties.includes(prop)) {
          issues.push({
            severity: "error",
            code: "schema-baseline-property-removed",
            line: 1,
            message: `Breaking schema change on tool "${toolName}": input property "${prop}" was removed.`,
          });
        }
      }
    }
  }

  const passed = issues.every((i) => i.severity !== "error");

  return {
    passed,
    cassettePath,
    protocolProfile: cassette.header.protocolProfile,
    specSnapshot: toSafeString(cassette.header.specSnapshot),
    exchangeCount: cassette.exchanges.length,
    totalTokens,
    maxResponseTokensObserved,
    toolsObserved,
    methodsObserved,
    issues,
  };
}

export function verifyCassetteFile(
  cassettePath: string,
  options: VerifyOptions = {},
): VerifyResult {
  const cassette = readCassetteFile(cassettePath);
  return verifyCassette(cassette, cassettePath, options);
}

function toSafeString(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "";
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  try {
    return JSON.stringify(value) ?? "";
  } catch {
    return "[unserializable]";
  }
}

function escapeGithubCommandValue(value: unknown): string {
  return toSafeString(value).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

function escapeGithubCommandProperty(value: unknown): string {
  return escapeGithubCommandValue(value).replace(/:/g, "%3A").replace(/,/g, "%2C");
}

export function formatVerifyReport(
  result: VerifyResult,
  format: OutputFormat = "text",
): string {
  if (format === "json") {
    return JSON.stringify(result, null, 2);
  }

  if (format === "github") {
    const escapedFile = escapeGithubCommandProperty(result.cassettePath);
    const lines: string[] = [];
    for (const issue of result.issues) {
      const level = issue.severity === "error" ? "error" : "warning";
      const filePart = `file=${escapedFile}`;
      const linePart =
        issue.line !== undefined
          ? `,line=${typeof issue.line === "number" && Number.isFinite(issue.line) ? Math.trunc(issue.line) : escapeGithubCommandProperty(issue.line)}`
          : "";
      const titlePart = `,title=${escapeGithubCommandProperty(issue.code)}`;
      lines.push(
        `::${level} ${filePart}${linePart}${titlePart}::${escapeGithubCommandValue(issue.message)}`,
      );
    }
    const statusLabel = result.passed ? "PASS" : "FAIL";
    const escapedSpecSnapshot = escapeGithubCommandProperty(result.specSnapshot);
    lines.push(
      `::notice file=${escapedFile},title=mcp-replay-ci verify::${statusLabel} (${result.exchangeCount} exchanges, ${result.totalTokens} est. tokens, profile=${escapedSpecSnapshot})`,
    );
    return lines.join("\n");
  }

  const status = result.passed ? "PASS" : "FAIL";
  const lines = [
    `[${status}] ${toSafeString(result.cassettePath)}`,
    `  Profile:   ${toSafeString(result.specSnapshot)}`,
    `  Exchanges: ${result.exchangeCount}`,
    `  Tools:     ${result.toolsObserved.length > 0 ? result.toolsObserved.join(" -> ") : "(none)"}`,
    `  Tokens:    total=${result.totalTokens}, max_response=${result.maxResponseTokensObserved}`,
  ];

  if (result.issues.length === 0) {
    lines.push("  Issues:    0");
  } else {
    lines.push(`  Issues:    ${result.issues.length}`);
    for (const issue of result.issues) {
      const loc = issue.line !== undefined ? `line ${issue.line}` : "cassette";
      lines.push(
        `    - [${issue.severity.toUpperCase()}] (${issue.code}) @ ${loc}: ${issue.message}`,
      );
    }
  }

  return lines.join("\n");
}
