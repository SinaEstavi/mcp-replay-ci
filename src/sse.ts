import type { SseFrame } from "./types.js";

/**
 * Incremental Server-Sent Events (SSE) parser conforming to WHATWG EventSource framing.
 * Handles CRLF/LF/CR line endings, multi-line `data:` fields, `id:`, `event:`, `retry:`,
 * comments, and arbitrary TCP chunk boundaries.
 */
export class SseParser {
  private buffer = "";
  private bomStripped = false;
  private dataLines: string[] = [];
  private eventType: string | undefined;
  private lastEventId: string | undefined;
  private retry: number | undefined;
  private comments: string[] = [];

  feed(chunk: string): SseFrame[] {
    if (!this.bomStripped) {
      this.bomStripped = true;
      if (chunk.startsWith("\uFEFF")) {
        chunk = chunk.slice(1);
      }
    }
    this.buffer += chunk;
    const frames: SseFrame[] = [];

    let cursor = 0;
    for (let i = 0; i < this.buffer.length; i++) {
      const ch = this.buffer[i];
      if (ch === "\n" || ch === "\r") {
        // Wait for possible LF following trailing CR at end of chunk
        if (ch === "\r" && i === this.buffer.length - 1) {
          break;
        }
        const line = this.buffer.slice(cursor, i);
        if (ch === "\r" && this.buffer[i + 1] === "\n") {
          i++;
        }
        cursor = i + 1;
        const frame = this.processLine(line);
        if (frame) {
          frames.push(frame);
        }
      }
    }

    this.buffer = this.buffer.slice(cursor);
    return frames;
  }

  flush(): SseFrame[] {
    const frames: SseFrame[] = [];
    if (this.buffer.length > 0) {
      const trailing = this.buffer.endsWith("\r")
        ? this.buffer.slice(0, -1)
        : this.buffer;
      this.buffer = "";
      const frame = this.processLine(trailing);
      if (frame) {
        frames.push(frame);
      }
    }
    const finalFrame = this.dispatchEvent();
    if (finalFrame) {
      frames.push(finalFrame);
    }
    return frames;
  }

  private processLine(line: string): SseFrame | null {
    if (line === "") {
      return this.dispatchEvent();
    }
    if (line.startsWith(":")) {
      const comment = line.slice(1).startsWith(" ") ? line.slice(2) : line.slice(1);
      this.comments.push(comment);
      return null;
    }

    const colonIndex = line.indexOf(":");
    let field: string;
    let value: string;
    if (colonIndex === -1) {
      field = line;
      value = "";
    } else {
      field = line.slice(0, colonIndex);
      value = line.slice(colonIndex + 1);
      if (value.startsWith(" ")) {
        value = value.slice(1);
      }
    }

    switch (field) {
      case "data":
        this.dataLines.push(value);
        break;
      case "event":
        this.eventType = value;
        break;
      case "id":
        if (!value.includes("\u0000")) {
          this.lastEventId = value;
        }
        break;
      case "retry":
        if (/^\d+$/.test(value)) {
          this.retry = Number.parseInt(value, 10);
        }
        break;
      default:
        break;
    }
    return null;
  }

  private dispatchEvent(): SseFrame | null {
    const hasData = this.dataLines.length > 0;
    const hasCommentOnly =
      !hasData &&
      this.comments.length > 0 &&
      this.eventType === undefined &&
      this.lastEventId === undefined &&
      this.retry === undefined;
    if (
      !hasData &&
      !hasCommentOnly &&
      this.lastEventId === undefined &&
      this.eventType === undefined &&
      this.retry === undefined
    ) {
      return null;
    }

    const frame: SseFrame = {
      data: this.dataLines.join("\n"),
    };
    if (this.lastEventId !== undefined) {
      frame.id = this.lastEventId;
    }
    if (this.eventType !== undefined) {
      frame.event = this.eventType;
    }
    if (this.retry !== undefined) {
      frame.retry = this.retry;
    }
    if (this.comments.length > 0) {
      frame.comment = this.comments.join("\n");
    }

    this.dataLines = [];
    this.eventType = undefined;
    this.retry = undefined;
    this.comments = [];
    // Note: id is reset per-frame record for cassette storage fidelity
    this.lastEventId = undefined;

    return frame;
  }
}

export function parseSseStream(raw: string): SseFrame[] {
  const parser = new SseParser();
  return [...parser.feed(raw), ...parser.flush()];
}

export function formatSseFrame(frame: SseFrame): string {
  const lines: string[] = [];
  if (frame.comment !== undefined) {
    for (const c of frame.comment.split("\n")) {
      lines.push(`: ${c}`);
    }
  }
  if (frame.id !== undefined) {
    lines.push(`id: ${frame.id}`);
  }
  if (frame.event !== undefined) {
    lines.push(`event: ${frame.event}`);
  }
  if (frame.retry !== undefined) {
    lines.push(`retry: ${frame.retry}`);
  }
  const isCommentOnly =
    frame.data === "" &&
    frame.comment !== undefined &&
    frame.id === undefined &&
    frame.event === undefined &&
    frame.retry === undefined;
  const isRetryOnly =
    frame.data === "" &&
    frame.retry !== undefined &&
    frame.id === undefined &&
    frame.event === undefined &&
    frame.comment === undefined;
  if (!isCommentOnly && !isRetryOnly) {
    if (frame.data === "") {
      lines.push("data:");
    } else {
      for (const d of frame.data.split("\n")) {
        lines.push(`data: ${d}`);
      }
    }
  }
  return `${lines.join("\n")}\n\n`;
}

export function formatSseStream(frames: SseFrame[]): string {
  return frames.map(formatSseFrame).join("");
}
