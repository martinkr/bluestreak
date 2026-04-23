/**
 * Node.js stream helpers. Import from `bluestreak/node` so the default `bluestreak` entry stays free of
 * `node:stream` (browser-friendly tree-shaking).
 */
import { Transform } from "node:stream";
import type { CompiledPolicy } from "./types.js";
import { redactLine, tryRedactLine } from "./redact-line.js";

export interface LineRedactingTransformOptions {
  /**
   * When true, uses `tryRedactLine` so a malformed or pathological line never errors the stream.
   * @default false
   */
  safe?: boolean;
}

/**
 * One chunk == one complete log line. For newline-aligned pipelines prefer {@link createLineRedactingTransform}.
 */
export function redactTransform(policy: CompiledPolicy): Transform {
  return new Transform({
    defaultEncoding: "utf8",
    transform(
      chunk: Buffer | string,
      _encoding: string,
      callback: (error?: Error | null, data?: string) => void,
    ): void {
      const line = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      callback(null, redactLine(line, policy));
    },
  });
}

/**
 * Buffers bytes, splits on `\n`, redacts each complete line, re-emits with `\n`.
 * Handles chunk boundaries mid-line. A final line without trailing newline is flushed on `end`.
 */
export function createLineRedactingTransform(
  policy: CompiledPolicy,
  options?: LineRedactingTransformOptions,
): Transform {
  const redact = options?.safe === true ? tryRedactLine : redactLine;
  let buffer = "";

  return new Transform({
    defaultEncoding: "utf8",
    transform(
      chunk: Buffer | string,
      _encoding: string,
      callback: (error?: Error | null, data?: string) => void,
    ): void {
      try {
        buffer += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        const parts = buffer.split("\n");
        buffer = parts.pop() ?? "";
        for (const line of parts) {
          if (line.length === 0) {
            this.push("\n");
          } else {
            this.push(`${redact(line, policy)}\n`);
          }
        }
        callback();
      } catch (error) {
        callback(error as Error);
      }
    },
    flush(callback: (error?: Error | null, data?: string) => void): void {
      try {
        if (buffer.length > 0) {
          this.push(redact(buffer, policy));
        }
        callback();
      } catch (error) {
        callback(error as Error);
      }
    },
  });
}
