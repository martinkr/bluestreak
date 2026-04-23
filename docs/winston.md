# Bluestreak with Winston

Winston has no built-in PII redaction. Bluestreak fits **after** formats produce a **single JSON line per log** (or you stringify yourself), by running `redactLine` / `tryRedactLine` on that line before files, HTTP, or agents.

To try Bluestreak quickly, `compileRecommendedPolicy()` matches the README **Recommended preset** (English locale, GDPR+PCI keywords, small email/bearer/auth-header pattern bundle).

## Adding Bluestreak on top of an existing Winston app

1. Keep your current `format` chain (timestamps, errors, splat) as-is.
2. Ensure the **transport** receives **one JSON object per line** — typically `format.json()` as the last formatter before the stream.
3. Wrap the transport stream with a **`Writable`** (or pipe through **`createLineRedactingTransform`** from **`bluestreak/node`**) that calls `tryRedactLine` per line.

You can stage this behind an env flag (`REDACT_LOGS=1`) and compare output in staging.

## Pattern — JSON format → redact line → sink

```ts
import winston from "winston";
import { Writable } from "node:stream";
import { compilePolicy, tryRedactLine } from "bluestreak";

const policy = compilePolicy({
  complianceProfiles: ["GDPR", "PCI_DSS"],
  locales: ["en-en"],
});

function createRedactingSink(sink: NodeJS.WritableStream) {
  let buffer = "";
  return new Writable({
    write(chunk, _encoding, callback) {
      buffer += chunk.toString("utf8");
      const parts = buffer.split("\n");
      buffer = parts.pop() ?? "";
      for (const line of parts) {
        if (!line) {
          sink.write("\n");
          continue;
        }
        sink.write(tryRedactLine(line, policy) + "\n");
      }
      callback();
    },
    final(callback) {
      if (buffer.length > 0) sink.write(tryRedactLine(buffer, policy));
      buffer = "";
      callback();
    },
  });
}

const logger = winston.createLogger({
  level: "info",
  format: winston.format.json(),
  transports: [new winston.transports.Stream({ stream: createRedactingSink(process.stdout) })],
});

logger.info("started", { password: "hunter2", message: "hello" });
```

## Custom formats

If you do not end with one JSON line per event, either:

- normalize to a JSON line before `redactLine`, or
- use **`redactParsed`** on the `info` object **before** formats stringify (build a small `format((info) => { ... })` that clones enumerable keys, runs `redactParsed`, mutates `info`, returns `info`).

## Notes

- Use **`tryRedactLine`** on sinks so formatting edge cases never take down logging.
- See [Console, browser, and streams](console-and-browser.md) for `console.log` and bundler notes.
