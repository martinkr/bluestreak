# Bluestreak with Pino

Pino already ships path-based redaction (`redact` / `fast-redact`). Keep that when you **only** need fast in-process path rules on objects you control.

Add **Bluestreak** when you want locale + compliance **key** sets, **regex** scanning on `message` / `stack`, **exact paths** / `excludePaths`, and the same policy on **non-JSON** lines — especially at the **serialized line** boundary.

For a first integration, you can start from **`compileRecommendedPolicy()`** (English + GDPR/PCI + small protocol patterns) and narrow overrides as you learn your traffic; see the main README **Recommended preset**.

## Adding Bluestreak on top of an existing Pino setup

You do **not** have to remove Pino `redact` immediately. Common migration:

1. **Keep** Pino `redact` for a release while you validate Bluestreak on a duplicate sink or sample traffic.
2. **Introduce** a `Writable` destination that runs `redactLine` (or `tryRedactLine`) on each serialized line before the log agent sees it.
3. **Optionally remove** overlapping Pino `redact` paths once Bluestreak covers those fields — avoids double work.

## Pattern A — redact the serialized line (recommended)

Compile the policy **once**. Wrap the final destination so every newline-terminated log line goes through Bluestreak.

```ts
import pino from "pino";
import { Writable } from "node:stream";
import { compilePolicy, tryRedactLine } from "bluestreak";

const policy = compilePolicy({
  complianceProfiles: ["GDPR", "PCI_DSS"],
  locales: ["en-en"],
  customPatterns: [/* … */],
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

const logger = pino(createRedactingSink(process.stdout));
```

Or use **`createLineRedactingTransform`** from **`bluestreak/node`** when piping Pino’s output stream.

## Pattern B — redact before `JSON.stringify` (in-process object)

If you build the log object yourself and want to skip `JSON.parse` in Bluestreak:

```ts
import { compilePolicy, redactParsed, REDACTION_MASK } from "bluestreak";

const policy = compilePolicy({ complianceProfiles: ["GDPR"], locales: ["en-en"] });
const { value, changed } = redactParsed(logObject, policy);
if (changed) {
  logger.info(value); // let Pino serialize once
}
```

## Notes

- Prefer **`tryRedactLine`** on hot sinks so a redaction bug never crashes the process.
- For **worker transports**, share one compiled `policy` per worker.
- See [Console, browser, and streams](console-and-browser.md) for `console.log` and bundler notes.
