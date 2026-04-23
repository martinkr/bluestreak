# Console, browser, and streams

## One-liner policy

```ts
import { compileRecommendedPolicy } from "bluestreak";
const policy = compileRecommendedPolicy();
```

Override fields as needed: `compileRecommendedPolicy({ panSeparatorChars: " -._" })`.

## Node: wrapping `console.log`

`console.log` accepts any values; a small wrapper can stringify **JSON-looking** arguments and run `redactLine`, leaving non-objects as-is:

```ts
import { compilePolicy, redactLine } from "bluestreak";

const policy = compilePolicy({ complianceProfiles: ["GDPR"], locales: ["en-en"] });
const orig = console.log.bind(console);

console.log = (...args: unknown[]) => {
  orig(
    ...args.map((a) => {
      if (typeof a === "string") {
        try {
          const o = JSON.parse(a) as unknown;
          if (o !== null && (typeof o === "object" || Array.isArray(o))) {
            return redactLine(a, policy);
          }
        } catch {
          return redactLine(a, policy);
        }
      }
      if (a !== null && typeof a === "object") {
        return redactLine(JSON.stringify(a), policy);
      }
      return a;
    }),
  );
};
```

Restore with `console.log = orig` when finished. Prefer integrating at the **logger / transport** layer when possible (see [Pino](pino.md) and [Winston](winston.md)).

## Browser (Vite, Webpack, etc.)

Import **`bluestreak`** only from the main entry — it does **not** depend on `node:stream`, so tree-shaking-friendly bundles work for `compilePolicy`, `redactLine`, `redactParsed`, `tryRedactLine`, patterns, and `redactTree`.

Do **not** import `bluestreak/node` in browser builds unless your bundler provides a `node:stream` polyfill.

## Node streams

From **`bluestreak/node`**:

- **`createLineRedactingTransform(policy)`** — recommended for byte streams that are not already line-split.
- **`redactTransform(policy)`** — one chunk = one complete line; combine with `split2` or `readline` if needed.

See the README **Pipe through a Node.js stream** section for examples.
