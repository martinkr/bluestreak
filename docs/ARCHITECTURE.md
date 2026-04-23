# Architecture

## Entry points

| API | Role |
| --- | --- |
| `compilePolicy` / `composeKeywordSet` | Merge locale packs, profiles, extra keywords, patterns, and path rules into one **`CompiledPolicy`**. Call **once** per process / tenant / deployment. |
| `compileRecommendedPolicy` | Same as `compilePolicy({ preset: "recommended", … })` — opinionated English + GDPR/PCI baseline and small protocol regex bundle; see README. |
| `redactLine` | **String in → string out.** `JSON.parse` → structured path, or raw fallback on parse failure. |
| `redactParsed` | **Value in →** `{ value, changed }` without parsing a string (for in-process log objects). |
| `tryRedactLine` | Same as `redactLine` but **never throws**; returns the original line on any error. |
| `redactRawHighRisk` | Regex + optional PAN scan on a **raw** string (used internally and for custom sinks). |
| `bluestreak/node` | **`redactTransform`**, **`createLineRedactingTransform`** — depend on `node:stream`. |

## Structured path (`redactTree`)

Traversal is depth-first, copy-on-write: unchanged subtrees keep their original references.

**Precedence at each object property** (when path rules are enabled):

1. **`excludePaths`** — exact canonical path match → value left unchanged.
2. **`exactKeySet`** (normalized key) → value replaced with `REDACTION_MASK` (pattern scan skipped for that key).
3. **`redactPaths`** — exact canonical path match → `pathCensor` (string or callback).
4. **Text field** — if the key is in `textFieldSet` and the value is a **string**, run PAN scan (if enabled) then each compiled regex on the scan prefix.
5. Otherwise **recurse** into objects and arrays.

Arrays use numeric path segments for exact-path encoding when path rules exist.

## Raw path

If `JSON.parse` throws, `redactLine` calls `redactRawHighRisk` with the policy’s PAN pattern and merged `patterns`, bounded by `maxFieldScanLength` (and an internal cap for huge lines).

## Browser vs Node

The default **`bluestreak`** export does not import Node built-ins. Use **`bluestreak/node`** only in Node (or server bundles) for stream helpers.
