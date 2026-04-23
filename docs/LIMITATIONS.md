# Known limitations

## `redactLine` and bare JSON

A **top-level JSON primitive** (e.g. `"4111111111111111"` or `42`) is returned **unchanged** after parse succeeds: there is no object key to associate with `scanTextFields` or `exactKeySet`, and pattern scanning is not applied to that form.

## Non-string “message” fields

Pattern scanning runs only on **string** values at keys listed in `scanTextFields`. A numeric or structured value at `message` is not regex-scanned.

## PAN separator set

PAN detection only considers separators you allow in `panSeparatorChars`. Other formatting will not match the PAN candidate regex (see type docs).

## `JSON.stringify` when `changed`

If any redaction runs, `redactLine` may return `JSON.stringify` output — **key order and spacing** may differ from the original line even when semantics are preserved.

## Path syntax

`redactPaths` / `excludePaths` are **exact-path only** at compile time. Wildcards (`*`) and deep globs (`**`) are rejected when building the policy.

## Compile-time errors vs `tryRedactLine`

`compilePolicy` / `composeKeywordSet` throw on invalid configuration (unknown locale, invalid path syntax, empty `scanTextFields` when explicitly `[]`). `tryRedactLine` only guards **runtime** redaction failures, not bad policies.

## `preset: "recommended"` / `compileRecommendedPolicy`

This preset **defaults to English only** (`["en-en"]`) and a **fixed pair of compliance buckets** (`["GDPR", "PCI_DSS"]`) when you omit those fields. It is aimed at quick SaaS-style adoption, not automatic detection of your team’s languages. For multilingual logs, pass `locales` explicitly.

Baseline **protocol** regexes are merged according to README rules; pass `customPatterns: []` under this preset to disable that bundle.
