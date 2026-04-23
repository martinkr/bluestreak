/**
 * Normalize JSON object keys (and pack keywords) for set lookup.
 *
 * Rules:
 * - ASCII `A–Z` → lowercase
 * - Keep `a–z` and `0–9`
 * - Drop everything else (underscore, hyphen, unicode, etc.)
 *
 * Examples: `x_api_key` → `xapikey`, `Password` → `password`.
 * This must stay consistent with how `exactKeySet` and `textFieldSet` are built in `composeKeywordSet`.
 *
 * Implementation: single copy-on-write pass. The first character that requires a change (case-fold or
 * drop) triggers allocation of a result array and backfills all prior characters; subsequent characters
 * are accumulated in the same array. If no character requires a change the original string is returned
 * directly — zero allocation for the common case where keys are already lowercase ASCII.
 */
export function normalizeKey(raw: string): string {
  let result: string[] | null = null;

  for (let index = 0; index < raw.length; index += 1) {
    const code = raw.charCodeAt(index);

    if (code >= 65 && code <= 90) {
      // Uppercase letter — needs lowercasing; first mutation triggers allocation.
      if (result === null) {
        result = [];
        for (let j = 0; j < index; j += 1) {
          result.push(raw[j]);
        }
      }
      result.push(String.fromCharCode(code + 32));
    } else if ((code >= 97 && code <= 122) || (code >= 48 && code <= 57)) {
      // Lowercase letter or digit — keep as-is.
      if (result !== null) {
        result.push(raw[index]);
      }
    } else {
      // Drop this character (separator, unicode, etc.); first mutation triggers allocation.
      if (result === null) {
        result = [];
        for (let j = 0; j < index; j += 1) {
          result.push(raw[j]);
        }
      }
      // Do not push — character is dropped.
    }
  }

  return result === null ? raw : result.join("");
}
