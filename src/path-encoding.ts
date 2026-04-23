/** Internal delimiter for canonical JSON path keys (not valid in JSON keys). */
const PATH_DELIMITER = "\u001f";

/** Join path segments into the canonical key used by exact-path sets. */
export function encodePathSegments(segments: readonly string[]): string {
  return segments.join(PATH_DELIMITER);
}
