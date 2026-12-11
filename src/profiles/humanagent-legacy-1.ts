import { sha256Hex, utf8 } from "../bytes.js";

/**
 * Profile humanagent-legacy-1: the fingerprint HumanAgent wrote on its records
 * before pohd-1. Ported from the HumanAgent application,
 * artifacts/humanagent/lib/audit.ts. The field lists are in PROFILES.md.
 *
 * A legacy record has no public copy. Its fingerprint is the SHA-256 of the
 * private record itself, so it can only be recomputed by someone who holds
 * the private record.
 */

export const PROFILE_HUMANAGENT_LEGACY_1 = "humanagent-legacy-1";

/** The full record form, generateAuditHash in audit.ts. */
export interface LegacyFullRecord {
  checkpoint_type_slug: string | null;
  intake_data: unknown;
  file_urls: string | string[] | null;
  response: unknown;
  completed_at: string;
  operator_id: string;
}

/** The first form, generateLegacyAuditHash in audit.ts. */
export interface LegacyFirstRecord {
  checkpoint_id: string;
  reviewer_id: string;
  result: unknown;
  timestamp: string;
}

/**
 * stableStringify of audit.ts, unchanged: object keys sorted at every level,
 * arrays in order, no whitespace, a missing value written as null.
 */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`).join(",")}}`;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** True when the record is in the first form: it names checkpoint_id, reviewer_id and timestamp. */
export function isLegacyFirstRecord(record: unknown): record is LegacyFirstRecord {
  return isObject(record) && "checkpoint_id" in record && "reviewer_id" in record && "timestamp" in record;
}

/** The exact text HumanAgent hashed for a legacy record. Throws when the record is not an object. */
export function legacySerialize(privateRecord: unknown): string {
  if (!isObject(privateRecord)) throw new Error("a humanagent-legacy-1 private record must be a JSON object");
  if (isLegacyFirstRecord(privateRecord)) {
    return JSON.stringify({
      checkpoint_id: privateRecord.checkpoint_id,
      reviewer_id: privateRecord.reviewer_id,
      result: privateRecord.result,
      timestamp: privateRecord.timestamp,
    });
  }
  return stableStringify({
    checkpoint_type_slug: privateRecord.checkpoint_type_slug || null,
    intake_data: privateRecord.intake_data ?? null,
    file_urls: privateRecord.file_urls ?? null,
    response: privateRecord.response ?? null,
    completed_at: privateRecord.completed_at,
    operator_id: privateRecord.operator_id,
  });
}

/**
 * The fingerprint of a legacy record: SHA-256 of the serialized text, 64
 * lowercase hex. HumanAgent stores it with a "sha256:" prefix. The PoHD log
 * holds the 64 hex characters without the prefix.
 */
export function legacyFingerprint(privateRecord: unknown): string {
  return sha256Hex(utf8(legacySerialize(privateRecord)));
}

/** Removes the "sha256:" prefix HumanAgent stores in front of a fingerprint. */
export function stripLegacyPrefix(fingerprint: string): string {
  return fingerprint.replace(/^sha256:/, "");
}
