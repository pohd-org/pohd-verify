/**
 * Profile humanagent-legacy-1: the fingerprint HumanAgent wrote on its records
 * before pohd-1. Ported from the HumanAgent application,
 * artifacts/humanagent/lib/audit.ts. The field lists are in PROFILES.md.
 *
 * A legacy record has no public copy. Its fingerprint is the SHA-256 of the
 * private record itself, so it can only be recomputed by someone who holds
 * the private record.
 */
export declare const PROFILE_HUMANAGENT_LEGACY_1 = "humanagent-legacy-1";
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
export declare function stableStringify(value: unknown): string;
/** True when the record is in the first form: it names checkpoint_id, reviewer_id and timestamp. */
export declare function isLegacyFirstRecord(record: unknown): record is LegacyFirstRecord;
/** The exact text HumanAgent hashed for a legacy record. Throws when the record is not an object. */
export declare function legacySerialize(privateRecord: unknown): string;
/**
 * The fingerprint of a legacy record: SHA-256 of the serialized text, 64
 * lowercase hex. HumanAgent stores it with a "sha256:" prefix. The PoHD log
 * holds the 64 hex characters without the prefix.
 */
export declare function legacyFingerprint(privateRecord: unknown): string;
/** Removes the "sha256:" prefix HumanAgent stores in front of a fingerprint. */
export declare function stripLegacyPrefix(fingerprint: string): string;
