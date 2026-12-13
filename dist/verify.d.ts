import { type PohdStatus } from "./status.js";
export interface VerifyInput {
    /** The public copy. null for a legacy record, or when the caller only has a fingerprint. */
    publicCopy: unknown | null;
    /** The fingerprint, 64 lowercase hex. Required when publicCopy is null. */
    fingerprint: string | null;
    /** The issuer's private record. Optional, checked only when given. */
    privateRecord?: unknown | null;
    /** The JSON body of GET /v1/proof/{fingerprint} from the log. null when the log could not be reached. */
    proof: unknown | null;
    /** The JSON body of GET /v1/log-keys. */
    logKeys: unknown | null;
    /** The JSON body of GET /v1/keys, or null. */
    implementerKeys?: unknown | null;
    /** The vendor's signature of the entry, when the caller has it, for example from the record itself. */
    vendorSignature?: {
        key_id: string;
        signature: string;
    } | null;
    /** The current time, ISO 8601. The only clock the function reads. */
    now: string;
    /**
     * Set to true for a sealed record the issuer has decided not to submit to
     * the log, for example an audit route record kept private. Without a proof
     * the result is then "Recorded" when the local checks pass. A record the
     * issuer has queued for the log is not a case for this flag: the issuer
     * shows it as "Anchor pending" from the moment of sealing.
     * When false or missing, a null proof means the log could not be reached.
     */
    localCheck?: boolean;
    /** The profile, only needed when there is neither a public copy nor a proof to read it from. */
    profile?: string | null;
}
export type CheckResult = "pass" | "fail" | "skipped";
export interface Check {
    result: CheckResult;
    detail: string;
}
export declare const CHECK_NAMES: readonly ["public_copy_valid", "fingerprint_matches", "record_commitment_matches", "vendor_signature", "receipt_signature", "inclusion_proof", "tree_head_signature", "external_timestamp", "opentimestamps"];
export type CheckName = (typeof CHECK_NAMES)[number];
export interface VerifyResult {
    status: PohdStatus;
    checks: Record<CheckName, Check>;
    /** Plain English, one per failed check. */
    reasons: string[];
    profile: string;
}
/** The anchoring window: a tree head is expected to carry an outside timestamp within this time. */
export declare const ANCHOR_WINDOW_HOURS = 48;
/**
 * Verifies a record against the PoHD log.
 *
 * Pure: the same input always gives the same output. It makes no network
 * call, reads no clock other than `now` and touches no storage.
 */
export declare function verify(input: VerifyInput): VerifyResult;
