/**
 * Profile pohd-1: the canonical public copy and its fingerprint.
 * The full definition is in PROFILES.md.
 */
export declare const PROFILE_POHD_1 = "pohd-1";
export declare const POHD_1_DECISION_TYPES: readonly ["upheld", "changed", "escalated", "rejected"];
export type Pohd1DecisionType = (typeof POHD_1_DECISION_TYPES)[number];
export interface Pohd1PublicCopy {
    profile: "pohd-1";
    /** What was proposed, by which system and version. */
    proposed: {
        summary: string;
        system: string;
        version: string;
    };
    /** Why a person was needed. */
    escalation: string;
    /** Initials: first letter of the first name and first letter of the last name, uppercase, no dots. */
    reviewer: {
        initials: string;
        role: string;
    };
    decision: {
        type: Pohd1DecisionType;
        summary: string;
    };
    /** Each ISO 8601 UTC with milliseconds and Z. */
    times: {
        escalated: string;
        decided: string;
        recorded: string;
    };
    /** SHA-256 of the issuer's private record in the issuer's own serialization, 64 lowercase hex. */
    record_commitment: string;
}
/** The keys of the public copy, in the order the profile lists them. */
export declare const POHD_1_KEYS: readonly ["profile", "proposed", "escalation", "reviewer", "decision", "times", "record_commitment"];
/** True for ISO 8601 UTC with milliseconds and Z that is also a real moment. */
export declare function isIsoMillis(value: unknown): value is string;
export interface PublicCopyProblem {
    /** "error" makes the public copy invalid. "warning" does not. */
    severity: "error" | "warning";
    text: string;
    /** The field a warning is about. */
    field?: string;
}
/** The text of the content rule warning. */
export declare const FREE_TEXT_WARNING = "Looks like free text, pohd-1 expects a fixed label.";
/** A fixed label is short. A longer summary is read as free text. */
export declare const LABEL_MAX_LENGTH = 80;
/** True when a summary reads as free text: over 80 characters, or it holds an email, a URL or 6 or more digits in a row. */
export declare function looksLikeFreeText(value: string): boolean;
/**
 * Lists every problem of a pohd-1 public copy. An error is a missing key, an
 * extra key, a bad type, a bad enum, a bad time format or a bad initials
 * format. A warning is a decision.summary or proposed.summary that looks like
 * free text, which the content rule of PROFILES.md keeps out of a public copy.
 * The public copy is valid when the list holds no error.
 */
export declare function validatePublicCopy(publicCopy: unknown): PublicCopyProblem[];
/** The canonical bytes of a public copy: RFC 8785 JCS, UTF-8. */
export declare function canonicalize(publicCopy: unknown): Uint8Array;
/** The PoHD fingerprint: SHA-256 of the canonical bytes, 64 lowercase hex. */
export declare function fingerprint(publicCopy: unknown): string;
/**
 * The record commitment of a private record, as this verifier recomputes it.
 *
 * The issuer hashes its private record in its own serialization. To let a
 * verifier recompute it, the issuer hands over that serialization:
 *
 *   - a string is taken as the exact serialized record, hashed as UTF-8
 *   - any other JSON value is serialized with RFC 8785 JCS, then hashed
 */
export declare function recordCommitment(privateRecord: unknown): string;
