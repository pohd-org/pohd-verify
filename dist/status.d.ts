/**
 * The six PoHD status words, the same strings in the same order as the PoHD
 * log (pohd-log src/status.ts and the PohdStatus enum of its OpenAPI file).
 */
export declare const POHD_STATUSES: readonly ["Recorded", "Anchor pending", "Externally anchored", "Verification failed", "Unable to verify", "Superseded"];
export type PohdStatus = (typeof POHD_STATUSES)[number];
export declare const STATUS_RECORDED: PohdStatus;
export declare const STATUS_ANCHOR_PENDING: PohdStatus;
export declare const STATUS_EXTERNALLY_ANCHORED: PohdStatus;
export declare const STATUS_VERIFICATION_FAILED: PohdStatus;
export declare const STATUS_UNABLE_TO_VERIFY: PohdStatus;
export declare const STATUS_SUPERSEDED: PohdStatus;
