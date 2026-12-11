/**
 * The six PoHD status words, the same strings in the same order as the PoHD
 * log (pohd-log src/status.ts and the PohdStatus enum of its OpenAPI file).
 */
export const POHD_STATUSES = [
    "Recorded",
    "Anchor pending",
    "Externally anchored",
    "Verification failed",
    "Unable to verify",
    "Superseded",
];
export const STATUS_RECORDED = "Recorded";
export const STATUS_ANCHOR_PENDING = "Anchor pending";
export const STATUS_EXTERNALLY_ANCHORED = "Externally anchored";
export const STATUS_VERIFICATION_FAILED = "Verification failed";
export const STATUS_UNABLE_TO_VERIFY = "Unable to verify";
export const STATUS_SUPERSEDED = "Superseded";
