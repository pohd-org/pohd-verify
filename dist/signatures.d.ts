/** What an implementer signs when it submits a fingerprint. */
export declare function entrySigningString(profile: string, fingerprint: string): string;
/** What the log signs on a receipt. received_at is ISO 8601 UTC with milliseconds. */
export declare function receiptSigningString(fingerprint: string, receivedAt: string, receiptId: string): string;
/** What the log signs on a tree head. issued_at is ISO 8601 UTC with milliseconds. */
export declare function treeHeadSigningString(treeSize: number, rootHash: string, issuedAt: string): string;
/**
 * Reads an Ed25519 public key given as SPKI PEM, base64 encoded on one line.
 * Returns the 32 raw key bytes, or null when the text is anything else.
 */
export declare function parsePublicKey(oneLine: unknown): Uint8Array | null;
/** True when the base64 signature is a valid Ed25519 signature of the string under the key. */
export declare function verifyString(publicKey: Uint8Array, message: string, signatureBase64: unknown): boolean;
