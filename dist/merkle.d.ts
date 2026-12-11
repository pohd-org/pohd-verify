export declare const EMPTY_ROOT: Uint8Array;
export declare function leafHash(leafBytes: Uint8Array): Uint8Array;
export declare function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array;
/**
 * leaf_bytes of a log entry: UTF-8 of `${profile}|${fingerprint}|${sealed_at}`,
 * sealed_at as ISO 8601 UTC with milliseconds, the way the log prints it.
 */
export declare function entryLeafBytes(profile: string, fingerprint: string, sealedAt: string): Uint8Array;
/** The root of the tree over the first `treeSize` leaf hashes. */
export declare function rootOf(leaves: readonly Uint8Array[], treeSize?: number): Uint8Array;
/** RFC 6962 2.1.1 audit path for one leaf in the tree of `treeSize` leaves. */
export declare function inclusionProof(leaves: readonly Uint8Array[], leafIndex: number, treeSize: number): Uint8Array[];
/** RFC 6962 2.1.2 consistency proof between two sizes of the same tree. */
export declare function consistencyProof(leaves: readonly Uint8Array[], fromSize: number, toSize: number): Uint8Array[];
/**
 * Verifies an inclusion proof (RFC 9162 2.1.3.2). `leaf` is the leaf hash,
 * that is SHA-256(0x00 || leaf_bytes).
 */
export declare function verifyInclusion(leaf: Uint8Array, leafIndex: number, treeSize: number, path: readonly Uint8Array[], root: Uint8Array): boolean;
/** Verifies a consistency proof between two tree heads (RFC 9162 2.1.4.2). */
export declare function verifyConsistency(fromSize: number, toSize: number, fromRoot: Uint8Array, toRoot: Uint8Array, path: readonly Uint8Array[]): boolean;
