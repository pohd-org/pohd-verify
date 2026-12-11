import { sha256 } from "@noble/hashes/sha2.js";
import { bytesEqual, concat, utf8 } from "./bytes.js";

/**
 * RFC 6962 style Merkle tree, the same logic as pohd-log src/merkle.ts.
 *
 *   leaf hash     = SHA-256(0x00 || leaf_bytes)
 *   interior node = SHA-256(0x01 || left || right)
 *   empty tree    = SHA-256("")
 */

const LEAF_PREFIX = new Uint8Array([0x00]);
const NODE_PREFIX = new Uint8Array([0x01]);

export const EMPTY_ROOT: Uint8Array = sha256(new Uint8Array(0));

export function leafHash(leafBytes: Uint8Array): Uint8Array {
  return sha256(concat(LEAF_PREFIX, leafBytes));
}

export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concat(NODE_PREFIX, left, right));
}

/**
 * leaf_bytes of a log entry: UTF-8 of `${profile}|${fingerprint}|${sealed_at}`,
 * sealed_at as ISO 8601 UTC with milliseconds, the way the log prints it.
 */
export function entryLeafBytes(profile: string, fingerprint: string, sealedAt: string): Uint8Array {
  return utf8(`${profile}|${fingerprint}|${sealedAt}`);
}

/** The largest power of two strictly smaller than n, for n > 1. */
function splitPoint(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** Merkle tree hash of leaf hashes [start, end). */
function rangeHash(leaves: readonly Uint8Array[], start: number, end: number): Uint8Array {
  const n = end - start;
  if (n === 0) return EMPTY_ROOT;
  if (n === 1) return leaves[start]!;
  const k = splitPoint(n);
  return nodeHash(rangeHash(leaves, start, start + k), rangeHash(leaves, start + k, end));
}

/** The root of the tree over the first `treeSize` leaf hashes. */
export function rootOf(leaves: readonly Uint8Array[], treeSize: number = leaves.length): Uint8Array {
  if (!Number.isInteger(treeSize) || treeSize < 0 || treeSize > leaves.length) throw new Error("Tree size out of range");
  return rangeHash(leaves, 0, treeSize);
}

/** RFC 6962 2.1.1 audit path for one leaf in the tree of `treeSize` leaves. */
export function inclusionProof(leaves: readonly Uint8Array[], leafIndex: number, treeSize: number): Uint8Array[] {
  if (!Number.isInteger(treeSize) || treeSize < 1 || treeSize > leaves.length) throw new Error("Tree size out of range");
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) throw new Error("Leaf index out of range");
  const path = (m: number, start: number, end: number): Uint8Array[] => {
    const n = end - start;
    if (n === 1) return [];
    const k = splitPoint(n);
    if (m < k) return [...path(m, start, start + k), rangeHash(leaves, start + k, end)];
    return [...path(m - k, start + k, end), rangeHash(leaves, start, start + k)];
  };
  return path(leafIndex, 0, treeSize);
}

/** RFC 6962 2.1.2 consistency proof between two sizes of the same tree. */
export function consistencyProof(leaves: readonly Uint8Array[], fromSize: number, toSize: number): Uint8Array[] {
  if (!Number.isInteger(fromSize) || !Number.isInteger(toSize) || fromSize < 1 || fromSize > toSize || toSize > leaves.length) {
    throw new Error("Invalid range");
  }
  if (fromSize === toSize) return [];
  const subproof = (m: number, start: number, end: number, complete: boolean): Uint8Array[] => {
    const n = end - start;
    if (m === n) return complete ? [] : [rangeHash(leaves, start, end)];
    const k = splitPoint(n);
    if (m <= k) return [...subproof(m, start, start + k, complete), rangeHash(leaves, start + k, end)];
    return [...subproof(m - k, start + k, end, false), rangeHash(leaves, start, start + k)];
  };
  return subproof(fromSize, 0, toSize, true);
}

/**
 * Verifies an inclusion proof (RFC 9162 2.1.3.2). `leaf` is the leaf hash,
 * that is SHA-256(0x00 || leaf_bytes).
 */
export function verifyInclusion(
  leaf: Uint8Array,
  leafIndex: number,
  treeSize: number,
  path: readonly Uint8Array[],
  root: Uint8Array,
): boolean {
  if (!Number.isInteger(leafIndex) || !Number.isInteger(treeSize)) return false;
  if (leafIndex < 0 || leafIndex >= treeSize) return false;
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && bytesEqual(r, root);
}

/** Verifies a consistency proof between two tree heads (RFC 9162 2.1.4.2). */
export function verifyConsistency(
  fromSize: number,
  toSize: number,
  fromRoot: Uint8Array,
  toRoot: Uint8Array,
  path: readonly Uint8Array[],
): boolean {
  if (!Number.isInteger(fromSize) || !Number.isInteger(toSize)) return false;
  if (fromSize < 1 || fromSize > toSize) return false;
  if (fromSize === toSize) return path.length === 0 && bytesEqual(fromRoot, toRoot);
  const proof = [...path];
  if ((fromSize & (fromSize - 1)) === 0) proof.unshift(fromRoot);
  if (proof.length === 0) return false;
  let fn = fromSize - 1;
  let sn = toSize - 1;
  while (fn % 2 === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  let fr = proof[0]!;
  let sr = proof[0]!;
  for (const c of proof.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && bytesEqual(fr, fromRoot) && bytesEqual(sr, toRoot);
}
