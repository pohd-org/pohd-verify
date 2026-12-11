import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesEqual, fromBase64, utf8 } from "./bytes.js";

/**
 * The three signed strings of the PoHD log, copied from pohd-log src/keys.ts.
 * Every signature is Ed25519 over the UTF-8 bytes of one string. A signature
 * travels as the 64 raw bytes in standard base64. A public key travels as its
 * SPKI PEM text, base64 encoded on one line.
 */

// Synchronous SHA-512 for @noble/ed25519, so verification needs no promise.
ed.hashes.sha512 = sha512;

/** What an implementer signs when it submits a fingerprint. */
export function entrySigningString(profile: string, fingerprint: string): string {
  return `pohd-entry|${profile}|${fingerprint}`;
}

/** What the log signs on a receipt. received_at is ISO 8601 UTC with milliseconds. */
export function receiptSigningString(fingerprint: string, receivedAt: string, receiptId: string): string {
  return `pohd-log-receipt|${fingerprint}|${receivedAt}|${receiptId}`;
}

/** What the log signs on a tree head. issued_at is ISO 8601 UTC with milliseconds. */
export function treeHeadSigningString(treeSize: number, rootHash: string, issuedAt: string): string {
  return `pohd-log-tree-head|${treeSize}|${rootHash}|${issuedAt}`;
}

/** The fixed start of the SPKI encoding of an Ed25519 public key (RFC 8410). */
const SPKI_ED25519_PREFIX = new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);

/**
 * Reads an Ed25519 public key given as SPKI PEM, base64 encoded on one line.
 * Returns the 32 raw key bytes, or null when the text is anything else.
 */
export function parsePublicKey(oneLine: unknown): Uint8Array | null {
  if (typeof oneLine !== "string") return null;
  const pemBytes = fromBase64(oneLine.trim());
  if (!pemBytes) return null;
  let pem = "";
  for (const byte of pemBytes) pem += String.fromCharCode(byte);
  const match = /^-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----\s*$/.exec(pem);
  if (!match) return null;
  const der = fromBase64(match[1]!);
  if (!der || der.length !== SPKI_ED25519_PREFIX.length + 32) return null;
  if (!bytesEqual(der.subarray(0, SPKI_ED25519_PREFIX.length), SPKI_ED25519_PREFIX)) return null;
  return der.subarray(SPKI_ED25519_PREFIX.length);
}

/** True when the base64 signature is a valid Ed25519 signature of the string under the key. */
export function verifyString(publicKey: Uint8Array, message: string, signatureBase64: unknown): boolean {
  if (typeof signatureBase64 !== "string") return false;
  const signature = fromBase64(signatureBase64);
  if (!signature || signature.length !== 64) return false;
  try {
    return ed.verify(signature, utf8(message), publicKey);
  } catch {
    return false;
  }
}
