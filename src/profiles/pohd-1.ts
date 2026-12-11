import { HEX_64, sha256Hex, utf8 } from "../bytes.js";
import { canonicalBytes } from "../jcs.js";

/**
 * Profile pohd-1: the canonical public copy and its fingerprint.
 * The full definition is in PROFILES.md.
 */

export const PROFILE_POHD_1 = "pohd-1";

export const POHD_1_DECISION_TYPES = ["upheld", "changed", "escalated", "rejected"] as const;
export type Pohd1DecisionType = (typeof POHD_1_DECISION_TYPES)[number];

export interface Pohd1PublicCopy {
  profile: "pohd-1";
  /** What was proposed, by which system and version. */
  proposed: { summary: string; system: string; version: string };
  /** Why a person was needed. */
  escalation: string;
  /** Initials: first letter of the first name and first letter of the last name, uppercase, no dots. */
  reviewer: { initials: string; role: string };
  decision: { type: Pohd1DecisionType; summary: string };
  /** Each ISO 8601 UTC with milliseconds and Z. */
  times: { escalated: string; decided: string; recorded: string };
  /** SHA-256 of the issuer's private record in the issuer's own serialization, 64 lowercase hex. */
  record_commitment: string;
}

/** The keys of the public copy, in the order the profile lists them. */
export const POHD_1_KEYS = [
  "profile",
  "proposed",
  "escalation",
  "reviewer",
  "decision",
  "times",
  "record_commitment",
] as const;

const NESTED: Record<string, readonly string[]> = {
  proposed: ["summary", "system", "version"],
  reviewer: ["initials", "role"],
  decision: ["type", "summary"],
  times: ["escalated", "decided", "recorded"],
};

const ISO_MILLIS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
/** Two uppercase letters, no dots, no spaces. */
const INITIALS = /^\p{Lu}{2}$/u;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** True for ISO 8601 UTC with milliseconds and Z that is also a real moment. */
export function isIsoMillis(value: unknown): value is string {
  if (typeof value !== "string" || !ISO_MILLIS.test(value)) return false;
  const time = Date.parse(value);
  return !Number.isNaN(time) && new Date(time).toISOString() === value;
}

function checkKeys(problems: string[], value: Record<string, unknown>, expected: readonly string[], where: string): void {
  for (const key of expected) {
    if (!(key in value)) problems.push(`missing key: ${where}${key}`);
  }
  for (const key of Object.keys(value)) {
    if (!expected.includes(key)) problems.push(`extra key: ${where}${key}`);
  }
}

function checkString(problems: string[], value: unknown, name: string): value is string {
  if (typeof value !== "string") {
    problems.push(`bad type: ${name} must be a string`);
    return false;
  }
  if (value.length === 0) {
    problems.push(`bad type: ${name} must not be empty`);
    return false;
  }
  return true;
}

/**
 * Lists every problem of a pohd-1 public copy: missing key, extra key, bad
 * type, bad enum, bad time format, bad initials format. An empty list means
 * the public copy is valid.
 */
export function validatePublicCopy(publicCopy: unknown): string[] {
  const problems: string[] = [];
  if (!isPlainObject(publicCopy)) return ["bad type: the public copy must be a JSON object"];
  checkKeys(problems, publicCopy, POHD_1_KEYS, "");

  if ("profile" in publicCopy && publicCopy.profile !== PROFILE_POHD_1) {
    problems.push(`bad enum: profile must be "${PROFILE_POHD_1}"`);
  }
  if ("escalation" in publicCopy) checkString(problems, publicCopy.escalation, "escalation");

  for (const [name, keys] of Object.entries(NESTED)) {
    if (!(name in publicCopy)) continue;
    const nested = publicCopy[name];
    if (!isPlainObject(nested)) {
      problems.push(`bad type: ${name} must be an object`);
      continue;
    }
    checkKeys(problems, nested, keys, `${name}.`);
    for (const key of keys) {
      if (!(key in nested)) continue;
      const value = nested[key];
      const path = `${name}.${key}`;
      if (!checkString(problems, value, path)) continue;
      if (name === "times" && !isIsoMillis(value)) {
        problems.push(`bad time format: ${path} must be ISO 8601 UTC with milliseconds and Z`);
      }
      if (path === "reviewer.initials" && !INITIALS.test(value)) {
        problems.push("bad initials format: reviewer.initials must be two uppercase letters, no dots");
      }
      if (path === "decision.type" && !(POHD_1_DECISION_TYPES as readonly string[]).includes(value)) {
        problems.push(`bad enum: decision.type must be one of ${POHD_1_DECISION_TYPES.join(", ")}`);
      }
    }
  }

  if ("record_commitment" in publicCopy) {
    const value = publicCopy.record_commitment;
    if (typeof value !== "string") problems.push("bad type: record_commitment must be a string");
    else if (!HEX_64.test(value)) problems.push("bad type: record_commitment must be 64 lowercase hex characters");
  }
  return problems;
}

/** The canonical bytes of a public copy: RFC 8785 JCS, UTF-8. */
export function canonicalize(publicCopy: unknown): Uint8Array {
  return canonicalBytes(publicCopy);
}

/** The PoHD fingerprint: SHA-256 of the canonical bytes, 64 lowercase hex. */
export function fingerprint(publicCopy: unknown): string {
  return sha256Hex(canonicalize(publicCopy));
}

/**
 * The record commitment of a private record, as this verifier recomputes it.
 *
 * The issuer hashes its private record in its own serialization. To let a
 * verifier recompute it, the issuer hands over that serialization:
 *
 *   - a string is taken as the exact serialized record, hashed as UTF-8
 *   - any other JSON value is serialized with RFC 8785 JCS, then hashed
 */
export function recordCommitment(privateRecord: unknown): string {
  return sha256Hex(typeof privateRecord === "string" ? utf8(privateRecord) : canonicalBytes(privateRecord));
}
