import { bytesEqual, fromBase64, fromHex, HEX_64, toHex } from "./bytes.js";
import { entryLeafBytes, leafHash, verifyInclusion } from "./merkle.js";
import { legacyFingerprint, PROFILE_HUMANAGENT_LEGACY_1, stripLegacyPrefix } from "./profiles/humanagent-legacy-1.js";
import { fingerprint as pohd1Fingerprint, PROFILE_POHD_1, recordCommitment, validatePublicCopy } from "./profiles/pohd-1.js";
import { readTimestampToken } from "./rfc3161.js";
import {
  entrySigningString,
  parsePublicKey,
  receiptSigningString,
  treeHeadSigningString,
  verifyString,
} from "./signatures.js";
import {
  STATUS_ANCHOR_PENDING,
  STATUS_EXTERNALLY_ANCHORED,
  STATUS_RECORDED,
  STATUS_SUPERSEDED,
  STATUS_UNABLE_TO_VERIFY,
  STATUS_VERIFICATION_FAILED,
  type PohdStatus,
} from "./status.js";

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
  vendorSignature?: { key_id: string; signature: string } | null;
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

export const CHECK_NAMES = [
  "public_copy_valid",
  "fingerprint_matches",
  "record_commitment_matches",
  "vendor_signature",
  "receipt_signature",
  "inclusion_proof",
  "tree_head_signature",
  "external_timestamp",
  "opentimestamps",
] as const;

export type CheckName = (typeof CHECK_NAMES)[number];

export interface VerifyResult {
  status: PohdStatus;
  checks: Record<CheckName, Check>;
  /** Plain English, one per failed check. */
  reasons: string[];
  profile: string;
}

/** The anchoring window: a tree head is expected to carry an outside timestamp within this time. */
export const ANCHOR_WINDOW_HOURS = 48;
const ANCHOR_WINDOW_MS = ANCHOR_WINDOW_HOURS * 60 * 60 * 1000;

const CHAIN_NOTE =
  "The certificate chain of the timestamp authority is not validated here. That is out of scope for this verifier.";

/** The magic bytes every OpenTimestamps proof file starts with. */
const OTS_MAGIC = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294";

const pass = (detail: string): Check => ({ result: "pass", detail });
const fail = (detail: string): Check => ({ result: "fail", detail });
const skipped = (detail: string): Check => ({ result: "skipped", detail });

type Json = Record<string, unknown>;

function asObject(value: unknown): Json | null {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : null;
}

function asString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

/** Finds a key by key_id in the body of GET /v1/log-keys or GET /v1/keys. */
function findKey(body: unknown, keyId: string): Json | null {
  const keys = asObject(body)?.keys;
  if (!Array.isArray(keys)) return null;
  for (const key of keys) {
    const object = asObject(key);
    if (object && object.key_id === keyId) return object;
  }
  return null;
}

/** Runs one check. A check never throws: anything unexpected is a failed check. */
function run(check: () => Check): Check {
  try {
    return check();
  } catch (error) {
    return fail(`The check could not be completed: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/**
 * Verifies a record against the PoHD log.
 *
 * Pure: the same input always gives the same output. It makes no network
 * call, reads no clock other than `now` and touches no storage.
 */
export function verify(input: VerifyInput): VerifyResult {
  const proof = asObject(input.proof);
  const entry = asObject(proof?.entry);
  const receipt = asObject(proof?.receipt);
  const inclusion = asObject(proof?.inclusion);
  const treeHead = asObject(proof?.tree_head);
  const proofStatus = asString(proof?.status);
  const publicCopy = input.publicCopy ?? null;
  const hasPublicCopy = publicCopy !== null;
  const privateRecord = input.privateRecord ?? null;

  const profile =
    asString(asObject(publicCopy)?.profile) ?? asString(entry?.profile) ?? asString(input.profile) ?? "unknown";

  const givenFingerprint = input.fingerprint === null ? null : stripLegacyPrefix(String(input.fingerprint));
  /** The fingerprint the log holds. Every check of the log's own material uses this one. */
  const logFingerprint = asString(entry?.fingerprint);

  // 1. public_copy_valid
  const publicCopyValid = run(() => {
    if (!hasPublicCopy) return skipped("No public copy was given.");
    if (profile !== PROFILE_POHD_1) return fail(`This verifier has no public copy rules for the profile "${profile}".`);
    const problems = validatePublicCopy(publicCopy);
    const errors = problems.filter((problem) => problem.severity === "error").map((problem) => problem.text);
    if (errors.length > 0) return fail(`The public copy is not a valid pohd-1 public copy: ${errors.join("; ")}.`);
    const warnings = problems.map((problem) => ` Warning for ${problem.field}: ${problem.text}`).join("");
    return pass(`The public copy has every pohd-1 key, no other key, and every value is well formed.${warnings}`);
  });

  // 2. fingerprint_matches
  let recomputed: string | null = null;
  const fingerprintMatches = run(() => {
    if (hasPublicCopy) {
      if (profile !== PROFILE_POHD_1) return fail(`The fingerprint of a "${profile}" public copy cannot be recomputed.`);
      recomputed = pohd1Fingerprint(publicCopy);
      if (givenFingerprint !== null && givenFingerprint !== recomputed) {
        return fail("The fingerprint recomputed from the public copy is not the fingerprint that was given. The public copy has changed.");
      }
      if (logFingerprint !== null && logFingerprint !== recomputed) {
        return fail("The fingerprint recomputed from the public copy is not the fingerprint in the log proof. The public copy has changed.");
      }
      if (entry && asString(entry.profile) !== profile) {
        return fail(`The log holds this fingerprint under the profile "${String(entry.profile)}", not "${profile}".`);
      }
      if (givenFingerprint === null && logFingerprint === null) {
        return skipped("The fingerprint was recomputed from the public copy. There was no other fingerprint to compare it with.");
      }
      return pass("The fingerprint recomputed from the public copy equals the fingerprint.");
    }
    if (givenFingerprint === null) return fail("Neither a public copy nor a fingerprint was given.");
    if (!HEX_64.test(givenFingerprint)) return fail("The fingerprint is not 64 lowercase hex characters.");
    if (logFingerprint === null) return skipped("No public copy was given and there is no log proof to compare the fingerprint with.");
    if (logFingerprint !== givenFingerprint) return fail("The log proof is for another fingerprint.");
    return pass("The log proof is for the fingerprint that was given. No public copy was given to recompute it from.");
  });

  // 3. record_commitment_matches
  const recordCommitmentMatches = run(() => {
    if (privateRecord === null) return skipped("No private record was given.");
    if (profile === PROFILE_HUMANAGENT_LEGACY_1) {
      const expected = givenFingerprint ?? logFingerprint;
      if (expected === null) return fail("There is no fingerprint to compare the private record with.");
      return legacyFingerprint(privateRecord) === expected
        ? pass("The fingerprint recomputed from the private record equals the fingerprint. A legacy record has no public copy, so its fingerprint is the hash of the private record.")
        : fail("The fingerprint recomputed from the private record is not the fingerprint. The private record has changed.");
    }
    if (profile === PROFILE_POHD_1) {
      const commitment = asString(asObject(publicCopy)?.record_commitment);
      if (commitment === null) return fail("There is no public copy with a record_commitment to compare the private record with.");
      return recordCommitment(privateRecord) === commitment
        ? pass("The hash of the private record equals record_commitment in the public copy.")
        : fail("The hash of the private record is not record_commitment in the public copy. The private record has changed.");
    }
    return fail(`This verifier cannot hash a private record under the profile "${profile}".`);
  });

  // 4. vendor_signature
  const vendorSignature = run(() => {
    const given = asObject(input.vendorSignature);
    if (!given) return skipped("No vendor signature was given.");
    if (proof && entry && entry.issuer_public !== true) return skipped("The issuer is not public in the log, so its key is not named.");
    if (!asObject(input.implementerKeys)) return skipped("No implementer keys were given.");
    const signed = logFingerprint ?? recomputed ?? givenFingerprint;
    if (signed === null) return fail("There is no fingerprint to check the vendor signature against.");
    const keyId = asString(given.key_id);
    if (keyId === null) return fail("The vendor signature names no key_id.");
    if (entry && asString(entry.key_id) !== keyId) return fail("The vendor signature names another key than the log entry.");
    const key = findKey(input.implementerKeys, keyId);
    if (!key) return fail(`The implementer key "${keyId}" is not in the list of implementer keys.`);
    const publicKey = parsePublicKey(key.public_key);
    if (!publicKey) return fail(`The implementer key "${keyId}" has no usable public key.`);
    return verifyString(publicKey, entrySigningString(profile, signed), given.signature)
      ? pass(`The vendor signature verifies with implementer key "${keyId}".`)
      : fail(`The vendor signature does not verify with implementer key "${keyId}".`);
  });

  // 5. receipt_signature
  const receiptSignature = run(() => {
    if (!proof) return skipped("There is no log proof.");
    if (!entry || !receipt) return skipped("The log proof holds no receipt.");
    const receiptFingerprint = asString(receipt.fingerprint);
    const receivedAt = asString(receipt.received_at);
    const receiptId = asString(receipt.receipt_id);
    const logKeyId = asString(receipt.log_key_id);
    if (receiptFingerprint === null || receivedAt === null || receiptId === null || logKeyId === null) {
      return fail("The receipt is missing fingerprint, received_at, receipt_id or log_key_id.");
    }
    if (receiptFingerprint !== logFingerprint) return fail("The receipt is for another fingerprint than the log entry.");
    const key = findKey(input.logKeys, logKeyId);
    const publicKey = key ? parsePublicKey(key.public_key) : null;
    if (!publicKey) return fail(`The log key "${logKeyId}" is not in the list of log keys.`);
    return verifyString(publicKey, receiptSigningString(receiptFingerprint, receivedAt, receiptId), receipt.receipt_signature)
      ? pass(`The receipt signature verifies with log key "${logKeyId}".`)
      : fail(`The receipt signature does not verify with log key "${logKeyId}".`);
  });

  // 6. inclusion_proof
  const inclusionProof = run(() => {
    if (!proof) return skipped("There is no log proof.");
    if (!entry) return skipped("The log proof holds no entry.");
    if (!inclusion || !treeHead) return skipped("The entry is not in a signed tree head yet.");
    const entryProfile = asString(entry.profile);
    const sealedAt = asString(entry.sealed_at);
    const root = fromHex(asString(treeHead.root_hash) ?? "x");
    const claimedLeaf = fromHex(asString(inclusion.leaf_hash) ?? "x");
    if (entryProfile === null || logFingerprint === null || sealedAt === null || !root || !claimedLeaf) {
      return fail("The log proof is missing profile, fingerprint, sealed_at, leaf_hash or root_hash.");
    }
    const leaf = leafHash(entryLeafBytes(entryProfile, logFingerprint, sealedAt));
    if (!bytesEqual(leaf, claimedLeaf)) return fail("The leaf hash recomputed from profile, fingerprint and sealed_at is not the leaf hash in the proof.");
    if (inclusion.tree_size !== treeHead.tree_size) return fail("The inclusion proof and the tree head name different tree sizes.");
    if (!Array.isArray(inclusion.path)) return fail("The inclusion proof has no path.");
    const path: Uint8Array[] = [];
    for (const node of inclusion.path) {
      const bytes = fromHex(asString(node) ?? "x");
      if (!bytes || bytes.length !== 32) return fail("The inclusion path holds a value that is not a 32 byte hash.");
      path.push(bytes);
    }
    return verifyInclusion(leaf, Number(inclusion.leaf_index), Number(inclusion.tree_size), path, root)
      ? pass(`The leaf hash and the path reach the root hash of the tree head of size ${String(treeHead.tree_size)}.`)
      : fail("The leaf hash and the path do not reach the root hash of the tree head.");
  });

  // 7. tree_head_signature
  const treeHeadSignature = run(() => {
    if (!proof) return skipped("There is no log proof.");
    if (!treeHead) return skipped("The entry is not in a signed tree head yet.");
    const rootHash = asString(treeHead.root_hash);
    const issuedAt = asString(treeHead.issued_at);
    const logKeyId = asString(treeHead.log_key_id);
    const treeSize = treeHead.tree_size;
    if (rootHash === null || issuedAt === null || logKeyId === null || typeof treeSize !== "number") {
      return fail("The tree head is missing tree_size, root_hash, issued_at or log_key_id.");
    }
    const key = findKey(input.logKeys, logKeyId);
    const publicKey = key ? parsePublicKey(key.public_key) : null;
    if (!publicKey) return fail(`The log key "${logKeyId}" is not in the list of log keys.`);
    return verifyString(publicKey, treeHeadSigningString(treeSize, rootHash, issuedAt), treeHead.signature)
      ? pass(`The tree head signature verifies with log key "${logKeyId}".`)
      : fail(`The tree head signature does not verify with log key "${logKeyId}".`);
  });

  // 8. external_timestamp
  const externalTimestamp = run(() => {
    if (!proof) return skipped("There is no log proof.");
    if (!treeHead) {
      const receivedAt = Date.parse(asString(entry?.received_at) ?? "");
      const now = Date.parse(input.now);
      const late = !Number.isNaN(receivedAt) && !Number.isNaN(now) && now - receivedAt > ANCHOR_WINDOW_MS;
      return skipped(
        late
          ? `The entry has no tree head yet, more than ${ANCHOR_WINDOW_HOURS} hours after the log received it.`
          : "The entry has no tree head yet, so there is no outside timestamp to check.",
      );
    }
    const tsa = asObject(treeHead.tsa);
    const root = fromHex(asString(treeHead.root_hash) ?? "x");
    const issuedAt = Date.parse(asString(treeHead.issued_at) ?? "");
    const sealedAt = Date.parse(asString(entry?.sealed_at) ?? "");
    if (!root || Number.isNaN(issuedAt) || Number.isNaN(sealedAt)) return fail("The log proof is missing root_hash, issued_at or sealed_at.");
    const tokens: Array<[string, string | null, unknown]> = [
      ["primary", asString(tsa?.primary_token_base64), tsa?.primary_authority],
      ["secondary", asString(tsa?.secondary_token_base64), tsa?.secondary_authority],
    ];
    const problems: string[] = [];
    for (const [name, base64, authority] of tokens) {
      if (base64 === null) continue;
      try {
        const der = fromBase64(base64);
        if (!der) throw new Error("it is not base64");
        const facts = readTimestampToken(der);
        const genTime = Date.parse(facts.genTime);
        if (!bytesEqual(facts.messageImprint, root)) throw new Error("it stamps another digest than the tree head root hash");
        if (!(genTime > sealedAt)) throw new Error("its time is not after the time the entry was sealed");
        if (Math.abs(genTime - issuedAt) > ANCHOR_WINDOW_MS) {
          throw new Error(`its time is more than ${ANCHOR_WINDOW_HOURS} hours from the time the tree head was issued`);
        }
        return pass(
          `The ${name} RFC 3161 token${typeof authority === "string" ? ` from ${authority}` : ""} stamps the tree head root hash at ${facts.genTime}, after the entry was sealed and within ${ANCHOR_WINDOW_HOURS} hours of the tree head. ${CHAIN_NOTE}`,
        );
      } catch (error) {
        problems.push(`the ${name} token was refused because ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    if (problems.length > 0) return fail(`No RFC 3161 token could be accepted: ${problems.join("; ")}. ${CHAIN_NOTE}`);
    return proofStatus === STATUS_EXTERNALLY_ANCHORED
      ? fail(`The log says the entry is externally anchored and the tree head carries no RFC 3161 token. ${CHAIN_NOTE}`)
      : skipped("The tree head carries no RFC 3161 token yet.");
  });

  // 9. opentimestamps, informational
  const opentimestamps = run(() => {
    if (!proof) return skipped("There is no log proof.");
    const ots = asObject(treeHead?.ots);
    const base64 = asString(ots?.proof_base64);
    if (!treeHead || base64 === null) return skipped("Absent: the tree head carries no OpenTimestamps proof. Informational.");
    const bytes = fromBase64(base64);
    if (!bytes || !toHex(bytes).startsWith(OTS_MAGIC)) {
      return skipped("Present and not readable: the value is not an OpenTimestamps proof file. Informational.");
    }
    return pass(
      ots?.complete === true
        ? "Present and complete: the log reports a Bitcoin attestation. Informational, the proof is not validated here."
        : "Present and pending: the calendars have accepted the root hash and Bitcoin has not confirmed it yet. Informational.",
    );
  });

  const checks: Record<CheckName, Check> = {
    public_copy_valid: publicCopyValid,
    fingerprint_matches: fingerprintMatches,
    record_commitment_matches: recordCommitmentMatches,
    vendor_signature: vendorSignature,
    receipt_signature: receiptSignature,
    inclusion_proof: inclusionProof,
    tree_head_signature: treeHeadSignature,
    external_timestamp: externalTimestamp,
    opentimestamps,
  };

  const failures = CHECK_NAMES.filter((name) => checks[name].result === "fail").map((name) => checks[name].detail);
  const result = (status: PohdStatus, reasons: string[]): VerifyResult => ({ status, checks, reasons, profile });

  // Rule 1: the log could not be reached and the caller did not ask for a local check.
  if (!proof && input.localCheck !== true) return result(STATUS_UNABLE_TO_VERIFY, ["log unreachable", ...failures]);

  // Rule 2: the log itself cannot verify, for example because it does not hold the fingerprint.
  if (proofStatus === STATUS_UNABLE_TO_VERIFY) {
    return result(STATUS_UNABLE_TO_VERIFY, [asString(proof?.reason) ?? "the log gave no reason", ...failures]);
  }

  // Rule 3: any failed check.
  if (failures.length > 0) return result(STATUS_VERIFICATION_FAILED, failures);

  // Rule 7, the local check: "Recorded" is only for a sealed record the issuer has decided not to
  // submit, for example an audit route record kept private. A sealed record the issuer has queued
  // for the log shows "Anchor pending" from the moment of sealing, whether or not the log has
  // answered yet (the standard, Section 6.5). The issuer shows that state itself until it holds a proof.
  if (!proof) return result(STATUS_RECORDED, []);

  // Rule 4: a newer entry replaces this one.
  const supersededBy = asString(proof.superseded_by);
  if (supersededBy !== null || proofStatus === STATUS_SUPERSEDED) {
    return result(STATUS_SUPERSEDED, [`superseded by ${supersededBy ?? "a newer entry"}`]);
  }

  // Rule 5: anchored outside the log, and every check that ran passed.
  if (proofStatus === STATUS_EXTERNALLY_ANCHORED) {
    if (inclusionProof.result === "pass" && treeHeadSignature.result === "pass" && externalTimestamp.result === "pass") {
      return result(STATUS_EXTERNALLY_ANCHORED, []);
    }
    return result(STATUS_VERIFICATION_FAILED, [
      "The log says the entry is externally anchored and the proof does not carry the inclusion path, tree head and timestamp that show it.",
    ]);
  }

  // Rule 6: the log holds the entry and has not anchored it yet.
  if (proofStatus === STATUS_ANCHOR_PENDING) return result(STATUS_ANCHOR_PENDING, []);

  return result(STATUS_UNABLE_TO_VERIFY, [`the log answered with a status this verifier does not expect: ${String(proof.status)}`]);
}
