import { describe, expect, it } from "vitest";
import { readTimestampToken } from "../src/rfc3161.js";
import { verify } from "../src/verify.js";
import { LIVE_VECTOR_NAME, vector } from "./helpers.js";

describe("12. The live vector", () => {
  it("reads a real entry of log.pohd.org as Externally anchored, offline from the stored files", () => {
    const { input, expected, source } = vector(LIVE_VECTOR_NAME);
    const proof = input.proof as any;

    // Where and when it was fetched.
    expect(source.log).toBe("https://log.pohd.org");
    expect(source.fetched_at).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    expect(input.now).toBe(source.fetched_at);
    expect((source.explorer_row as any).fingerprint).toBe(input.fingerprint);
    expect((source.explorer_row as any).status).toBe("Externally anchored");

    // The stored answer of the verifier, deep equal, twice.
    const result = verify(input);
    expect(result).toEqual(expected);
    expect(verify(input)).toEqual(expected);
    expect(result.status).toBe("Externally anchored");
    expect(result.profile).toBe("pohd-1");
    expect(result.reasons).toEqual([]);

    // The log-side checks pass.
    for (const name of ["fingerprint_matches", "receipt_signature", "inclusion_proof", "tree_head_signature", "external_timestamp"] as const) {
      expect(result.checks[name].result, name).toBe("pass");
    }
    // The public copy checks are skipped: the vector stores no public copy, no private record and no vendor signature.
    expect(input.publicCopy).toBeNull();
    for (const name of ["public_copy_valid", "record_commitment_matches", "vendor_signature"] as const) {
      expect(result.checks[name].result, name).toBe("skipped");
    }

    // The tokens are real: each one present stamps the root hash of the tree head.
    const tsa = proof.tree_head.tsa;
    expect([tsa.primary_authority, tsa.secondary_authority].join(" ")).toMatch(/digicert|freetsa/);
    const tokens = [tsa.primary_token_base64, tsa.secondary_token_base64].filter((token: unknown) => typeof token === "string");
    expect(tokens.length).toBeGreaterThan(0);
    for (const token of tokens) {
      const facts = readTimestampToken(Uint8Array.from(Buffer.from(token, "base64")));
      expect(Buffer.from(facts.messageImprint).toString("hex")).toBe(proof.tree_head.root_hash);
    }

    // The proof still holds the log to its word: a changed root hash fails.
    const forged = vector(LIVE_VECTOR_NAME).input as any;
    forged.proof.tree_head.root_hash = "0".repeat(64);
    expect(verify(forged).status).toBe("Verification failed");
  });
});
