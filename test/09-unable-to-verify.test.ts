import { describe, expect, it } from "vitest";
import { verify } from "../src/verify.js";
import { vector } from "./helpers.js";

describe("9. Unable to verify", () => {
  it("returns Unable to verify with a null proof, and Recorded only for a local check", () => {
    const { input } = vector("valid-pohd-1");

    // The log could not be reached.
    const unreachable = verify({ ...input, proof: null });
    expect(unreachable.status).toBe("Unable to verify");
    expect(unreachable.reasons).toEqual(["log unreachable"]);
    expect(unreachable.profile).toBe("pohd-1");
    expect(unreachable.checks.public_copy_valid.result).toBe("pass");
    for (const name of ["receipt_signature", "inclusion_proof", "tree_head_signature", "external_timestamp"] as const) {
      expect(unreachable.checks[name].result, name).toBe("skipped");
    }

    // The log does not hold the fingerprint: its own answer and reason are returned.
    const unknown = verify({ ...input, proof: { status: "Unable to verify", reason: "not_found" } });
    expect(unknown.status).toBe("Unable to verify");
    expect(unknown.reasons).toEqual(["not_found"]);

    // A fingerprint alone, with no log: still unable to verify.
    const bare = verify({ publicCopy: null, fingerprint: input.fingerprint, proof: null, logKeys: null, now: input.now });
    expect(bare.status).toBe("Unable to verify");
    expect(bare.profile).toBe("unknown");

    // The local check: a sealed record the issuer has decided not to submit reads Recorded.
    const local = verify({ ...input, proof: null, localCheck: true });
    expect(local.status).toBe("Recorded");
    expect(local.reasons).toEqual([]);
    expect(local.checks.vendor_signature.result).toBe("pass");
    const localTampered = verify({ ...vector("tampered-pohd-1").input, proof: null, localCheck: true });
    expect(localTampered.status).toBe("Verification failed");

    // Broken input never throws.
    for (const proof of [[], "text", 7, {}, { status: "Externally anchored" }, { status: "Externally anchored", entry: {}, receipt: {}, inclusion: {}, tree_head: {} }]) {
      const result = verify({ ...input, proof });
      expect(["Verification failed", "Unable to verify"], JSON.stringify(proof)).toContain(result.status);
    }
  });
});
