import { describe, expect, it } from "vitest";
import { verify } from "../src/verify.js";
import { vector } from "./helpers.js";

/** The proof as the log answers before the batch: a receipt, no inclusion path and no tree head. */
function pendingInput() {
  const { input } = vector("valid-pohd-1");
  const proof = input.proof as any;
  proof.status = "Anchor pending";
  proof.receipt.status = "Anchor pending";
  proof.inclusion = null;
  proof.tree_head = null;
  return input;
}

describe("7. Anchor pending", () => {
  it("returns Anchor pending for an entry the log holds and has not anchored yet", () => {
    const input = pendingInput();
    const result = verify(input);
    expect(result.status).toBe("Anchor pending");
    expect(result.reasons).toEqual([]);
    expect(result.checks.receipt_signature.result).toBe("pass");
    expect(result.checks.fingerprint_matches.result).toBe("pass");
    for (const name of ["inclusion_proof", "tree_head_signature", "external_timestamp", "opentimestamps"] as const) {
      expect(result.checks[name].result, name).toBe("skipped");
    }

    // The anchoring window: after 48 hours without a tree head the detail says so. The status stays.
    const received = Date.parse((input.proof as any).entry.received_at);
    const late = verify({ ...input, now: new Date(received + 49 * 3600 * 1000).toISOString() });
    expect(late.status).toBe("Anchor pending");
    expect(late.checks.external_timestamp.detail).toContain("more than 48 hours");
    expect(result.checks.external_timestamp.detail).not.toContain("more than 48 hours");

    // A pending entry with a forged receipt fails.
    const forged = pendingInput();
    (forged.proof as any).receipt.received_at = "2026-01-01T00:00:00.000Z";
    const failed = verify(forged);
    expect(failed.status).toBe("Verification failed");
    expect(failed.checks.receipt_signature.result).toBe("fail");
    expect(failed.reasons).toHaveLength(1);
  });
});
