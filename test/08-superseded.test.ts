import { describe, expect, it } from "vitest";
import { verify } from "../src/verify.js";
import { vector } from "./helpers.js";

const NEWER = "b".repeat(64);

describe("8. Superseded", () => {
  it("returns Superseded with superseded_by in the reasons", () => {
    const { input } = vector("valid-pohd-1");
    const proof = input.proof as any;
    proof.status = "Superseded";
    proof.receipt.status = "Superseded";
    proof.superseded_by = NEWER;

    const result = verify(input);
    expect(result.status).toBe("Superseded");
    expect(result.reasons).toEqual([`superseded by ${NEWER}`]);
    // The older entry stays in the tree, so its checks still pass.
    expect(result.checks.inclusion_proof.result).toBe("pass");
    expect(result.checks.tree_head_signature.result).toBe("pass");

    // A failed check comes before Superseded.
    const tampered = vector("tampered-pohd-1").input;
    (tampered.proof as any).superseded_by = NEWER;
    expect(verify(tampered).status).toBe("Verification failed");
  });
});
