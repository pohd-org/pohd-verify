import { describe, expect, it } from "vitest";
import { FREE_TEXT_WARNING, validatePublicCopy } from "../src/profiles/pohd-1.js";
import { verify } from "../src/verify.js";
import { vector } from "./helpers.js";

describe("11. The pohd-1 content rule", () => {
  it("warns when a summary looks like free text, and a warning never makes the public copy invalid", () => {
    const { input } = vector("valid-pohd-1");
    const copy = input.publicCopy as any;
    const withSummary = (field: "decision" | "proposed", summary: string) => ({ ...copy, [field]: { ...copy[field], summary } });
    const warning = (field: string) => ({ severity: "warning", text: "Looks like free text, pohd-1 expects a fixed label.", field });
    expect(FREE_TEXT_WARNING).toBe("Looks like free text, pohd-1 expects a fixed label.");

    // Fixed labels: no problem at all.
    expect(validatePublicCopy(copy)).toEqual([]);
    for (const label of ["Claim paid", "Approved with conditions", "Refund of 12500 EUR approved", "x".repeat(80)]) {
      expect(validatePublicCopy(withSummary("decision", label)), label).toEqual([]);
      expect(validatePublicCopy(withSummary("proposed", label)), label).toEqual([]);
    }

    // Each trigger, on each of the two fields.
    const freeText = [
      "x".repeat(81),
      "Paid, the customer wrote from jane.doe@example.com",
      "See https://example.com/case for the full reasoning",
      "See www.example.com for the full reasoning",
      "Claim 20261211 paid",
    ];
    for (const text of freeText) {
      expect(validatePublicCopy(withSummary("decision", text)), text).toEqual([warning("decision.summary")]);
      expect(validatePublicCopy(withSummary("proposed", text)), text).toEqual([warning("proposed.summary")]);
    }
    // Five digits in a row are fine, six are a warning. Other fields are not checked.
    expect(validatePublicCopy(withSummary("decision", "Limit 12345 applied"))).toEqual([]);
    expect(validatePublicCopy(withSummary("decision", "Limit 123456 applied"))).toHaveLength(1);
    expect(validatePublicCopy({ ...copy, escalation: "x".repeat(200) })).toEqual([]);

    // Errors carry the severity "error" and come before warnings.
    expect(validatePublicCopy({ ...withSummary("decision", "x".repeat(81)), escalation: 7 })).toEqual([
      { severity: "error", text: "bad type: escalation must be a string" },
      warning("decision.summary"),
    ]);

    // A warning is not an error: public_copy_valid still passes and says so in its detail.
    const long = withSummary("decision", "x".repeat(81));
    const local = verify({ ...input, publicCopy: long, fingerprint: null, privateRecord: null, vendorSignature: null, proof: null, localCheck: true });
    expect(local.status).toBe("Recorded");
    expect(local.checks.public_copy_valid.result).toBe("pass");
    expect(local.checks.public_copy_valid.detail).toContain("Warning for decision.summary: Looks like free text, pohd-1 expects a fixed label.");
    expect(local.reasons).toEqual([]);
    // Without a warning the detail is unchanged.
    expect(verify(input).checks.public_copy_valid.detail).toBe("The public copy has every pohd-1 key, no other key, and every value is well formed.");
  });
});
