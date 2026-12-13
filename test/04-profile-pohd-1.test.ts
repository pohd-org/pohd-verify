import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { canonicalize, fingerprint, recordCommitment, validatePublicCopy as problemsOf } from "../src/profiles/pohd-1.js";
import { vector } from "./helpers.js";

/** The text of each error, the form this test compares. Test 11 covers warnings. */
const validatePublicCopy = (publicCopy: unknown): string[] =>
  problemsOf(publicCopy).filter((problem) => problem.severity === "error").map((problem) => problem.text);

describe("4. Profile pohd-1", () => {
  it("validates the public copy, rejects the initials \"s.d.\" and fingerprints the canonical bytes", () => {
    const copy = vector("valid-pohd-1").input.publicCopy as any;
    expect(problemsOf(copy)).toEqual([]);

    // Canonical bytes: keys sorted, no whitespace, UTF-8. The fingerprint is their SHA-256.
    const text = Buffer.from(canonicalize(copy)).toString("utf8");
    expect(text.startsWith('{"decision":{"summary":')).toBe(true);
    expect(text).not.toMatch(/\n|": /);
    expect(Object.keys(JSON.parse(text))).toEqual(["decision", "escalation", "profile", "proposed", "record_commitment", "reviewer", "times"]);
    expect(fingerprint(copy)).toBe(createHash("sha256").update(text, "utf8").digest("hex"));
    expect(fingerprint(copy)).toBe(vector("valid-pohd-1").input.fingerprint);
    // The order the keys are written in does not change the fingerprint.
    expect(fingerprint(Object.fromEntries(Object.entries(copy).reverse()))).toBe(fingerprint(copy));

    // Bad initials.
    const withInitials = (initials: unknown) => validatePublicCopy({ ...copy, reviewer: { ...copy.reviewer, initials } });
    expect(withInitials("s.d.")).toEqual(["bad initials format: reviewer.initials must be two uppercase letters, no dots"]);
    for (const bad of ["sd", "S.D.", "S D", "SDX", "S", "S1"]) expect(withInitials(bad), bad).toHaveLength(1);
    expect(withInitials("ÉL")).toEqual([]);

    // Each kind of problem.
    const { escalation: _gone, ...missing } = copy;
    expect(validatePublicCopy(missing)).toEqual(["missing key: escalation"]);
    expect(validatePublicCopy({ ...copy, reviewer_name: "Example Name" })).toEqual(["extra key: reviewer_name"]);
    expect(validatePublicCopy({ ...copy, reviewer: { ...copy.reviewer, name: "Example Name" } })).toEqual(["extra key: reviewer.name"]);
    expect(validatePublicCopy({ ...copy, escalation: 7 })).toEqual(["bad type: escalation must be a string"]);
    expect(validatePublicCopy({ ...copy, proposed: "Deny" })).toEqual(["bad type: proposed must be an object"]);
    expect(validatePublicCopy({ ...copy, decision: { ...copy.decision, type: "approved" } })).toEqual([
      "bad enum: decision.type must be one of upheld, changed, escalated, rejected",
    ]);
    expect(validatePublicCopy({ ...copy, profile: "pohd-2" })).toEqual(['bad enum: profile must be "pohd-1"']);
    for (const bad of ["2026-12-10T10:00:00Z", "2026-12-10T10:00:00.000+01:00", "2026-12-10 10:00:00.000Z", "2026-13-10T10:00:00.000Z"]) {
      expect(validatePublicCopy({ ...copy, times: { ...copy.times, decided: bad } }), bad).toEqual([
        "bad time format: times.decided must be ISO 8601 UTC with milliseconds and Z",
      ]);
    }
    expect(validatePublicCopy({ ...copy, record_commitment: "ABC" })).toEqual([
      "bad type: record_commitment must be 64 lowercase hex characters",
    ]);
    expect(validatePublicCopy(null)).toHaveLength(1);
    expect(validatePublicCopy([])).toHaveLength(1);

    // The record commitment: a string is hashed as it is, anything else through JCS.
    expect(recordCommitment("exact bytes")).toBe(createHash("sha256").update("exact bytes", "utf8").digest("hex"));
    expect(recordCommitment({ b: 1, a: 2 })).toBe(createHash("sha256").update('{"a":2,"b":1}', "utf8").digest("hex"));
    expect(recordCommitment(vector("valid-pohd-1").input.privateRecord)).toBe(copy.record_commitment);
  });
});
