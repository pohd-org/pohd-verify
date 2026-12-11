import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { legacyFingerprint, legacySerialize, stableStringify, stripLegacyPrefix } from "../src/profiles/humanagent-legacy-1.js";
import { vector } from "./helpers.js";

const sha = (text: string) => createHash("sha256").update(text).digest("hex");

describe("5. Profile humanagent-legacy-1", () => {
  it("serializes and fingerprints a record exactly as HumanAgent's audit.ts does", () => {
    // The full record form: six fields, keys sorted at every level, no whitespace.
    const record = {
      operator_id: "op-1",
      completed_at: "2026-06-27T14:02:11.000Z",
      response: { summary: "Paid", decision: "overturned", nested: { b: 2, a: [3, { y: 1, x: null }] } },
      file_urls: null,
      intake_data: { claim: "C-1", amount: 100.5 },
      checkpoint_type_slug: "claims-review",
    };
    const expected =
      '{"checkpoint_type_slug":"claims-review","completed_at":"2026-06-27T14:02:11.000Z","file_urls":null,' +
      '"intake_data":{"amount":100.5,"claim":"C-1"},"operator_id":"op-1",' +
      '"response":{"decision":"overturned","nested":{"a":[3,{"x":null,"y":1}],"b":2},"summary":"Paid"}}';
    expect(legacySerialize(record)).toBe(expected);
    expect(legacyFingerprint(record)).toBe(sha(expected));

    // Missing values are written as null, an empty slug too, and extra fields are not hashed.
    expect(legacySerialize({ completed_at: "t", operator_id: "o", checkpoint_type_slug: "", note: "ignored" })).toBe(
      '{"checkpoint_type_slug":null,"completed_at":"t","file_urls":null,"intake_data":null,"operator_id":"o","response":null}',
    );
    expect(stableStringify({ b: undefined, a: [undefined, 1] })).toBe('{"a":[null,1],"b":null}');

    // The first form: four fields in a fixed order, the result as it is written.
    const first = { timestamp: "2025-11-02T09:00:00.000Z", result: { z: 1, a: 2 }, reviewer_id: "r-1", checkpoint_id: "c-1" };
    const firstExpected = '{"checkpoint_id":"c-1","reviewer_id":"r-1","result":{"z":1,"a":2},"timestamp":"2025-11-02T09:00:00.000Z"}';
    expect(legacySerialize(first)).toBe(firstExpected);
    expect(legacyFingerprint(first)).toBe(sha(firstExpected));

    // HumanAgent stores the fingerprint with a prefix. The log holds the 64 hex characters.
    expect(stripLegacyPrefix(`sha256:${sha(expected)}`)).toBe(sha(expected));
    expect(() => legacySerialize("not an object")).toThrow();

    // The vector's record gives the fingerprint the log holds.
    const { input } = vector("legacy-humanagent-1");
    expect(legacyFingerprint(input.privateRecord)).toBe(input.fingerprint);
    expect(legacyFingerprint({ ...(input.privateRecord as object), operator_id: "someone-else" })).not.toBe(input.fingerprint);
  });
});
