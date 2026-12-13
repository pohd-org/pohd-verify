import { readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { verify } from "../src/verify.js";
import { LIVE_VECTOR_NAME, vector, VECTOR_NAMES } from "./helpers.js";

describe("6. The three generated test vectors", () => {
  it("gives the expected output for each vector, deep equal", () => {
    expect(readdirSync(new URL("./vectors", import.meta.url)).sort()).toEqual([...VECTOR_NAMES, LIVE_VECTOR_NAME].map((name) => `${name}.json`).sort());
    for (const name of VECTOR_NAMES) {
      const { input, expected, source } = vector(name);
      expect(source.pohd_log_commit).toMatch(/^[0-9a-f]{40}$/);
      const before = JSON.stringify(input);
      expect(verify(input), name).toEqual(expected);
      // Pure: the input is untouched and a second run gives the same output.
      expect(JSON.stringify(input)).toBe(before);
      expect(verify(input)).toEqual(expected);
    }

    // 1. Valid pohd-1: externally anchored, every check pass or skipped with a reason.
    const valid = vector("valid-pohd-1").expected;
    expect(valid.status).toBe("Externally anchored");
    expect(valid.profile).toBe("pohd-1");
    expect(valid.reasons).toEqual([]);
    for (const check of Object.values(valid.checks)) {
      expect(["pass", "skipped"]).toContain(check.result);
      expect(check.detail.length).toBeGreaterThan(10);
    }
    expect(Object.keys(valid.checks)).toEqual([
      "public_copy_valid", "fingerprint_matches", "record_commitment_matches", "vendor_signature", "receipt_signature",
      "inclusion_proof", "tree_head_signature", "external_timestamp", "opentimestamps",
    ]);
    expect(valid.checks.vendor_signature.result).toBe("pass");
    expect(valid.checks.external_timestamp.detail).toContain("out of scope");

    // 2. Tampered: one character of decision.summary differs.
    const tampered = vector("tampered-pohd-1");
    const a = (vector("valid-pohd-1").input.publicCopy as any).decision.summary as string;
    const b = (tampered.input.publicCopy as any).decision.summary as string;
    expect(a.length).toBe(b.length);
    expect([...a].filter((char, i) => char !== b[i])).toHaveLength(1);
    expect(tampered.expected.status).toBe("Verification failed");
    expect(tampered.expected.checks.fingerprint_matches.result).toBe("fail");
    expect(tampered.expected.reasons).toHaveLength(1);

    // 3. Legacy: no public copy, the record is checked through the private record.
    const legacy = vector("legacy-humanagent-1");
    expect(legacy.input.publicCopy).toBeNull();
    expect(legacy.expected.status).toBe("Externally anchored");
    expect(legacy.expected.profile).toBe("humanagent-legacy-1");
    expect(legacy.expected.checks.public_copy_valid.result).toBe("skipped");
    expect(legacy.expected.checks.record_commitment_matches.result).toBe("pass");
  });
});
