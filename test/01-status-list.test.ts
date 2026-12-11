import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { POHD_STATUSES } from "../src/status.js";

describe("1. The six status words equal the PohdStatus enum of pohd-log", () => {
  it("has the same six strings in the same order, byte for byte", () => {
    const yaml = readFileSync(new URL("./fixtures/pohd-log-openapi.yaml", import.meta.url), "utf8");
    expect(yaml.split("\n")[0]).toMatch(/^# Copied from pohd-org\/pohd-log openapi\/pohd-log\.yaml at commit [0-9a-f]{40}\.$/);

    // The enum block of components.schemas.PohdStatus, read as text.
    const block = /\n {4}PohdStatus:\n(?: {6}.*\n)*? {6}enum:\n((?: {8}- .*\n)+)/.exec(yaml);
    expect(block).not.toBeNull();
    const fromLog = block![1]!.split("\n").filter(Boolean).map((line) => line.replace(/^ {8}- /, ""));

    expect(fromLog).toEqual([
      "Recorded",
      "Anchor pending",
      "Externally anchored",
      "Verification failed",
      "Unable to verify",
      "Superseded",
    ]);
    expect(POHD_STATUSES).toHaveLength(6);
    expect([...POHD_STATUSES]).toEqual(fromLog);
    expect(Buffer.from(POHD_STATUSES.join("\n"), "utf8").equals(Buffer.from(fromLog.join("\n"), "utf8"))).toBe(true);
  });
});
