import { readFileSync } from "node:fs";
import type { VerifyInput, VerifyResult } from "../src/verify.js";

export interface Vector {
  description: string;
  source: { pohd_log_commit: string; generated_with: string } & Record<string, unknown>;
  input: VerifyInput;
  expected: VerifyResult;
}

export const VECTOR_NAMES = ["valid-pohd-1", "tampered-pohd-1", "legacy-humanagent-1"] as const;

/** The vector fetched from the live log at log.pohd.org. It has no pohd-log commit, it names the fetch time. */
export const LIVE_VECTOR_NAME = "live-pohd-1";

/** A fresh copy of a vector, safe to change in a test. */
export function vector(name: (typeof VECTOR_NAMES)[number] | typeof LIVE_VECTOR_NAME): Vector {
  return JSON.parse(readFileSync(new URL(`./vectors/${name}.json`, import.meta.url), "utf8")) as Vector;
}

export const hex = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, "hex"));
