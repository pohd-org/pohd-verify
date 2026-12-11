import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { beforeAll, describe, expect, it } from "vitest";
import { verify } from "../src/verify.js";
import { vector } from "./helpers.js";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const bundle = path.join(root, "dist/pohd-verify.browser.js");

describe("10. Signatures, the command line and the browser bundle", () => {
  beforeAll(() => {
    execFileSync("npm", ["run", "build"], { cwd: root, stdio: "pipe" });
  }, 120_000);

  it("fails each forged signature, and the CLI and the browser bundle give the library's answer", () => {
    // One changed value per check: each fails alone.
    const forge = (change: (input: any) => void) => {
      const { input } = vector("valid-pohd-1");
      change(input);
      const result = verify(input);
      expect(result.status).toBe("Verification failed");
      return Object.entries(result.checks).filter(([, check]) => check.result === "fail").map(([name]) => name);
    };
    expect(forge((i) => (i.vendorSignature.signature = Buffer.alloc(64, 1).toString("base64")))).toEqual(["vendor_signature"]);
    expect(forge((i) => (i.proof.receipt.receipt_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV"))).toEqual(["receipt_signature"]);
    expect(forge((i) => (i.proof.tree_head.issued_at = "2026-12-10T00:00:00.000Z"))).toEqual(["tree_head_signature"]);
    expect(forge((i) => (i.proof.entry.sealed_at = "2026-12-01T00:00:00.000Z"))).toEqual(["inclusion_proof"]);
    expect(forge((i) => (i.proof.inclusion.path[0] = "0".repeat(64)))).toEqual(["inclusion_proof"]);
    expect(forge((i) => (i.proof.tree_head.root_hash = "0".repeat(64)))).toEqual(["inclusion_proof", "tree_head_signature", "external_timestamp"]);
    expect(forge((i) => (i.logKeys.keys = []))).toEqual(["receipt_signature", "tree_head_signature"]);
    expect(forge((i) => (i.proof.tree_head.tsa = { primary_token_base64: null, secondary_token_base64: null }))).toEqual(["external_timestamp"]);
    expect(forge((i) => (i.privateRecord.claim_reference = "CLM-0"))).toEqual(["record_commitment_matches"]);
    // The timestamp must come after the seal: an entry sealed after the token fails, with a matching leaf or not.
    expect(forge((i) => (i.proof.entry.sealed_at = "2027-06-01T00:00:00.000Z"))).toEqual(["inclusion_proof", "external_timestamp"]);

    // The command line: same result, exit code 0 for anchored, 1 for failed.
    const dir = mkdtempSync(path.join(tmpdir(), "pohd-verify-cli-"));
    const file = (name: string, value: unknown) => {
      const target = path.join(dir, name);
      writeFileSync(target, JSON.stringify(value));
      return target;
    };
    const cli = (name: "valid-pohd-1" | "tampered-pohd-1") => {
      const { input } = vector(name);
      return spawnSync(
        process.execPath,
        [
          path.join(root, "bin/pohd-verify"),
          file("public-copy.json", input.publicCopy), file("proof.json", input.proof), file("log-keys.json", input.logKeys),
          "--private", file("record.json", input.privateRecord),
          "--implementer-keys", file("keys.json", input.implementerKeys),
          "--vendor-signature", file("signature.json", input.vendorSignature),
          "--fingerprint", input.fingerprint!, "--now", input.now,
        ],
        { encoding: "utf8" },
      );
    };
    const ok = cli("valid-pohd-1");
    expect(ok.status).toBe(0);
    expect(JSON.parse(ok.stdout)).toEqual(vector("valid-pohd-1").expected);
    const bad = cli("tampered-pohd-1");
    expect(bad.status).toBe(1);
    expect(JSON.parse(bad.stdout)).toEqual(vector("tampered-pohd-1").expected);
    expect(spawnSync(process.execPath, [path.join(root, "bin/pohd-verify")], { encoding: "utf8" }).status).toBe(1);

    // The browser bundle: one file, a global PohdVerify, and nothing to reach a network with.
    expect(existsSync(bundle)).toBe(true);
    const code = readFileSync(bundle, "utf8");
    for (const word of ["fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "require(", "import("]) {
      expect(code.includes(word), word).toBe(false);
    }
    const sandbox: Record<string, unknown> = { TextEncoder };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(`${code}\nglobalThis.PohdVerify = PohdVerify;`, sandbox);
    const inBrowser = (sandbox.PohdVerify as { verify: typeof verify }).verify;
    for (const name of ["valid-pohd-1", "tampered-pohd-1", "legacy-humanagent-1"] as const) {
      expect(JSON.parse(JSON.stringify(inBrowser(vector(name).input))), name).toEqual(vector(name).expected);
    }
  });
});
