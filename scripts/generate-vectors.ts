/**
 * Regenerates test/vectors from a real local run of the PoHD log.
 *
 * It needs a checkout of pohd-org/pohd-log with its packages installed, a
 * Postgres database it may wipe, and openssl on the PATH. Run from this
 * repository's root, with the tsx of the pohd-log checkout:
 *
 *   POHD_LOG_DIR=../pohd-log DATABASE_URL_TEST=postgres://... ../pohd-log/node_modules/.bin/tsx scripts/generate-vectors.ts
 *
 * Every receipt, tree head, signature and inclusion path in the vectors is
 * what the log really answered. Only the outside world is replaced: the two
 * RFC 3161 authorities are a local openssl timestamp authority with a
 * throwaway certificate, and the OpenTimestamps calendars are offline.
 *
 * The expected output of each vector is written by the verifier itself and
 * then pinned. Review the diff before committing a regeneration.
 */
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { fingerprint, recordCommitment } from "../src/profiles/pohd-1.js";
import { legacyFingerprint } from "../src/profiles/humanagent-legacy-1.js";
import { entrySigningString } from "../src/signatures.js";
import { verify, type VerifyInput } from "../src/verify.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const logDir = path.resolve(process.env.POHD_LOG_DIR ?? path.join(here, "../../pohd-log"));
const databaseUrl = process.env.DATABASE_URL_TEST;
if (!databaseUrl) throw new Error("Set DATABASE_URL_TEST to a Postgres database this script may wipe.");

const fromLog = (file: string) => import(pathToFileURL(path.join(logDir, file)).href);
const { buildApp } = await fromLog("src/server.ts");
const { runMigrations } = await fromLog("src/db/migrate.ts");
const { requestTimestamp } = await fromLog("src/tsa.ts");
const { createOtsClient } = await fromLog("src/ots.ts");
const pg = (await fromLog("node_modules/pg/lib/index.js")).default;
const logCommit = execFileSync("git", ["-C", logDir, "rev-parse", "HEAD"]).toString().trim();

// A local RFC 3161 authority with a throwaway certificate.
const work = mkdtempSync(path.join(tmpdir(), "pohd-verify-tsa-"));
const openssl = (args: string[]) => execFileSync("openssl", args, { cwd: work, stdio: ["ignore", "pipe", "pipe"] });
writeFileSync(
  path.join(work, "tsa.cnf"),
  [
    "[req]", "distinguished_name = dn", "[dn]",
    "[ca_ext]", "basicConstraints = critical, CA:true", "keyUsage = critical, keyCertSign",
    "[tsa_ext]", "basicConstraints = critical, CA:false", "keyUsage = critical, digitalSignature",
    "extendedKeyUsage = critical, timeStamping",
    "[tsa]", "default_tsa = tsa_config",
    "[tsa_config]", "dir = .", "serial = $dir/serial", "crypto_device = builtin",
    "signer_cert = $dir/tsa.crt", "certs = $dir/ca.crt", "signer_key = $dir/tsa.key",
    "signer_digest = sha256", "default_policy = 1.2.3.4.1", "digests = sha256",
    "accuracy = secs:1", "ordering = no", "tsa_name = yes", "ess_cert_id_chain = no", "ess_cert_id_alg = sha256", "",
  ].join("\n"),
);
writeFileSync(path.join(work, "serial"), "01\n");
openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "3650",
  "-subj", "/CN=PoHD verify test vector CA", "-config", "tsa.cnf", "-extensions", "ca_ext"]);
openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.csr",
  "-subj", "/CN=PoHD verify test vector TSA", "-config", "tsa.cnf"]);
openssl(["x509", "-req", "-in", "tsa.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "tsa.crt",
  "-days", "3650", "-extfile", "tsa.cnf", "-extensions", "tsa_ext"]);
const mockedTsaFetch = async (_url: string, init: { body: Uint8Array }) => {
  writeFileSync(path.join(work, "request.tsq"), init.body);
  openssl(["ts", "-reply", "-config", "tsa.cnf", "-section", "tsa_config", "-queryfile", "request.tsq", "-out", "reply.tsr"]);
  const reply = readFileSync(path.join(work, "reply.tsr"));
  return { ok: true, status: 200, arrayBuffer: async () => new Uint8Array(reply).buffer };
};

// The implementer: an invented one, registered through the admin route. Every record below is made up.
const VENDOR_KEY_ID = "example-0001";
const vendor = generateKeyPairSync("ed25519");
const vendorPublicKey = Buffer.from(vendor.publicKey.export({ type: "spki", format: "pem" }) as string, "utf8").toString("base64");
const vendorSign = (profile: string, fp: string) =>
  sign(null, Buffer.from(entrySigningString(profile, fp), "utf8"), vendor.privateKey).toString("base64");

const admin = new pg.Client({ connectionString: databaseUrl });
await admin.connect();
await admin.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public;");
await admin.end();
await runMigrations(databaseUrl);

const { app, ctx } = await buildApp({
  config: { databaseUrl, adminToken: "vector-admin-token", publicBaseUrl: "https://log.pohd.org", batchIntervalSeconds: 600, batchMaxEntries: 1000, port: 0 },
  logger: false,
  // The seeded implementer key is not part of the vectors. Its URL is never reached, so it stays pending.
  keyFetch: async () => ({ status: 404, headers: { get: () => null }, text: async () => "not found" }),
  requestTimestamp: (authority: string, digest: Buffer) => requestTimestamp(authority, digest, { fetchImpl: mockedTsaFetch }),
  ots: createOtsClient({ fetchImpl: async () => { throw new Error("offline"); } }),
});
await app.ready();
await app.inject({
  method: "POST", url: "/v1/admin/keys",
  headers: { "content-type": "application/json", authorization: "Bearer vector-admin-token" },
  payload: JSON.stringify({
    key_id: VENDOR_KEY_ID, implementer_name: "Example Implementer", website: "https://example.org",
    public_key: vendorPublicKey, profiles: ["pohd-1", "humanagent-legacy-1"], public_default: true,
  }),
}).then((response: { statusCode: number; body: string }) => {
  if (response.statusCode !== 200) throw new Error(`register key: ${response.statusCode} ${response.body}`);
});

const call = async (method: "GET" | "POST", url: string, body?: unknown) => {
  const response = await app.inject({
    method, url,
    ...(body !== undefined ? { headers: { "content-type": "application/json" }, payload: JSON.stringify(body) } : {}),
  });
  if (response.statusCode >= 300) throw new Error(`${method} ${url}: ${response.statusCode} ${response.body}`);
  return response.json();
};

const started = Date.now();
const at = (secondsBefore: number) => new Date(started - secondsBefore * 1000).toISOString();

// Vector 1: a pohd-1 record.
const privateRecord = {
  claim_reference: "EXAMPLE-CLAIM-0001",
  line_of_business: "Homeowners",
  proposed: { action: "Deny", amount: 0, basis: "Water damage excluded as gradual seepage" },
  reviewer: { initials: "AB", licence: "Licensed adjuster" },
  decision: { action: "Pay", amount: 11650, note: "Sudden pipe burst confirmed by the plumber's report." },
};
const publicCopy = {
  profile: "pohd-1",
  proposed: { summary: "Deny the claim", system: "Example triage model", version: "4.2.0" },
  escalation: "A denial above the automatic limit needs a licensed adjuster.",
  reviewer: { initials: "AB", role: "Senior adjuster" },
  decision: { type: "changed", summary: "Claim paid after the plumber's report showed a sudden pipe burst." },
  times: { escalated: at(3600), decided: at(900), recorded: at(600) },
  record_commitment: recordCommitment(privateRecord),
};
const pohdFingerprint = fingerprint(publicCopy);

// Vector 3: a humanagent-legacy-1 record, the full record form.
const legacyRecord = {
  checkpoint_type_slug: "invoice-approval",
  intake_data: { supplier: "Example Supplies Ltd", amount: 48200, currency: "EUR", flagged: ["new bank account"] },
  file_urls: ["https://files.example.org/invoice-0001.pdf"],
  response: { decision: "rejected", summary: "Bank details did not match the supplier file.", steps: [true, true, false] },
  completed_at: at(1200),
  operator_id: "00000000-0000-4000-8000-000000000001",
};
const legacyFp = legacyFingerprint(legacyRecord);

const filler = (n: number) => {
  const fp = fingerprint({ filler: n });
  return {
    profile: "pohd-1", fingerprint: fp, record_commitment: recordCommitment(`filler ${n}`), key_id: VENDOR_KEY_ID,
    signature: vendorSign("pohd-1", fp), sealed_at: at(2000 + n), decision_type: "upheld", industry: "other",
  };
};
const pohdSignature = vendorSign("pohd-1", pohdFingerprint);
await call("POST", "/v1/entries", filler(1));
await call("POST", "/v1/entries", {
  profile: "pohd-1", fingerprint: pohdFingerprint, record_commitment: publicCopy.record_commitment, key_id: VENDOR_KEY_ID,
  signature: pohdSignature, sealed_at: publicCopy.times.recorded, decision_type: "changed", industry: "insurance",
});
await call("POST", "/v1/entries", filler(2));
await call("POST", "/v1/entries", {
  profile: "humanagent-legacy-1", fingerprint: legacyFp, key_id: VENDOR_KEY_ID,
  signature: vendorSign("humanagent-legacy-1", legacyFp), sealed_at: legacyRecord.completed_at,
  decision_type: "rejected", industry: "procurement",
});
await call("POST", "/v1/entries", filler(3));

// One batch: tree head, two timestamp tokens.
await ctx.worker.runBatch();

const logKeys = await call("GET", "/v1/log-keys");
const implementerKeys = await call("GET", "/v1/keys");
const pohdProof = await call("GET", `/v1/proof/${pohdFingerprint}`);
const legacyProof = await call("GET", `/v1/proof/${legacyFp}`);
await app.close();
rmSync(work, { recursive: true, force: true });

const now = new Date(Date.now() + 60_000).toISOString();
const source = { pohd_log_commit: logCommit, generated_with: "scripts/generate-vectors.ts" };
const write = (file: string, description: string, input: VerifyInput) => {
  const expected = verify(input);
  writeFileSync(
    path.join(here, "../test/vectors", file),
    `${JSON.stringify({ description, source, input, expected }, null, 2)}\n`,
  );
  console.log(`${file}: ${expected.status}, ${expected.reasons.length} reasons`);
};

const validInput: VerifyInput = {
  publicCopy, fingerprint: pohdFingerprint, privateRecord, proof: pohdProof, logKeys, implementerKeys,
  vendorSignature: { key_id: VENDOR_KEY_ID, signature: pohdSignature }, now,
};
write("valid-pohd-1.json", "A valid pohd-1 public copy with its private record, vendor signature and the log proof after one batch.", validInput);

const tampered = structuredClone(publicCopy);
tampered.decision.summary = tampered.decision.summary.replace("paid", "pais");
write("tampered-pohd-1.json", "The valid vector with one character of publicCopy.decision.summary changed.", { ...validInput, publicCopy: tampered });

write("legacy-humanagent-1.json", "A humanagent-legacy-1 private record and its fingerprint with the log proof. A legacy record has no public copy.", {
  publicCopy: null, fingerprint: legacyFp, privateRecord: legacyRecord, proof: legacyProof, logKeys, implementerKeys,
  vendorSignature: null, now,
});
console.log(`pohd-log commit ${logCommit}`);
