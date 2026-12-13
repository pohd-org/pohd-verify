// Fetches one real "Externally anchored" entry from the PoHD log with its proof and
// the key lists, runs the built verifier on it and writes test/vectors/live-pohd-1.json.
// Run `npm run build` first. This script is the only file here that uses the network.
import { writeFileSync } from "node:fs";
import { verify } from "../dist/index.js";

const LOG = "https://log.pohd.org";
const get = async (path) => {
  const response = await fetch(`${LOG}${path}`);
  if (!response.ok) throw new Error(`${path} answered ${response.status}`);
  return response.json();
};

const fetchedAt = new Date().toISOString();
const explorer = await get(`/v1/explorer?status=${encodeURIComponent("Externally anchored")}&limit=1`);
const row = explorer.entries.find((entry) => entry.profile === "pohd-1" && entry.implementer_name !== null);
if (!row) throw new Error("the explorer lists no public pohd-1 entry that is externally anchored");

const input = {
  publicCopy: null,
  fingerprint: row.fingerprint,
  privateRecord: null,
  proof: await get(`/v1/proof/${row.fingerprint}`),
  logKeys: await get("/v1/log-keys"),
  implementerKeys: await get("/v1/keys"),
  vendorSignature: null,
  now: fetchedAt,
};
const expected = verify(input);
if (expected.status !== "Externally anchored") throw new Error(`expected Externally anchored, got ${expected.status}: ${expected.reasons.join("; ")}`);

const vector = {
  description:
    "A real entry of the live PoHD log at log.pohd.org, fetched with its proof and the key lists. No public copy is stored, so the public copy checks are skipped and the log's own material is checked.",
  source: {
    log: LOG,
    fetched_at: fetchedAt,
    fetched_with: "scripts/fetch-live-vector.mjs",
    requests: ["/v1/explorer", `/v1/proof/${row.fingerprint}`, "/v1/log-keys", "/v1/keys"],
    explorer_row: row,
  },
  input,
  expected,
};
writeFileSync(new URL("../test/vectors/live-pohd-1.json", import.meta.url), `${JSON.stringify(vector, null, 2)}\n`);
console.log(JSON.stringify({ fingerprint: row.fingerprint, status: expected.status, checks: expected.checks }, null, 2));
