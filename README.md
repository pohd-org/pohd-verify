# pohd-verify

The reference verifier of the Proof of Human Decision (PoHD) standard.

## Summary

pohd-verify is one pure function, `verify`. It takes a record and the proof the PoHD log gave for it, runs nine checks and answers with one of the six PoHD states and the result of each check.

pohd.org and every implementer run this same file, so a record reads the same everywhere. The library makes no network calls. The caller fetches the proof and the keys from the log and hands them in.

Maintained by the Human Decision Foundation. License: MIT.

## The six states

| State | Meaning |
| --- | --- |
| Recorded | The record is sealed by its issuer, and the issuer has decided not to submit it to the log, for example an audit route record kept private. |
| Anchor pending | The record is sealed and its issuer has queued it for the log. It shows from the moment of sealing, whether or not the log has answered yet, until the log has anchored it outside the log. |
| Externally anchored | The fingerprint is in a signed tree head that carries an outside timestamp, and every check that ran passed. |
| Verification failed | At least one check failed: the record, a signature or a proof does not hold. |
| Unable to verify | The log could not be reached, or the log does not hold this fingerprint. |
| Superseded | A newer entry replaces this one, and the log names it. |

The six words are the same strings in the same order as in pohd-log. A test compares them byte for byte.

## The checks

Each check answers pass, fail or skipped, with one sentence of detail.

| Check | What it means |
| --- | --- |
| `public_copy_valid` | The public copy has every key of its profile, no other key, and every value is well formed. |
| `fingerprint_matches` | The fingerprint recomputed from the public copy equals the fingerprint that was given and the one in the log proof. |
| `record_commitment_matches` | The private record, hashed under the profile, equals `record_commitment` in the public copy. Skipped when no private record is given. |
| `vendor_signature` | The implementer signed this fingerprint with its registered key. Skipped when no signature is given or the issuer is not public. |
| `receipt_signature` | The log signed the receipt for this fingerprint. |
| `inclusion_proof` | The leaf hash and the path reach the root hash of the tree head. |
| `tree_head_signature` | The log signed the tree head. |
| `external_timestamp` | At least one RFC 3161 token is present, readable, stamps the root hash of the tree head, and its time is after the entry was sealed and within 48 hours of the tree head. Validating the certificate chain of the timestamp authority is out of scope, and the detail says so. |
| `opentimestamps` | Present and complete, present and pending, or absent. Informational: it never changes the state. |

## How the state is chosen

The rules are applied in this order:

1. There is no proof, and the caller did not ask for a local check: "Unable to verify", with the reason "log unreachable".
2. The log answered "Unable to verify": that state, with the log's reason.
3. Any check failed: "Verification failed". `reasons` holds the detail of each failed check.
4. The proof names `superseded_by`: "Superseded", with it in `reasons`.
5. The log says "Externally anchored" and every check that ran passed: "Externally anchored".
6. The log says "Anchor pending": "Anchor pending".
7. Otherwise "Recorded". This is only reached when the caller passes a sealed record with no proof and sets `localCheck: true`. An issuer uses it for a record it has decided not to submit to the log, for example an audit route record kept private.

A sealed record that the issuer has queued for the log shows "Anchor pending" from the moment of sealing, whether or not the log has answered yet (the standard, Section 6.5). The issuer shows that state itself until it holds a proof, then shows the state `verify` returns.

A log that says "Externally anchored" with a tree head that carries no usable timestamp is a failed check, so the state is "Verification failed".

## Profiles

A profile says how a record becomes a fingerprint.

Profile pohd-1 is the canonical public copy: a JSON object with seven keys (profile, proposed, escalation, reviewer, decision, times, record_commitment). Its canonical bytes follow RFC 8785 (JCS), and the fingerprint is the SHA-256 of those bytes as 64 lowercase hex characters. The public copy carries the reviewer's initials and role, never a name, and ties to the private record through `record_commitment`.

Profile humanagent-legacy-1 covers records HumanAgent sealed before pohd-1. A legacy record has no public copy, so its fingerprint can only be recomputed from the private record.

The exact definitions are in [PROFILES.md](PROFILES.md).

## For implementers

[IMPLEMENTERS.md](IMPLEMENTERS.md) is the guide for a vendor's developer: what you need, how to register, how to build and fingerprint the public copy, how to sign and submit it to the log, what to store and how to show the six states.

## Using it

```js
import { verify } from "pohd-verify";

const result = verify({
  publicCopy,          // the public copy, or null
  fingerprint,         // 64 lowercase hex, required when publicCopy is null
  privateRecord,       // optional
  proof,               // body of GET /v1/proof/{fingerprint}, or null when the log could not be reached
  logKeys,             // body of GET /v1/log-keys
  implementerKeys,     // body of GET /v1/keys, or null
  vendorSignature,     // { key_id, signature }, or null
  now: new Date().toISOString(),
});

result.status;   // one of the six states
result.checks;   // one entry per check
result.reasons;  // plain English, one per failed check
result.profile;  // "pohd-1" or "humanagent-legacy-1"
```

The function is pure. The same input always gives the same output. It reads no clock other than `now` and does no I/O.

### On pohd.org and at a vendor

pohd.org loads `dist/pohd-verify.browser.js`, one file that puts `PohdVerify` on the page. The page fetches the proof and the keys from the log, then calls `PohdVerify.verify`. A vendor imports the same code from this package on its server or in its own page. Both get the same answer for the same record, because both run the same function.

`demo/index.html` is the model for the pohd.org verify page: three text areas, one button, the state and the checks table. It has no framework and makes no network call. Build first, then open the file in a browser.

## Command line

```bash
npx pohd-verify public-copy.json proof.json log-keys.json --private record.json --implementer-keys keys.json
```

It prints the result as JSON. The exit code is 0 for "Externally anchored" and "Anchor pending", and 1 for anything else.

Other options: `--vendor-signature file.json`, `--fingerprint hex`, `--now time`, `--local`. For a record with no public copy, pass a file that holds `null` and give `--fingerprint`.

## Test vectors

`test/vectors` holds four vectors. Each file holds the input and the expected output.

| File | Expected state |
| --- | --- |
| `valid-pohd-1.json` | Externally anchored |
| `tampered-pohd-1.json` | Verification failed: one character of the public copy was changed |
| `legacy-humanagent-1.json` | Externally anchored: a legacy record checked through its private record |
| `live-pohd-1.json` | Externally anchored: a real entry of the live log at log.pohd.org |

In the first three, every receipt, signature, tree head and inclusion path is what a local run of pohd-log really answered. The two timestamp tokens come from a local test authority. `scripts/generate-vectors.ts` regenerates them.

`live-pohd-1.json` is the first vector against the real log. It holds one public entry from `https://log.pohd.org/v1/explorer`, its proof from `/v1/proof`, the bodies of `/v1/log-keys` and `/v1/keys`, and the time they were fetched. The timestamp token in it is a real one from DigiCert. It stores no public copy, so the public copy checks are skipped and the log's own checks pass. The test runs it offline from the stored file. `scripts/fetch-live-vector.mjs` fetched it.

An implementation in another language is correct when it gives the expected output for all four.

## Development

```bash
npm install
```

```bash
npm test
```

```bash
npm run build
```

The build writes the ESM library to `dist/` and the browser bundle to `dist/pohd-verify.browser.js`.

### Install notes

`dist/` is committed and is built by `npm run build` only. The package has no `prepare` script, so `npm install` runs no build, in this repository or when the package is installed from GitHub. A tagged release can be loaded as it is, for example the browser bundle through jsDelivr:

`https://cdn.jsdelivr.net/gh/pohd-org/pohd-verify@v0.1.1/dist/pohd-verify.browser.js`

After a change to `src/`, run `npm run build` and commit `dist/` with it.

Runtime dependencies: `@noble/ed25519` and `@noble/hashes`, both pure JavaScript. The same code runs in Node 20 or newer and in browsers.

## No network calls

The library makes no network calls. It has no code that could: a test reads the browser bundle and confirms it holds no fetch, no XMLHttpRequest and no WebSocket. The command line tool only reads the local files it is given.

## Contributing

Contributions come by pull request. A change to a profile or to a check needs a test and, where the output changes, regenerated vectors.

## License

MIT. Maintained by the Human Decision Foundation, hello@pohd.org.
