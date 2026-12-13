# PoHD for implementers

A guide for a vendor's developer who adds Proof of Human Decision (PoHD) to a product.

## Summary

Each time a person decides on something an AI system proposed, you build a small public copy of that decision, fingerprint it, sign the fingerprint and submit it to the PoHD log. The log answers with a signed receipt and anchors the fingerprint outside the log, usually within about 15 minutes. Anyone can then check the record at [pohd.org/verify](https://pohd.org/verify) or with this library.

The log receives the fingerprint and a few listed fields. The public copy and your private record stay with you.

The steps are the same in every industry: an insurance claim, a loan application, a hiring shortlist, a prior authorization or a supplier payment.

## What you need

1. An Ed25519 key pair. The private key stays on your server and signs every submission.
2. A public page for the key. An https address on your own domain that answers with the public key on one line: the SPKI PEM text, base64 encoded. Example address: `https://example.com/.well-known/pohd-key`.
3. Fixed labels for your use cases. Define them in advance: use case names, escalation rule labels, outcome labels and reviewer roles. Every text field of the public copy is filled from these labels.

## How to register

Email hello@pohd.org with:

- your name, as it should appear in the log
- your website
- the address of your key page

The Human Decision Foundation registers the key and tells you your `key_id`. The log fetches the public key from your key page. Your key is listed at `https://log.pohd.org/v1/keys` with the status `active` once the fetch has succeeded.

## How to build the public copy

The public copy is a JSON object with these seven fields and no others. [PROFILES.md](PROFILES.md) holds the exact rules.

| # | Field | Example |
| --- | --- | --- |
| 1 | `profile` | `"pohd-1"` |
| 2 | `proposed` | `{ "summary": "Loan application", "system": "undisclosed", "version": "2.3" }` |
| 3 | `escalation` | `"Amount above the automatic limit"` |
| 4 | `reviewer` | `{ "initials": "AB", "role": "Credit officer" }` |
| 5 | `decision` | `{ "type": "changed", "summary": "Approved with conditions" }` |
| 6 | `times` | `{ "escalated": "2026-12-10T09:02:11.000Z", "decided": "2026-12-10T09:40:03.000Z", "recorded": "2026-12-10T09:40:05.000Z" }` |
| 7 | `record_commitment` | `"3ecceba0255c906221a57f89b72a46e145cc2f76a596200b6b8d3e5092ba5725"` |

Notes on the fields:

- `proposed.summary` is the use case name and `decision.summary` is the outcome label.
- `decision.type` is one of `upheld`, `changed`, `escalated`, `rejected`.
- `reviewer.initials` is two uppercase letters. The public copy carries initials and a role, and the name stays in your private record.
- Every time is ISO 8601 UTC with milliseconds and Z.
- `record_commitment` is the SHA-256 of your private record in your own serialization, as 64 lowercase hex characters. It ties the public copy to the private record and shows none of it.

Content rule. Every text field in a pohd-1 public copy comes from a fixed label the implementer defines in advance (use case name, escalation rule label, outcome label, reviewer role). Free text written during a review, such as a rationale, a proposal body or a comment, never enters the public copy. proposed.system is the AI system name only when the client has agreed to disclose it, otherwise the string undisclosed.

Labels in other industries, for the same fields:

| Industry | `proposed.summary` | `escalation` | `reviewer.role` | `decision.summary` |
| --- | --- | --- | --- | --- |
| Insurance | Property claim | Denial above the automatic limit | Senior adjuster | Claim paid |
| Healthcare | Prior authorization | Denial needs a clinician | Medical director | Authorization approved |
| HR | Candidate screening | Rejection needs a recruiter | Recruiter | Candidate moved to interview |
| Procurement | Supplier payment | Payment above the approval limit | Finance controller | Payment released |

`validatePublicCopy` of this library lists every problem of a public copy. It warns with "Looks like free text, pohd-1 expects a fixed label." when `decision.summary` or `proposed.summary` is longer than 80 characters or contains an email, a URL or a digit sequence of 6 or more.

## How to fingerprint it

1. Canonicalize the public copy with RFC 8785, the JSON Canonicalization Scheme (JCS): keys sorted at every level, no whitespace, UTF-8.
2. Take the SHA-256 of those bytes and write it as 64 lowercase hex characters.

That value is the fingerprint. The function `fingerprint(publicCopy)` of this library does both steps. In another language, check your result against the vectors in `test/vectors`.

## The three signature strings

Every signature is Ed25519 over the UTF-8 bytes of one string. A signature travels as its 64 raw bytes in standard base64.

| What | String |
| --- | --- |
| Vendor signature | `pohd-entry|${profile}|${fingerprint}` |
| Log receipt signature | `pohd-log-receipt|${fingerprint}|${received_at}|${receipt_id}` |
| Log tree head signature | `pohd-log-tree-head|${tree_size}|${root_hash}|${issued_at}` |

You make the first one with your private key. The log makes the other two, and the verifier checks them with the log keys listed at `https://log.pohd.org/v1/log-keys`.

## How to submit

Send the entry to `POST https://log.pohd.org/v1/entries` as JSON.

```json
{
  "profile": "pohd-1",
  "fingerprint": "64 lowercase hex characters",
  "record_commitment": "64 lowercase hex characters",
  "key_id": "your key_id",
  "signature": "the vendor signature, base64",
  "sealed_at": "2026-12-10T09:40:05.000Z",
  "decision_type": "changed",
  "industry": "banking_payments",
  "public": true,
  "public_copy_url": "https://example.com/records/abc"
}
```

| Body field | Required | Meaning |
| --- | --- | --- |
| `profile` | yes | `pohd-1` |
| `fingerprint` | yes | The fingerprint of the public copy. |
| `record_commitment` | yes for pohd-1 | The same value as in the public copy. |
| `key_id` | yes | The key you registered. |
| `signature` | yes | Ed25519 over the vendor signature string. |
| `sealed_at` | yes | The time you sealed the record, at most 5 minutes in the future. |
| `decision_type` | yes | `upheld`, `changed`, `escalated` or `rejected`. |
| `industry` | yes | `insurance`, `banking_payments`, `healthcare`, `procurement`, `hr`, `public_sector`, `technology` or `other`. |
| `public` | optional | Whether your name is shown with the entry. Defaults to the setting of your key. |
| `public_copy_url` | optional | An https address where the public copy can be read. |

The body is capped at 8 KB, and the limit is 600 requests per minute per `key_id`.

Idempotency rule. Submit is idempotent. The same fingerprint from the same key returns the original receipt with HTTP 200. The same fingerprint from another key returns 409. A first submission answers 201. A retry is therefore always safe.

## What to store

The log answers with a receipt. Store these three values with your record:

```json
{
  "receipt_id": "01JEXAMPLE0000000000000000",
  "received_at": "2026-12-10T09:40:06.512Z",
  "receipt_signature": "the log's signature, base64"
}
```

Keep the public copy, the fingerprint and your vendor signature with them, so the record can be verified later.

## How to fetch the proof

Read `GET https://log.pohd.org/v1/proof/{fingerprint}`. The answer holds the status, the entry, the receipt, the inclusion path and the signed tree head with its outside timestamps.

Your record already shows "Anchor pending" from the moment of sealing, and the log answers with the same status right after a submission. Expect "Externally anchored" within about 15 minutes, once a tree head that covers your entry holds an RFC 3161 timestamp. Fetch the proof again after that time, and keep the latest answer with your record.

To verify, hand the public copy, the proof and the body of `/v1/log-keys` to `verify` of this library. The library makes no network calls, so your code does the three fetches.

## Fallback rule

Sealing never waits for the log. If the log cannot be reached, the issuer still seals the record and shows it as Anchor pending. The issuer queues the fingerprint and submits it when the log is reachable. Submit is idempotent on fingerprint and key, so a retry is always safe. A log outage never blocks a decision and never changes a record.

## How to show the six states

Show the state in these exact words. The six words are one list shared by issuers, verifiers and the log.

A sealed record that you have queued for the log shows "Anchor pending" from the moment of sealing, whether or not the log has answered yet (the standard, Section 6.5). Once you hold a proof, show the state `verify` returns. "Recorded" is only for a record you have decided not to submit, for example an audit route record kept private. For such a record, call `verify` with `localCheck: true` and no proof.

| State | When to show it |
| --- | --- |
| Recorded | The record is sealed by you, and you have decided not to submit it to the log, for example an audit route record kept private. |
| Anchor pending | The record is sealed and queued for the log. Show it from the moment of sealing, whether or not the log has answered yet, until the log has anchored it outside the log. |
| Externally anchored | The fingerprint is in a signed tree head that carries an outside timestamp, and every check that ran passed. |
| Verification failed | At least one check failed: the record, a signature or a proof does not hold. |
| Unable to verify | The log could not be reached, or the log does not hold this fingerprint. |
| Superseded | A newer entry replaces this one, and the log names it. |

Next to the state, link to [pohd.org/verify](https://pohd.org/verify) so a reader can check the record independently.

## Checklist

1. Ed25519 key pair created, private key kept on the server.
2. Key page live over https, public key on one line.
3. Registered by email to hello@pohd.org, `key_id` received and listed as `active`.
4. Fixed labels defined for use cases, escalation rules, outcomes and reviewer roles.
5. Public copy built with the seven fields, filled from labels, free of review text.
6. Fingerprint computed with JCS then SHA-256, checked against the test vectors.
7. Vendor signature made over `pohd-entry|${profile}|${fingerprint}`.
8. Entry submitted to `POST https://log.pohd.org/v1/entries`, with a queue and retry for outages.
9. `receipt_id`, `received_at` and `receipt_signature` stored with the record.
10. "Anchor pending" shown from the moment of sealing, then the state from the fetched proof, in the six exact words, with a link to pohd.org/verify.
