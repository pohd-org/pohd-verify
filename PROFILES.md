# PoHD profiles

A profile says how a record becomes a fingerprint. The PoHD log holds the fingerprint and the name of the profile. A verifier uses the profile to recompute the fingerprint and compare.

This file defines two profiles:

- `pohd-1`: the canonical public copy. Defined in `src/profiles/pohd-1.ts`.
- `humanagent-legacy-1`: the fingerprint HumanAgent wrote on its records before pohd-1. Defined in `src/profiles/humanagent-legacy-1.ts`.

## Profile pohd-1

### The public copy

The public copy is a JSON object with these seven keys and no others, listed in this order:

| # | Key | Type | Meaning |
| --- | --- | --- | --- |
| 1 | `profile` | string | Always `"pohd-1"`. |
| 2 | `proposed` | object | What was proposed, by which system and version. |
| 3 | `escalation` | string | Why a person was needed. |
| 4 | `reviewer` | object | Who decided, at the level that is safe to publish. |
| 5 | `decision` | object | What the person decided. |
| 6 | `times` | object | When it was escalated, decided and recorded. |
| 7 | `record_commitment` | string | SHA-256 of the issuer's private record, 64 lowercase hex characters. |

The four objects have these keys and no others:

| Object | Key | Type | Rule |
| --- | --- | --- | --- |
| `proposed` | `summary` | string | The use case name, a fixed label. |
| `proposed` | `system` | string | The system that proposed it. |
| `proposed` | `version` | string | The version of that system. |
| `reviewer` | `initials` | string | First letter of the first name and first letter of the last name, uppercase, no dots. Example: `"AB"`. |
| `reviewer` | `role` | string | The reviewer's role. |
| `decision` | `type` | string | One of `"upheld"`, `"changed"`, `"escalated"`, `"rejected"`. |
| `decision` | `summary` | string | The outcome label, a fixed label. |
| `times` | `escalated` | string | ISO 8601 UTC with milliseconds and Z. |
| `times` | `decided` | string | ISO 8601 UTC with milliseconds and Z. |
| `times` | `recorded` | string | ISO 8601 UTC with milliseconds and Z. |

Rules that apply to every value:

- Every string holds at least one character.
- A time has exactly this form: `2026-12-10T17:33:56.000Z`. Four digit year, two digit month, day, hour, minute and second, three digits of milliseconds, the letter Z. It must be a real moment.
- Initials are exactly two uppercase letters. `"AB"` is valid. `"s.d."`, `"S.D."`, `"sd"` and `"S D"` are invalid.
- `record_commitment` is exactly 64 characters, each one of `0123456789abcdef`.
- A missing key, an extra key at any level, a value of another type, a decision type outside the four, a time in another form and initials in another form each make the public copy invalid.

### Content rule

Content rule. Every text field in a pohd-1 public copy comes from a fixed label the implementer defines in advance (use case name, escalation rule label, outcome label, reviewer role). Free text written during a review, such as a rationale, a proposal body or a comment, never enters the public copy. proposed.system is the AI system name only when the client has agreed to disclose it, otherwise the string undisclosed.

`decision.summary` is the outcome label. `proposed.summary` is the use case name.

`validatePublicCopy` backs this rule with a warning. When `decision.summary` or `proposed.summary` is longer than 80 characters, or contains an email, a URL or a digit sequence of 6 or more, it returns a problem with severity `"warning"` and the text "Looks like free text, pohd-1 expects a fixed label." A warning leaves the public copy valid: the check `public_copy_valid` still passes and carries the warning in its detail.

### Canonical bytes

The canonical bytes of a public copy are its serialization under RFC 8785, the JSON Canonicalization Scheme (JCS):

- object keys sorted by their UTF-16 code units, at every level
- no whitespace between tokens
- strings escaped as RFC 8785 section 3.2.2.2 says
- numbers written as RFC 8785 section 3.2.2.3 says
- the result encoded as UTF-8

The order of the list above is the order a public copy is shown in. It does not change the canonical bytes, because JCS sorts the keys. In canonical form the keys read: `decision`, `escalation`, `profile`, `proposed`, `record_commitment`, `reviewer`, `times`.

This repository implements JCS in `src/jcs.ts` and tests it against the example vectors of RFC 8785.

### The fingerprint

The PoHD fingerprint is the SHA-256 of the canonical bytes, written as 64 lowercase hex characters.

### The record commitment

`record_commitment` is the SHA-256 of the issuer's private record in the issuer's own serialization. It ties the public copy to the private record without showing any of it.

An issuer that wants a verifier to recompute the commitment hands over the private record in one of two forms:

- a string: the exact serialized record. The verifier hashes its UTF-8 bytes.
- any other JSON value: the verifier serializes it with RFC 8785 JCS, then hashes.

An issuer that uses another serialization hands over the serialized text as a string.

### What the log stores

For a pohd-1 entry the log stores the fingerprint, the profile name, `record_commitment` and the listed metadata. It never stores the public copy and never stores the private record.

### Functions

`src/profiles/pohd-1.ts` exports:

- `validatePublicCopy(publicCopy)`: the list of problems, each with a `severity` (`"error"` or `"warning"`) and a `text`. The public copy is valid when the list holds no error
- `canonicalize(publicCopy)`: the canonical bytes
- `fingerprint(publicCopy)`: the fingerprint
- `recordCommitment(privateRecord)`: the record commitment as described above

## Profile humanagent-legacy-1

### Source

Ported from the HumanAgent application repository, read at commit `5bb69d398cbe4a1a24d345d5a319949e71e2b3a3`.

The serialization and the fingerprint are in `artifacts/humanagent/lib/audit.ts`, last changed in commit `6dff5026d962c8f8905f997bf82fdab48bd439a3`. The file `artifacts/humanagent/lib/record-core.ts`, read at commit `5bb69d398cbe4a1a24d345d5a319949e71e2b3a3`, composes the sentences a record shows. It holds no serialization and no hash, so nothing of it is ported here.

### No public copy

A legacy record has no public copy. Its fingerprint is the hash of the private record itself. The verifier can therefore only recompute a legacy fingerprint when it is given the private record. Without the private record it still checks the receipt, the inclusion proof, the tree head and the outside timestamp for the fingerprint it was given.

### The full record form

This is the form of every record HumanAgent seals through its reviewer and operator routes (`generateAuditHash`). The private record is a JSON object with six fields:

| Field | Type | Written as |
| --- | --- | --- |
| `checkpoint_type_slug` | string or null | The value, or null when it is missing or empty. |
| `intake_data` | any JSON value | The value, or null when it is missing. |
| `file_urls` | string, list of strings or null | The value, or null when it is missing. |
| `response` | any JSON value | The value, or null when it is missing. |
| `completed_at` | string | The value as stored. |
| `operator_id` | string | The value as stored. |

Serialization: one JSON text of an object with exactly these six fields. Object keys are sorted at every level by their UTF-16 code units. Lists keep their order. There is no whitespace. Strings and numbers are written as ECMAScript `JSON.stringify` writes them. A missing value is written as `null`. Any other field of the record is left out.

### The first form

This is the form of records sealed through HumanAgent's first checkpoint route (`generateLegacyAuditHash`). The private record is a JSON object with four fields:

| Field | Type |
| --- | --- |
| `checkpoint_id` | string |
| `reviewer_id` | string |
| `result` | any JSON value |
| `timestamp` | string |

Serialization: ECMAScript `JSON.stringify` of an object with these four fields in this order. The keys inside `result` keep the order they were written in. They are not sorted.

A record that names `checkpoint_id`, `reviewer_id` and `timestamp` is read in the first form. Every other record is read in the full record form.

### The fingerprint

The fingerprint is the SHA-256 of the UTF-8 bytes of the serialized text, written as 64 lowercase hex characters.

HumanAgent stores it with the prefix `sha256:`. The PoHD log holds the 64 hex characters without the prefix. The verifier accepts both.

### Not in the source

The source has no version tag in the serialized text and no pipe joined form. Both forms above are plain JSON. The name of the profile, `humanagent-legacy-1`, is what tells a verifier which rules to use.

### Functions

`src/profiles/humanagent-legacy-1.ts` exports:

- `legacySerialize(privateRecord)`: the exact text that was hashed
- `legacyFingerprint(privateRecord)`: the fingerprint
- `stripLegacyPrefix(fingerprint)`: the fingerprint without `sha256:`

## The strings the log signs

Both profiles use the same three signed strings and the same leaf. They are copied from pohd-log.

| What | String |
| --- | --- |
| Vendor signature | `pohd-entry|${profile}|${fingerprint}` |
| Log receipt signature | `pohd-log-receipt|${fingerprint}|${received_at}|${receipt_id}` |
| Log tree head signature | `pohd-log-tree-head|${tree_size}|${root_hash}|${issued_at}` |
| Merkle leaf bytes | `${profile}|${fingerprint}|${sealed_at}` |

Every signature is Ed25519 over the UTF-8 bytes of the string. A signature travels as its 64 raw bytes in standard base64. A public key travels as its SPKI PEM text, base64 encoded on one line. Every time is ISO 8601 UTC with milliseconds and Z.

The tree is an RFC 6962 Merkle tree. A leaf hash is SHA-256 of the byte 0x00 followed by the leaf bytes. An interior node is SHA-256 of the byte 0x01 followed by the left hash and the right hash.
