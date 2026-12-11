/**
 * Reads the two facts the verifier needs from an RFC 3161 TimeStampToken:
 * the digest the authority stamped and the time it put in the token.
 *
 * This is a reader, not a validator. It does not check the signature of the
 * timestamp authority or its certificate chain.
 */

interface Node {
  tag: number;
  /** Start and end of the content inside the buffer. */
  start: number;
  end: number;
}

function readNode(bytes: Uint8Array, offset: number, limit: number): Node {
  if (offset + 2 > limit) throw new Error("truncated DER");
  const tag = bytes[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new Error("long DER tags are not supported");
  let length = bytes[offset + 1]!;
  let start = offset + 2;
  if (length === 0x80) throw new Error("indefinite DER lengths are not supported");
  if (length > 0x80) {
    const count = length & 0x7f;
    if (count > 4 || start + count > limit) throw new Error("bad DER length");
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + bytes[start + i]!;
    start += count;
  }
  if (start + length > limit) throw new Error("DER value runs past its parent");
  return { tag, start, end: start + length };
}

function children(bytes: Uint8Array, parent: Node): Node[] {
  const out: Node[] = [];
  let offset = parent.start;
  while (offset < parent.end) {
    const node = readNode(bytes, offset, parent.end);
    out.push(node);
    offset = node.end;
  }
  return out;
}

const SEQUENCE = 0x30;
const SET = 0x31;
const OID = 0x06;
const OCTET_STRING = 0x04;
const GENERALIZED_TIME = 0x18;
const CONTEXT_0 = 0xa0;

/** 1.2.840.113549.1.7.2, id-signedData. */
const OID_SIGNED_DATA = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
/** 1.2.840.113549.1.9.16.1.4, id-ct-TSTInfo. */
const OID_TST_INFO = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04];

function isOid(bytes: Uint8Array, node: Node | undefined, oid: number[]): boolean {
  if (!node || node.tag !== OID || node.end - node.start !== oid.length) return false;
  return oid.every((value, i) => bytes[node.start + i] === value);
}

function need(node: Node | undefined, tag: number, what: string): Node {
  if (!node || node.tag !== tag) throw new Error(`the token has no ${what}`);
  return node;
}

/** "20261210105150Z" or "20261210105150.25Z" to ISO 8601 UTC with milliseconds. */
function generalizedTimeToIso(text: string): string {
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?Z$/.exec(text);
  if (!match) throw new Error("the token time is not a UTC GeneralizedTime");
  const millis = (match[7] ?? "").padEnd(3, "0").slice(0, 3);
  const iso = `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}.${millis}Z`;
  if (Number.isNaN(Date.parse(iso))) throw new Error("the token time is not a real date");
  return iso;
}

export interface TimestampTokenFacts {
  /** The digest the authority stamped, raw bytes. For the PoHD log this is the tree head root hash. */
  messageImprint: Uint8Array;
  /** The time in the token, ISO 8601 UTC with milliseconds. */
  genTime: string;
}

/** Reads the message imprint and the time of a DER encoded TimeStampToken. Throws when it is not one. */
export function readTimestampToken(der: Uint8Array): TimestampTokenFacts {
  const contentInfo = need(readNode(der, 0, der.length), SEQUENCE, "ContentInfo");
  const [contentType, content] = children(der, contentInfo);
  if (!isOid(der, contentType, OID_SIGNED_DATA)) throw new Error("the token is not CMS SignedData");
  const signedData = need(children(der, need(content, CONTEXT_0, "content"))[0], SEQUENCE, "SignedData");
  const parts = children(der, signedData);
  // SignedData: version, digestAlgorithms (SET), encapContentInfo (SEQUENCE), ...
  need(parts[1], SET, "digest algorithm set");
  const encap = need(parts[2], SEQUENCE, "encapsulated content");
  const [eContentType, eContentWrap] = children(der, encap);
  if (!isOid(der, eContentType, OID_TST_INFO)) throw new Error("the token does not hold a TSTInfo");
  const eContent = need(children(der, need(eContentWrap, CONTEXT_0, "eContent"))[0], OCTET_STRING, "eContent");
  const tstInfo = need(readNode(der, eContent.start, eContent.end), SEQUENCE, "TSTInfo");
  // TSTInfo: version, policy, messageImprint, serialNumber, genTime, ...
  const fields = children(der, tstInfo);
  const imprint = need(fields[2], SEQUENCE, "message imprint");
  const hashed = need(children(der, imprint)[1], OCTET_STRING, "hashed message");
  const time = need(fields[4], GENERALIZED_TIME, "time");
  let text = "";
  for (let i = time.start; i < time.end; i += 1) text += String.fromCharCode(der[i]!);
  return { messageImprint: der.slice(hashed.start, hashed.end), genTime: generalizedTimeToIso(text) };
}
