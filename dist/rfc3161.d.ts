/**
 * Reads the two facts the verifier needs from an RFC 3161 TimeStampToken:
 * the digest the authority stamped and the time it put in the token.
 *
 * This is a reader, not a validator. It does not check the signature of the
 * timestamp authority or its certificate chain.
 */
export interface TimestampTokenFacts {
    /** The digest the authority stamped, raw bytes. For the PoHD log this is the tree head root hash. */
    messageImprint: Uint8Array;
    /** The time in the token, ISO 8601 UTC with milliseconds. */
    genTime: string;
}
/** Reads the message imprint and the time of a DER encoded TimeStampToken. Throws when it is not one. */
export declare function readTimestampToken(der: Uint8Array): TimestampTokenFacts;
