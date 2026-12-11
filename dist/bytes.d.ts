export declare function utf8(text: string): Uint8Array;
export declare function toHex(bytes: Uint8Array): string;
/** Lowercase or uppercase hex to bytes. Returns null when the text is not hex. */
export declare function fromHex(hex: string): Uint8Array | null;
/** Standard base64 to bytes. Line breaks are ignored. Returns null when the text is not base64. */
export declare function fromBase64(text: string): Uint8Array | null;
export declare function bytesEqual(a: Uint8Array, b: Uint8Array): boolean;
export declare function concat(...parts: Uint8Array[]): Uint8Array;
export declare function sha256Bytes(bytes: Uint8Array): Uint8Array;
/** SHA-256 of the bytes, as 64 lowercase hex characters. */
export declare function sha256Hex(bytes: Uint8Array): string;
export declare const HEX_64: RegExp;
