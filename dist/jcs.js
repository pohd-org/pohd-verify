import { utf8 } from "./bytes.js";
/**
 * RFC 8785, the JSON Canonicalization Scheme (JCS).
 *
 *   - no whitespace
 *   - object keys sorted by their UTF-16 code units
 *   - strings escaped the way ECMAScript JSON.stringify escapes them
 *   - numbers written the way ECMAScript writes a Number
 *   - the result encoded as UTF-8
 *
 * Only JSON values are accepted: null, booleans, finite numbers, strings,
 * arrays and plain objects. Anything else throws.
 */
function hasLoneSurrogate(text) {
    for (let i = 0; i < text.length; i += 1) {
        const code = text.charCodeAt(i);
        if (code >= 0xd800 && code <= 0xdbff) {
            const next = text.charCodeAt(i + 1);
            if (!(next >= 0xdc00 && next <= 0xdfff))
                return true;
            i += 1;
        }
        else if (code >= 0xdc00 && code <= 0xdfff) {
            return true;
        }
    }
    return false;
}
function writeString(text) {
    if (hasLoneSurrogate(text))
        throw new Error("JCS: a string holds a lone surrogate");
    return JSON.stringify(text);
}
function write(value, seen) {
    if (value === null)
        return "null";
    switch (typeof value) {
        case "boolean":
            return value ? "true" : "false";
        case "number":
            if (!Number.isFinite(value))
                throw new Error("JCS: NaN and Infinity are not JSON");
            // ECMAScript Number to String, which RFC 8785 section 3.2.2.3 requires. Minus zero is "0".
            return Object.is(value, -0) ? "0" : String(value);
        case "string":
            return writeString(value);
        case "object":
            break;
        default:
            throw new Error(`JCS: a ${typeof value} is not JSON`);
    }
    const object = value;
    if (seen.has(object))
        throw new Error("JCS: the value refers to itself");
    seen.add(object);
    let out;
    if (Array.isArray(object)) {
        out = `[${object.map((item) => write(item, seen)).join(",")}]`;
    }
    else {
        const proto = Object.getPrototypeOf(object);
        // A plain object from any window or frame: its prototype is an Object.prototype, or it has none.
        if (proto !== null && Object.getPrototypeOf(proto) !== null)
            throw new Error("JCS: only plain objects are JSON");
        const record = object;
        // The default sort compares UTF-16 code units, which is the order RFC 8785 section 3.2.3 requires.
        const keys = Object.keys(record).sort();
        out = `{${keys.map((key) => `${writeString(key)}:${write(record[key], seen)}`).join(",")}}`;
    }
    seen.delete(object);
    return out;
}
/** The canonical JSON text of a value. */
export function canonicalJson(value) {
    return write(value, new Set());
}
/** The canonical bytes of a value: the canonical JSON text as UTF-8. */
export function canonicalBytes(value) {
    return utf8(canonicalJson(value));
}
