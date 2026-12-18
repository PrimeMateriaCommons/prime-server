import { createHash } from 'node:crypto';
function fail(path, message) {
    throw new Error(`Schema validation failed at ${path}: ${message}`);
}
function required(v, label) {
    return (value, path) => {
        if (value === undefined || value === null) {
            fail(path, `missing required field '${label}'`);
        }
        return v(value, path);
    };
}
function strVal(value, path) {
    if (typeof value !== 'string') {
        fail(path, `expected string, got ${typeof value}`);
    }
    return value;
}
function nonEmptyStr(value, path) {
    const s = strVal(value, path);
    if (s.length === 0)
        fail(path, 'expected non-empty string');
    return s;
}
function int(value, path) {
    if (typeof value !== 'number' ||
        !Number.isFinite(value) ||
        !Number.isInteger(value)) {
        fail(path, `expected integer, got ${JSON.stringify(value)}`);
    }
    return value;
}
function bool(value, path) {
    if (typeof value !== 'boolean')
        fail(path, `expected boolean, got ${typeof value}`);
    return value;
}
function arrayOf(item) {
    return (value, path) => {
        if (!Array.isArray(value))
            fail(path, 'expected array');
        return value.map((v, i) => item(v, `${path}[${i}]`));
    };
}
function objectOf(shape, strict) {
    return (value, path) => {
        if (value === null || typeof value !== 'object' || Array.isArray(value)) {
            fail(path, 'expected object');
        }
        const obj = value;
        const out = {};
        for (const [key, validator] of Object.entries(shape)) {
            out[key] = validator(obj[key], `${path}.${key}`);
        }
        if (strict) {
            const known = new Set(Object.keys(shape));
            for (const key of Object.keys(obj)) {
                if (!known.has(key))
                    fail(`${path}.${key}`, 'unknown field');
            }
        }
        return out;
    };
}
function opt(v) {
    return (value, path) => {
        if (value === undefined || value === null)
            return undefined;
        return v(value, path);
    };
}
function oneOf(allowed, label) {
    return (value, path) => {
        if (!allowed.includes(value))
            fail(path, `expected one of ${label}, got ${JSON.stringify(value)}`);
        return value;
    };
}
function nonEmptyArrayOf(item, label) {
    return (value, path) => {
        if (!Array.isArray(value))
            fail(path, 'expected array');
        if (value.length === 0)
            fail(path, `expected non-empty ${label} array`);
        return value.map((v, i) => item(v, `${path}[${i}]`));
    };
}
export function validateMailboxContract(value) {
    return objectOf({
        av: required(strVal, 'av'),
        address: required(nonEmptyStr, 'address'),
        owner_key: required(nonEmptyStr, 'owner_key'),
        generation: required(int, 'generation'),
        hosts: required(nonEmptyArrayOf(nonEmptyStr, 'hosts'), 'hosts'),
        encryption_key: required(nonEmptyStr, 'encryption_key'),
        policy: required(objectOf({
            accept: required(oneOf(['allowlist', 'request', 'stamp', 'open'], "'allowlist' | 'request' | 'stamp' | 'open'"), 'accept'),
            receipt: required(oneOf(['required', 'optional'], "'required' | 'optional'"), 'receipt'),
        }, true), 'policy'),
        created: required(nonEmptyStr, 'created'),
        expires: required(nonEmptyStr, 'expires'),
        prev: opt(nonEmptyStr),
        sig: required(objectOf({
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
        }, true), 'sig'),
    }, true)(value, '');
}
export function validateMailEnvelope(value) {
    return objectOf({
        av: required(strVal, 'av'),
        from: required(nonEmptyStr, 'from'),
        to: required(nonEmptyArrayOf(nonEmptyStr, 'to'), 'to'),
        thread: opt(nonEmptyStr),
        created: required(nonEmptyStr, 'created'),
        expires: required(nonEmptyStr, 'expires'),
        subject_ct: required(nonEmptyStr, 'subject_ct'),
        body: required(objectOf({
            alg: required(nonEmptyStr, 'alg'),
            ref: required(nonEmptyStr, 'ref'),
            size: required(int, 'size'),
        }, true), 'body'),
        attachments: required(arrayOf(objectOf({
            name_ct: required(nonEmptyStr, 'name_ct'),
            ref: required(nonEmptyStr, 'ref'),
            size: required(int, 'size'),
            media_type: required(nonEmptyStr, 'media_type'),
        }, true)), 'attachments'),
        policy: required(objectOf({ receipt: required(oneOf(['required', 'optional'], "'required' | 'optional'"), 'receipt') }, true), 'policy'),
        sig: required(objectOf({
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
        }, true), 'sig'),
    }, true)(value, '');
}
export function validateMailReceipt(value) {
    return objectOf({
        av: required(strVal, 'av'),
        message: required(nonEmptyStr, 'message'),
        recipient: required(nonEmptyStr, 'recipient'),
        received_at: required(nonEmptyStr, 'received_at'),
        sig: required(objectOf({
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
        }, true), 'sig'),
    }, true)(value, '');
}
export function validateMailDeliveryReceipt(value) {
    return objectOf({
        av: required(strVal, 'av'),
        message: required(nonEmptyStr, 'message'),
        recipient: required(nonEmptyStr, 'recipient'),
        received_at: required(nonEmptyStr, 'received_at'),
        sig: required(objectOf({
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
        }, true), 'sig'),
    }, true)(value, '');
}
export function validateMailPolicy(value) {
    return objectOf({
        av: required(strVal, 'av'),
        accept: required(oneOf(['allowlist', 'request', 'stamp', 'open'], "'allowlist' | 'request' | 'stamp' | 'open'"), 'accept'),
        description: opt(nonEmptyStr),
        created: required(nonEmptyStr, 'created'),
        sig: required(objectOf({
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
        }, true), 'sig'),
    }, true)(value, '');
}
/* ---------------------------------------------------------------- */
/*  Canonical serialization for hashing / signing                   */
/* ---------------------------------------------------------------- */
export function canonicalJSON(value) {
    return JSON.stringify(value, Object.keys(value).sort());
}
/** Stable content hash used for blob addressing. */
export function contentHash(value) {
    return 'sha256:' + createHash('sha256').update(canonicalJSON(value), 'utf8').digest('hex');
}
