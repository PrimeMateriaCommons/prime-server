import { createHash } from 'node:crypto';

/**
 * Structural validators for the sovereign mail contract set (`av/mail/*`).
 *
 * No external dependencies (constitution R6: locked production deps only).
 * Fail-closed: any structural violation rejects the contract/envelope before
 * it is stored or signed.
 *
 * Field reference audit: every field below maps to a field in
 * `contracts/Sovereign email with.md`. Additions/deletions require an ADR
 * amendment and a corresponding test change.
 */

export type SchemaError = { path: string; message: string };

type Validator<T> = (value: unknown, path: string) => T;

function fail(path: string, message: string): never {
  throw new Error(`Schema validation failed at ${path}: ${message}`);
}

function required<T>(v: Validator<T>, label: string): Validator<T> {
  return (value, path) => {
    if (value === undefined || value === null) {
      fail(path, `missing required field '${label}'`);
    }
    return v(value, path);
  };
}

function strVal(value: unknown, path: string): string {
  if (typeof value !== 'string') {
    fail(path, `expected string, got ${typeof value}`);
  }
  return value;
}

function nonEmptyStr(value: unknown, path: string): string {
  const s = strVal(value, path);
  if (s.length === 0) fail(path, 'expected non-empty string');
  return s;
}

function int(value: unknown, path: string): number {
  if (
    typeof value !== 'number' ||
    !Number.isFinite(value) ||
    !Number.isInteger(value)
  ) {
    fail(path, `expected integer, got ${JSON.stringify(value)}`);
  }
  return value;
}

function bool(value: unknown, path: string): boolean {
  if (typeof value !== 'boolean') fail(path, `expected boolean, got ${typeof value}`);
  return value;
}

function arrayOf<T>(item: Validator<T>): Validator<T[]> {
  return (value, path) => {
    if (!Array.isArray(value)) fail(path, 'expected array');
    return value.map((v, i) => item(v, `${path}[${i}]`));
  };
}

function objectOf<T extends Record<string, Validator<unknown>>>(
  shape: T,
  strict: boolean,
): Validator<{ [K in keyof T]: ReturnType<T[K]> }> {
  return (value, path) => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      fail(path, 'expected object');
    }
    const obj = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [key, validator] of Object.entries(shape)) {
      out[key] = validator(obj[key], `${path}.${key}`);
    }
    if (strict) {
      const known = new Set(Object.keys(shape));
      for (const key of Object.keys(obj)) {
        if (!known.has(key)) fail(`${path}.${key}`, 'unknown field');
      }
    }
    return out as { [K in keyof T]: ReturnType<T[K]> };
  };
}

function opt<T>(v: Validator<T>): Validator<T | undefined> {
  return (value, path) => {
    if (value === undefined || value === null) return undefined;
    return v(value, path);
  };
}

function oneOf<T>(allowed: T[], label: string): Validator<T> {
  return (value, path) => {
    if (!allowed.includes(value as T)) fail(path, `expected one of ${label}, got ${JSON.stringify(value)}`);
    return value as T;
  };
}

function nonEmptyArrayOf<T>(item: Validator<T>, label: string): Validator<T[]> {
  return (value, path) => {
    if (!Array.isArray(value)) fail(path, 'expected array');
    if (value.length === 0) fail(path, `expected non-empty ${label} array`);
    return value.map((v, i) => item(v, `${path}[${i}]`));
  };
}

/* ---------------------------------------------------------------- */
/*  av/mailbox/v1                                                   */
/* ---------------------------------------------------------------- */

export interface MailboxContract {
  av: 'av/mailbox/v1';
  address: string;
  owner_key: string;
  generation: number;
  hosts: string[];
  encryption_key: string;
  policy: { accept: 'allowlist' | 'request' | 'stamp' | 'open'; receipt: 'required' | 'optional' };
  created: string;
  expires: string;
  prev?: string;
  sig: { alg: 'ed25519'; key: string; value: string };
}

export function validateMailboxContract(value: unknown): MailboxContract {
  return objectOf(
    {
      av: required(strVal, 'av'),
      address: required(nonEmptyStr, 'address'),
      owner_key: required(nonEmptyStr, 'owner_key'),
      generation: required(int, 'generation'),
      hosts: required(nonEmptyArrayOf(nonEmptyStr, 'hosts'), 'hosts'),
      encryption_key: required(nonEmptyStr, 'encryption_key'),
      policy: required(
        objectOf(
          {
            accept: required(oneOf(['allowlist', 'request', 'stamp', 'open'], "'allowlist' | 'request' | 'stamp' | 'open'"), 'accept'),
            receipt: required(oneOf(['required', 'optional'], "'required' | 'optional'"), 'receipt'),
          },
          true,
        ),
        'policy',
      ),
      created: required(nonEmptyStr, 'created'),
      expires: required(nonEmptyStr, 'expires'),
      prev: opt(nonEmptyStr),
      sig: required(
        objectOf(
          {
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
          },
          true,
        ),
        'sig',
      ),
    },
    true,
  )(value, '') as MailboxContract;
}

/* ---------------------------------------------------------------- */
/*  av/mail/v1                                                      */
/* ---------------------------------------------------------------- */

export interface MailEnvelope {
  av: 'av/mail/v1';
  from: string;
  to: string[];
  thread?: string;
  created: string;
  expires: string;
  subject_ct: string;
  body: { alg: string; ref: string; size: number };
  attachments: { name_ct: string; ref: string; size: number; media_type: string }[];
  policy: { receipt: 'required' | 'optional' };
  sig: { alg: 'ed25519'; key: string; value: string };
}

export function validateMailEnvelope(value: unknown): MailEnvelope {
  return objectOf(
    {
      av: required(strVal, 'av'),
      from: required(nonEmptyStr, 'from'),
      to: required(nonEmptyArrayOf(nonEmptyStr, 'to'), 'to'),
      thread: opt(nonEmptyStr),
      created: required(nonEmptyStr, 'created'),
      expires: required(nonEmptyStr, 'expires'),
      subject_ct: required(nonEmptyStr, 'subject_ct'),
      body: required(
        objectOf(
          {
            alg: required(nonEmptyStr, 'alg'),
            ref: required(nonEmptyStr, 'ref'),
            size: required(int, 'size'),
          },
          true,
        ),
        'body',
      ),
      attachments: required(
        arrayOf(
          objectOf(
            {
              name_ct: required(nonEmptyStr, 'name_ct'),
              ref: required(nonEmptyStr, 'ref'),
              size: required(int, 'size'),
              media_type: required(nonEmptyStr, 'media_type'),
            },
            true,
          ),
        ),
        'attachments',
      ),
      policy: required(objectOf({ receipt: required(oneOf(['required', 'optional'], "'required' | 'optional'"), 'receipt') }, true), 'policy'),
      sig: required(
        objectOf(
          {
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
          },
          true,
        ),
        'sig',
      ),
    },
    true,
  )(value, '') as MailEnvelope;
}

/* ---------------------------------------------------------------- */
/*  av/mail-receipt/v1                                              */
/* ---------------------------------------------------------------- */

export interface MailReceipt {
  av: 'av/mail-receipt/v1';
  message: string;
  recipient: string;
  received_at: string;
  sig: { alg: 'ed25519'; key: string; value: string };
}

export function validateMailReceipt(value: unknown): MailReceipt {
  return objectOf(
    {
      av: required(strVal, 'av'),
      message: required(nonEmptyStr, 'message'),
      recipient: required(nonEmptyStr, 'recipient'),
      received_at: required(nonEmptyStr, 'received_at'),
      sig: required(
        objectOf(
          {
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
          },
          true,
        ),
        'sig',
      ),
    },
    true,
  )(value, '') as MailReceipt;
}

/* ---------------------------------------------------------------- */
/*  av/mail-delivery-receipt/v1                                     */
/* ---------------------------------------------------------------- */

export interface MailDeliveryReceipt {
  av: 'av/mail-delivery-receipt/v1';
  message: string;
  recipient: string;
  received_at: string;
  sig: { alg: 'ed25519'; key: string; value: string };
}

export function validateMailDeliveryReceipt(value: unknown): MailDeliveryReceipt {
  return objectOf(
    {
      av: required(strVal, 'av'),
      message: required(nonEmptyStr, 'message'),
      recipient: required(nonEmptyStr, 'recipient'),
      received_at: required(nonEmptyStr, 'received_at'),
      sig: required(
        objectOf(
          {
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
          },
          true,
        ),
        'sig',
      ),
    },
    true,
  )(value, '') as MailDeliveryReceipt;
}

/* ---------------------------------------------------------------- */
/*  av/mail-policy/v1                                               */
/* ---------------------------------------------------------------- */

export interface MailPolicy {
  av: 'av/mail-policy/v1';
  accept: 'allowlist' | 'request' | 'stamp' | 'open';
  description?: string;
  created: string;
  sig: { alg: 'ed25519'; key: string; value: string };
}

export function validateMailPolicy(value: unknown): MailPolicy {
  return objectOf(
    {
      av: required(strVal, 'av'),
      accept: required(oneOf(['allowlist', 'request', 'stamp', 'open'], "'allowlist' | 'request' | 'stamp' | 'open'"), 'accept'),
      description: opt(nonEmptyStr),
      created: required(nonEmptyStr, 'created'),
      sig: required(
        objectOf(
          {
            alg: required(strVal, 'alg'),
            key: required(nonEmptyStr, 'key'),
            value: required(nonEmptyStr, 'value'),
          },
          true,
        ),
        'sig',
      ),
    },
    true,
  )(value, '') as MailPolicy;
}

/* ---------------------------------------------------------------- */
/*  Canonical serialization for hashing / signing                   */
/* ---------------------------------------------------------------- */

export function canonicalJSON(value: unknown): string {
  return JSON.stringify(value, Object.keys(value as Record<string, unknown>).sort());
}

/** Stable content hash used for blob addressing. */
export function contentHash(value: unknown): string {
  return 'sha256:' + createHash('sha256').update(canonicalJSON(value), 'utf8').digest('hex');
}
