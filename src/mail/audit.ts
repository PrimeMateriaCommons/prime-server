import { appendFileSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Sovereign mail structured audit log (E7).
 *
 * Append-only JSONL under `<dataDir>/mail/audit/audit-YYYY-MM-DD.jsonl`
 * with size-based rotation when a daily file exceeds `maxFileBytes`.
 */

export type MailAuditAction =
  | 'mailbox_publish'
  | 'mailbox_fetch'
  | 'auth_nonce'
  | 'auth_verify'
  | 'relay_accept'
  | 'relay_reject'
  | 'receipt_accept'
  | 'receipt_reject'
  | 'rate_limit_block'
  | 'retention_gc';

export interface MailAuditEntry {
  ts: string;
  action: MailAuditAction;
  address?: string;
  ip?: string;
  messageId?: string;
  status: number;
  reason?: string;
  latencyMs?: number;
}

const AUDIT_DIR = 'mail/audit';
const DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB
const DEFAULT_MAX_FILES = 10;

export function ensureAuditDir(dataDir: string): string {
  const dir = join(dataDir, AUDIT_DIR);
  mkdirSync(dir, { recursive: true });
  return dir;
}

function activeAuditFile(dir: string, dateStr: string, maxFileBytes: number): string {
  let index = 0;
  while (true) {
    const suffix = index === 0 ? '' : `.${index}`;
    const candidate = join(dir, `audit-${dateStr}${suffix}.jsonl`);
    try {
      const st = statSync(candidate);
      if (st.size < maxFileBytes) {
        return candidate;
      }
      index += 1;
    } catch {
      return candidate;
    }
  }
}

export function appendAuditLog(
  dataDir: string,
  entry: Omit<MailAuditEntry, 'ts'> & { ts?: string },
  maxFileBytes = DEFAULT_MAX_FILE_BYTES,
  maxFiles = DEFAULT_MAX_FILES,
): string {
  const dir = ensureAuditDir(dataDir);
  const ts = entry.ts ?? new Date().toISOString();
  const dateStr = ts.slice(0, 10);
  const filePath = activeAuditFile(dir, dateStr, maxFileBytes);
  const record: MailAuditEntry = { ts, ...entry };
  appendFileSync(filePath, JSON.stringify(record) + '\n', 'utf8');

  // Prune oldest audit files beyond maxFiles
  const files = readdirSync(dir)
    .filter((f: string) => f.startsWith('audit-') && f.endsWith('.jsonl'))
    .sort();
  if (files.length > maxFiles) {
    for (const old of files.slice(0, files.length - maxFiles)) {
      rmSync(join(dir, old), { force: true });
    }
  }

  return filePath;
}

export function readAuditLogs(dataDir: string): MailAuditEntry[] {
  const dir = ensureAuditDir(dataDir);
  const files = readdirSync(dir)
    .filter((f: string) => f.startsWith('audit-') && f.endsWith('.jsonl'))
    .sort();
  const entries: MailAuditEntry[] = [];
  for (const f of files) {
    const raw = readFileSync(join(dir, f), 'utf8');
    for (const line of raw.split('\n')) {
      if (line.trim()) {
        entries.push(JSON.parse(line) as MailAuditEntry);
      }
    }
  }
  return entries;
}
