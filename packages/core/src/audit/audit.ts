import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { z } from 'zod';
import { canonicalize } from '../integrity/hash.js';

/**
 * Chain of custody (v1.1).
 *
 * If traceglass is the evidence system, then **who read the evidence is itself
 * evidence**. An auditor asks it of every evidence system they meet: not only
 * "was this record altered?" but "who has seen it, and who erased part of it?"
 *
 * Before this, traceglass wrote three ad-hoc shapes into `audit.jsonl` with no
 * chaining, so anyone who could reach the file could delete the line recording
 * their own access and leave nothing behind. A log that cannot detect its own
 * edits is a diary, not an audit trail — the same gap that made anchors
 * theatre until `verify` started checking them.
 *
 * So the log is chained exactly like a run: each entry commits to the one
 * before it. Editing an entry breaks its own hash; deleting one breaks the next
 * entry's `prevHash` AND leaves a gap in `seq`, so truncation from the middle
 * is visible even though appending to the end is not prevented. Only trimming
 * the newest entries is undetectable from the file alone, which is why
 * `verifyAuditLog` reports the entry count and last hash for pinning elsewhere.
 */

/** What happened to a record. */
export const AuditActionSchema = z.enum([
  /** The full run was loaded — payloads included. */
  'read',
  /** An evidence file was written out of the store. */
  'export',
  /** A rendered report was produced. */
  'report',
  /** Integrity was checked. */
  'verify',
  /** Payloads were searched across runs. */
  'search',
  /** Values were irreversibly destroyed. */
  'redact',
  /** Whole runs were deleted under a retention policy. */
  'prune',
  /** A run entered the store. */
  'ingest',
  /** A guardrail policy was evaluated and the run failed it. */
  'policy',
]);
export type AuditAction = z.infer<typeof AuditActionSchema>;

export const AuditEntrySchema = z.object({
  /** 1-based position. A gap proves an entry was removed. */
  seq: z.number().int().positive(),
  at: z.string(),
  /** Who did it — a local user, or a token fingerprint and address. Never a secret. */
  actor: z.string().min(1),
  action: AuditActionSchema,
  /** What was touched: a run id, a file path, or a search query. */
  subject: z.string(),
  /** Whether it succeeded — a refused read is as interesting as an allowed one. */
  outcome: z.enum(['ok', 'denied', 'error']),
  /** Action-specific context (redacted paths, prune counts, rule names). */
  detail: z.record(z.string(), z.unknown()).optional(),
  prevHash: z.string(),
  hash: z.string(),
});
export type AuditEntry = z.infer<typeof AuditEntrySchema>;

/** An entry before it is chained — what a caller supplies. */
export type AuditEvent = Pick<AuditEntry, 'actor' | 'action' | 'subject' | 'outcome'> & {
  detail?: Record<string, unknown>;
  at?: string;
};

/** Fields covered by the hash: everything except the hash itself. */
function auditPreimage(entry: Omit<AuditEntry, 'hash'>): string {
  return canonicalize({
    seq: entry.seq,
    at: entry.at,
    actor: entry.actor,
    action: entry.action,
    subject: entry.subject,
    outcome: entry.outcome,
    ...(entry.detail !== undefined ? { detail: entry.detail } : {}),
    prevHash: entry.prevHash,
  });
}

/** hash(entry) = sha256(canonical(entry without hash) + prevHash) — as for steps. */
export function hashAuditEntry(entry: Omit<AuditEntry, 'hash'>): string {
  return createHash('sha256')
    .update(auditPreimage(entry) + entry.prevHash)
    .digest('hex');
}

/**
 * Read a log. A torn trailing line (killed mid-append) is dropped rather than
 * treated as corruption — the same tolerance the run journal has, since a crash
 * during a write is not tampering.
 *
 * Lines predating chaining have no `seq`/`hash`. They are returned separately
 * rather than silently discarded: they are still real recorded events, they
 * simply carry no integrity guarantee, and pretending otherwise in either
 * direction would be dishonest.
 */
export interface AuditLog {
  entries: AuditEntry[];
  /** Unchained lines from before v1.1, in file order. */
  legacy: unknown[];
}

export function readAuditLog(file: string): AuditLog {
  if (!existsSync(file)) return { entries: [], legacy: [] };
  const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
  const entries: AuditEntry[] = [];
  const legacy: unknown[] = [];
  for (const [i, line] of lines.entries()) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      // Only the final line may be torn; anything else is real corruption and
      // must not be quietly skipped.
      if (i === lines.length - 1) continue;
      throw new Error(`Audit log ${file} is corrupt at line ${i + 1}: not valid JSON.`);
    }
    const asEntry = AuditEntrySchema.safeParse(parsed);
    if (asEntry.success) entries.push(asEntry.data);
    else legacy.push(parsed);
  }
  return { entries, legacy };
}

export interface AuditVerifyResult {
  ok: boolean;
  /** Entries checked (excludes legacy unchained lines). */
  checked: number;
  /** Unchained pre-v1.1 lines, which carry no guarantee. */
  legacyCount: number;
  /** Hash of the newest entry — pin this elsewhere to detect truncation. */
  lastHash: string | null;
  /** seq of the first entry that failed, if any. */
  brokenSeq: number | null;
  message: string;
}

/**
 * Recompute the chain. Catches three distinct attacks:
 * an edited entry (its own hash no longer matches), a deleted entry (the next
 * entry's prevHash dangles, and `seq` skips), and a forged entry appended by
 * someone who did not know the previous hash.
 */
export function verifyAuditLog(log: AuditLog): AuditVerifyResult {
  const { entries, legacy } = log;
  const base = {
    checked: entries.length,
    legacyCount: legacy.length,
    lastHash: entries.length > 0 ? entries[entries.length - 1]!.hash : null,
  };
  let prevHash = '';
  let expectedSeq = 1;
  for (const entry of entries) {
    if (entry.seq !== expectedSeq) {
      return {
        ...base,
        ok: false,
        brokenSeq: entry.seq,
        message:
          `Audit log FAILED: expected entry #${expectedSeq} but found #${entry.seq}. ` +
          `${entry.seq - expectedSeq} entr(ies) were removed — someone deleted the record of an access.`,
      };
    }
    if (entry.prevHash !== prevHash) {
      return {
        ...base,
        ok: false,
        brokenSeq: entry.seq,
        message: `Audit log FAILED: entry #${entry.seq} does not link to the one before it. The log was altered.`,
      };
    }
    const { hash, ...rest } = entry;
    if (hashAuditEntry(rest) !== hash) {
      return {
        ...base,
        ok: false,
        brokenSeq: entry.seq,
        message: `Audit log FAILED: entry #${entry.seq} (${entry.action} ${entry.subject}) does not match its own hash. It was edited after the fact.`,
      };
    }
    prevHash = hash;
    expectedSeq += 1;
  }
  return {
    ...base,
    ok: true,
    brokenSeq: null,
    message:
      entries.length === 0
        ? 'Audit log is empty.'
        : `Audit log intact: ${entries.length} entr(ies) chained.` +
          (legacy.length > 0 ? ` ${legacy.length} unchained line(s) predate v1.1.` : ''),
  };
}

/**
 * Append one event, chained to whatever is already on disk.
 *
 * Reads the tail before writing so concurrent writers cannot silently fork the
 * chain — two processes appending at once will produce a detectable break
 * rather than a log that looks fine and is not. That is the right failure:
 * this file exists to be believed.
 */
export function appendAudit(file: string, event: AuditEvent): AuditEntry {
  mkdirSync(dirname(file), { recursive: true });
  const { entries } = readAuditLog(file);
  const last = entries[entries.length - 1];
  const unhashed: Omit<AuditEntry, 'hash'> = {
    seq: (last?.seq ?? 0) + 1,
    at: event.at ?? new Date().toISOString(),
    actor: event.actor,
    action: event.action,
    subject: event.subject,
    outcome: event.outcome,
    ...(event.detail !== undefined ? { detail: event.detail } : {}),
    prevHash: last?.hash ?? '',
  };
  const entry: AuditEntry = { ...unhashed, hash: hashAuditEntry(unhashed) };
  appendFileSync(file, JSON.stringify(entry) + '\n');
  return entry;
}
