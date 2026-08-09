import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  appendAudit,
  hashAuditEntry,
  readAuditLog,
  verifyAuditLog,
  type AuditEntry,
} from './audit.js';

let dir: string;
let file: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'tg-audit-'));
  file = join(dir, 'audit.jsonl');
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const seed = () => {
  appendAudit(file, { actor: 'alice@host', action: 'read', subject: 'run-1', outcome: 'ok' });
  appendAudit(file, {
    actor: 'alice@host',
    action: 'export',
    subject: 'run-1',
    outcome: 'ok',
    detail: { file: 'evidence.tgev' },
  });
  appendAudit(file, {
    actor: 'bob@host',
    action: 'redact',
    subject: 'run-1',
    outcome: 'ok',
    detail: { paths: ['input.ssn'] },
  });
};

const rewrite = (entries: AuditEntry[]) =>
  writeFileSync(file, entries.map((e) => JSON.stringify(e)).join('\n') + '\n');

describe('audit log (chain of custody)', () => {
  it('chains entries and verifies clean', () => {
    seed();
    const log = readAuditLog(file);
    expect(log.entries.map((e) => e.seq)).toEqual([1, 2, 3]);
    expect(log.entries[0]!.prevHash).toBe('');
    expect(log.entries[1]!.prevHash).toBe(log.entries[0]!.hash);
    expect(log.entries[2]!.prevHash).toBe(log.entries[1]!.hash);

    const result = verifyAuditLog(log);
    expect(result.ok).toBe(true);
    expect(result.checked).toBe(3);
    expect(result.lastHash).toBe(log.entries[2]!.hash);
  });

  it('records the actor, action, subject and outcome of each access', () => {
    appendAudit(file, {
      actor: 'token:ab12cd34@10.0.0.9',
      action: 'read',
      subject: 'run-9',
      outcome: 'denied',
    });
    const [entry] = readAuditLog(file).entries;
    expect(entry).toMatchObject({
      actor: 'token:ab12cd34@10.0.0.9',
      action: 'read',
      subject: 'run-9',
      outcome: 'denied',
    });
    // A refused read is as interesting to an auditor as an allowed one.
    expect(verifyAuditLog(readAuditLog(file)).ok).toBe(true);
  });

  it('an empty or missing log is not an error', () => {
    expect(readAuditLog(join(dir, 'nope.jsonl')).entries).toEqual([]);
    expect(verifyAuditLog(readAuditLog(file)).ok).toBe(true);
  });

  it('tolerates a torn trailing line but not corruption mid-file', () => {
    seed();
    appendFileSync(file, '{"seq":4,"actor":"al'); // killed mid-append
    expect(readAuditLog(file).entries).toHaveLength(3);
    expect(verifyAuditLog(readAuditLog(file)).ok).toBe(true);

    const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
    lines.splice(1, 0, 'not json at all');
    writeFileSync(file, lines.join('\n') + '\n');
    expect(() => readAuditLog(file)).toThrow(/corrupt at line 2/);
  });

  it('keeps pre-v1.1 unchained lines visible instead of discarding them', () => {
    // The shape the CLI wrote before chaining existed.
    writeFileSync(file, JSON.stringify({ reason: 'redaction', runId: 'old', at: 'x' }) + '\n');
    appendAudit(file, { actor: 'alice', action: 'read', subject: 'run-1', outcome: 'ok' });

    const log = readAuditLog(file);
    expect(log.legacy).toHaveLength(1);
    expect(log.entries).toHaveLength(1);

    const result = verifyAuditLog(log);
    expect(result.ok).toBe(true);
    expect(result.legacyCount).toBe(1);
    expect(result.message).toMatch(/unchained line\(s\) predate v1\.1/);
  });
});

/**
 * The log exists so that someone who reads or destroys evidence cannot erase
 * the fact that they did. These are the three ways they would try.
 */
describe('ATTACK: covering your tracks in the audit log', () => {
  it('deleting the entry that records your access is detected', () => {
    seed();
    const entries = readAuditLog(file).entries;
    // bob removes the line recording his own redaction... and the one before it,
    // hoping a smaller log looks unremarkable.
    rewrite([entries[0]!, entries[2]!]);

    const result = verifyAuditLog(readAuditLog(file));
    expect(result.ok).toBe(false);
    expect(result.brokenSeq).toBe(3);
    expect(result.message).toMatch(/removed/);
  });

  it('editing an entry in place is detected', () => {
    seed();
    const entries = readAuditLog(file).entries;
    // Rewrite history: it was alice who redacted, not bob.
    rewrite([entries[0]!, entries[1]!, { ...entries[2]!, actor: 'alice@host' }]);

    const result = verifyAuditLog(readAuditLog(file));
    expect(result.ok).toBe(false);
    expect(result.brokenSeq).toBe(3);
    expect(result.message).toMatch(/edited after the fact/);
  });

  it('a forged entry appended without the previous hash is detected', () => {
    seed();
    const forged = {
      seq: 4,
      at: new Date().toISOString(),
      actor: 'nobody',
      action: 'read' as const,
      subject: 'run-1',
      outcome: 'ok' as const,
      prevHash: 'deadbeef',
      hash: 'deadbeef',
    };
    appendFileSync(file, JSON.stringify(forged) + '\n');

    const result = verifyAuditLog(readAuditLog(file));
    expect(result.ok).toBe(false);
    expect(result.brokenSeq).toBe(4);
  });

  it('LIMITATION: trimming the newest entries is NOT detectable from the file alone', () => {
    seed();
    const entries = readAuditLog(file).entries;
    const headBefore = entries[2]!.hash;

    // The attacker deletes only the last line — the one recording what they
    // just did. Nothing in a chain vouches for its own head, so what remains is
    // a shorter, perfectly valid log.
    rewrite([entries[0]!, entries[1]!]);

    const result = verifyAuditLog(readAuditLog(file));
    expect(result.ok).toBe(true); // <-- the honest, uncomfortable result
    expect(result.checked).toBe(2);

    // What DOES catch it: a head recorded earlier, somewhere else. This is why
    // verifyAuditLog reports lastHash and why the CLI offers --expect.
    expect(result.lastHash).not.toBe(headBefore);
  });

  it('re-hashing an edited entry still breaks the chain at the next one', () => {
    seed();
    const entries = readAuditLog(file).entries;
    // A smarter attacker recomputes the hash of the entry they edited. That
    // repairs the entry itself, but every later entry commits to the old hash.
    const { hash: _old, ...rest } = { ...entries[1]!, actor: 'someone-else' };
    const tampered: AuditEntry = { ...rest, hash: hashAuditEntry(rest) };
    rewrite([entries[0]!, tampered, entries[2]!]);

    const result = verifyAuditLog(readAuditLog(file));
    expect(result.ok).toBe(false);
    expect(result.brokenSeq).toBe(3); // the NEXT entry is where it shows
  });
});
