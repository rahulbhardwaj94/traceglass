import { createHash } from 'node:crypto';
import { hostname, userInfo } from 'node:os';
import { join } from 'node:path';
import { appendAudit, type AuditEvent } from '@traceglass/core';
import { dataDir } from './paths.js';

/** The chain-of-custody log for this data directory. */
export function auditPath(): string {
  return join(dataDir(), 'audit.jsonl');
}

/**
 * Who is acting, for a local invocation: the OS user and machine.
 *
 * This is an honest identifier, not an authenticated one — anyone who can run
 * the CLI can set `USER`. It answers "which account touched this evidence on
 * which box", which is what a local audit trail can truthfully claim. Real
 * authenticated identity arrives with SSO; the threat model says so plainly
 * rather than implying this is proof of a person.
 */
export function localActor(): string {
  let user = 'unknown';
  try {
    user = userInfo().username || 'unknown';
  } catch {
    /* container with no passwd entry — 'unknown' is the honest answer */
  }
  return `${user}@${hostname()}`;
}

/**
 * Who is acting, for a request to `serve`: a fingerprint of the bearer token
 * plus the client address.
 *
 * **The token itself is never written.** An audit log is read by more people
 * than the deployment secrets are, and a log that leaks the credential it
 * records would hand every reader the ability to impersonate every actor in
 * it. The fingerprint still lets you say "these forty reads were the same
 * client" and match it against the token you issued.
 */
export function tokenActor(token: string | undefined, address: string | undefined): string {
  const who = token
    ? `token:${createHash('sha256').update(token).digest('hex').slice(0, 16)}`
    : 'anonymous';
  return address ? `${who}@${address}` : who;
}

/**
 * Record an access.
 *
 * Failure behaviour is deliberately asymmetric, and the asymmetry is the whole
 * argument for this file existing:
 *
 * - For a **destructive** action (redact, prune) the caller must use
 *   `recordOrThrow`. If we cannot write down that evidence was destroyed, we
 *   must not destroy it — an unrecorded deletion is exactly what an audit trail
 *   exists to prevent.
 * - For a **read**, a failed append warns on stderr and lets the read proceed.
 *   Refusing to show an operator their own data because the log directory is
 *   read-only would be a self-inflicted outage, and the read is not the thing
 *   that damages the record.
 */
export function record(event: AuditEvent): void {
  try {
    appendAudit(auditPath(), event);
  } catch (e) {
    const why = e instanceof Error ? e.message.split('\n')[0] : String(e);
    console.error(`⚠ Could not write the audit entry for ${event.action} ${event.subject}: ${why}`);
  }
}

/** As `record`, but the caller wants the operation abandoned if it cannot be logged. */
export function recordOrThrow(event: AuditEvent): void {
  appendAudit(auditPath(), event);
}
