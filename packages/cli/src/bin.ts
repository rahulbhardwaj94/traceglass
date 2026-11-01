#!/usr/bin/env node
import {
  appendFileSync,
  existsSync,
  readFileSync,
  readdirSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Command } from 'commander';
import {
  RunStore,
  ingestAndFinalize,
  ingestClaudeCodeAndFinalize,
  discoverSessions,
  findSession,
  readSessionRecords,
  renderReport,
  verifyRunFull,
  readJournal,
  finalizeJournal,
  listLiveRecordings,
  findLiveRecording,
  liveRunFromJournal,
  createEnvelope,
  parseEvidence,
  parsePolicy,
  evaluatePolicy,
  diffRuns,
  readAuditLog,
  verifyAuditLog,
  type LeafDiff,
  type RunDiff,
  type StepDiff,
  redactRun,
  redactLegacyRun,
  patternsByName,
  DEFAULT_PATTERNS,
  type Policy,
  type Run,
  type SessionInfo,
} from '@traceglass/core';
import { dataDir, storePath } from './paths.js';
import { DEFAULT_BODY_LIMIT, DEFAULT_RATE_LIMIT, startServe, startServer } from './server.js';
import { openBrowser } from './open-browser.js';
import { generateKeys, maybeSign } from './keys.js';
import { auditPath, localActor, record, recordOrThrow } from './audit-log.js';
import {
  FileAnchorSink,
  Rfc3161AnchorSink,
  SigstoreAnchorSink,
  anchorRecordForRun,
  defaultAnchorsPath,
  readAnchorFile,
  verifyRunAgainstAnchors,
  type AnchorCheck,
  type AnchorSink,
} from './anchors.js';
import { sweepSessions } from './watch.js';

const program = new Command();
program
  .name('traceglass')
  .description('Flight recorder & tamper-evident audit dashboard for autonomous agents')
  .version('1.1.0');

function openStore(): RunStore {
  return new RunStore(storePath());
}

/** Reduce any thrown error (incl. Zod) to a single clear, in-voice line. */
function friendly(e: unknown): string {
  if (
    e &&
    typeof e === 'object' &&
    'issues' in e &&
    Array.isArray((e as { issues: unknown[] }).issues)
  ) {
    const issue = (e as { issues: Array<{ path: Array<string | number>; message: string }> })
      .issues[0];
    if (issue) return `invalid trace at "${issue.path.join('.') || '(root)'}" — ${issue.message}`;
  }
  return e instanceof Error ? (e.message.split('\n')[0] ?? e.message) : String(e);
}

function die(message: string): never {
  console.error(`✗ ${message}`);
  process.exit(1);
}

/**
 * Parse a numeric flag (or its env fallback), refusing junk loudly. A limit
 * silently coerced to NaN would leave the operator believing a cap is in place.
 */
function numericOption(
  raw: string | undefined,
  flag: string,
  bounds: { min: number },
): number | undefined {
  if (raw === undefined || raw === '') return undefined;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < bounds.min) {
    return die(`${flag} must be a number ≥ ${bounds.min} (got "${raw}").`);
  }
  return value;
}

/** Render a byte count for humans reading vacuum output. */
function humanBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/** Ingest a trace file into the store (idempotent on a run id already present). */
function ingestFile(store: RunStore, file: string): Run {
  const path = resolve(file);
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8');
  } catch {
    return die(`Cannot read file: ${file}`);
  }
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    return die(`${file} is not valid JSON.`);
  }
  let run: Run;
  try {
    run = maybeSign(ingestAndFinalize(json));
  } catch (e) {
    return die(`Could not read a run from ${file}: ${friendly(e)}`);
  }
  const existing = store.getRun(run.id);
  if (existing) {
    console.log(`Run "${run.id}" already ingested; re-opening the stored record.`);
    return existing;
  }
  store.saveRun(run);
  console.log(`Ingested run "${run.id}" (${run.totals.steps} steps).`);
  return run;
}

/** Ingest a Claude Code session into the store (idempotent on its run id). */
function ingestSession(store: RunStore, session: SessionInfo): Run {
  let run: Run;
  try {
    run = maybeSign(
      ingestClaudeCodeAndFinalize(readSessionRecords(session.file), {
        name: session.firstPrompt,
      }),
    );
  } catch (e) {
    return die(`Could not read session "${session.id}": ${friendly(e)}`);
  }
  const existing = store.getRun(run.id);
  if (existing) {
    console.log(`Session "${session.id}" already ingested; re-opening the stored record.`);
    return existing;
  }
  store.saveRun(run);
  console.log(`Ingested session "${session.id}" (${run.totals.steps} steps).`);
  return run;
}

/**
 * Serve the dashboard. With a runId, deep-links to that run; without one, boots
 * the session-picker landing screen (?picker=1).
 */
async function serveAndOpen(
  store: RunStore,
  runId: string | null,
  shouldOpen: boolean,
): Promise<void> {
  const server = await startServer(store);
  const target = runId
    ? `${server.url}/?run=${encodeURIComponent(runId)}`
    : `${server.url}/?picker=1`;
  console.log(`\n  traceglass dashboard → ${target}\n`);
  console.log('  Press Ctrl+C to stop.\n');
  if (shouldOpen) openBrowser(target);

  const shutdown = () => {
    server.close().finally(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

program
  .command('open')
  .description(
    'Ingest a trace file or Claude Code session (or re-open a stored run) and launch the dashboard',
  )
  .argument('[trace-file]', 'path to an OTel or native trace JSON file')
  .option('--id <runId>', 're-open an already-ingested run by id')
  .option(
    '--session <id>',
    'ingest + replay a Claude Code session by id (see `traceglass sessions`)',
  )
  .option('--no-open', 'do not auto-open the browser')
  .action(
    async (
      traceFile: string | undefined,
      opts: { id?: string; session?: string; open: boolean },
    ) => {
      const store = openStore();
      let runId: string | null = null;
      if (opts.id) {
        const run = store.getRun(opts.id);
        if (!run) {
          console.error(`No stored run with id "${opts.id}". Use \`traceglass list\`.`);
          process.exit(1);
        }
        runId = run.id;
      } else if (opts.session) {
        const session = findSession(opts.session);
        if (!session) {
          console.error(
            `No Claude Code session with id "${opts.session}". Use \`traceglass sessions\`.`,
          );
          process.exit(1);
        }
        runId = ingestSession(store, session).id;
      } else if (traceFile) {
        runId = ingestFile(store, traceFile).id;
      } else {
        // No target → boot the session picker landing screen.
        console.log('  No run specified — opening the session picker.');
      }
      await serveAndOpen(store, runId, opts.open);
    },
  );

program
  .command('sessions')
  .description('List discovered Claude Code sessions you can replay')
  .action(() => {
    const sessions = discoverSessions();
    if (sessions.length === 0) {
      console.log('No Claude Code sessions found under ~/.claude/projects.');
      return;
    }
    for (const s of sessions) {
      const when = s.endedAt ? s.endedAt.slice(0, 16).replace('T', ' ') : '—';
      const label = s.firstPrompt.length > 60 ? `${s.firstPrompt.slice(0, 57)}…` : s.firstPrompt;
      console.log(`${s.id}\t${when}\t${s.messageCount} msgs\t${s.project}\t${label}`);
    }
    console.log('\n  Replay one with: traceglass open --session <id>');
  });

program
  .command('demo')
  .description(
    'Open the dashboard on a bundled sample run (a collections agent stuck in a tool loop)',
  )
  .option('--no-open', 'do not auto-open the browser')
  .action(async (opts: { open: boolean }) => {
    const demoTrace = join(dirname(fileURLToPath(import.meta.url)), 'demo-trace.json');
    const store = openStore();
    const run = ingestFile(store, demoTrace);
    console.log(
      '  Tip: scrub the timeline to the loop, then run `traceglass verify` to see the hash chain.',
    );
    await serveAndOpen(store, run.id, opts.open);
  });

/**
 * Resolve a verify/report target: a local file path wins over a stored runId
 * (evidence files are self-contained — no store or keys needed to check them).
 */
function loadRunOrEvidence(store: RunStore, arg: string): Run {
  const asFile = resolve(arg);
  if (existsSync(asFile)) {
    try {
      return parseEvidence(JSON.parse(readFileSync(asFile, 'utf8')));
    } catch (e) {
      return die(`Could not read evidence from ${arg}: ${friendly(e)}`);
    }
  }
  const run = store.getRun(arg);
  if (!run) return die(`No stored run with id "${arg}" and no such file.`);
  return run;
}

/** Read a PEM trust-material file, dying with a clear message if unreadable. */
function readPem(file: string | undefined, label: string): string | undefined {
  if (!file) return undefined;
  try {
    return readFileSync(resolve(file), 'utf8');
  } catch {
    return die(`Cannot read ${label}: ${file}`);
  }
}

/**
 * Check a run against its anchor records. Returns null when the operator did
 * not ask for anchor checking — no anchors file is read unless requested.
 */
function checkAnchors(
  run: Run,
  opts: { anchors?: string; tsaCert?: string; rekorKey?: string },
): { check: AnchorCheck; fileOk: boolean; fileProblems: string[] } | null {
  if (!opts.anchors) return null;
  const path = resolve(opts.anchors);
  if (!existsSync(path)) return die(`No anchors file at ${opts.anchors}.`);
  const file = readAnchorFile(path);
  const fileProblems = [
    ...file.malformed.map((m) => `anchors file line ${m.line}: ${m.reason}`),
    ...file.chainBreaks.map((c) => `anchors file line ${c.line}: ${c.reason}`),
  ];
  const check = verifyRunAgainstAnchors(run, file.records, {
    tsaCertPem: readPem(opts.tsaCert, '--tsa-cert'),
    rekorKeyPem: readPem(opts.rekorKey, '--rekor-key'),
  });
  return { check, fileOk: file.ok, fileProblems };
}

program
  .command('verify')
  .description(
    'Verify a stored run or a .tgev evidence file (chain + signature); exit 1 if tampered',
  )
  .argument('<runId-or-file>', 'id of a stored run, or path to an exported evidence file')
  .option('--json', 'machine-readable JSON output (for CI)')
  .option(
    '--anchors <file>',
    'also check the run against its anchor records (see `traceglass anchor`)',
  )
  .option('--require-anchor', 'exit 1 if the run has no matching anchor record')
  .option(
    '--require-external',
    'exit 1 unless an anchor is proven against out-of-band trust material',
  )
  .option('--tsa-cert <file>', 'PEM of the expected TSA certificate (pins RFC 3161 anchors)')
  .option('--rekor-key <file>', "PEM of the transparency log's public key (pins Rekor anchors)")
  .action(
    (
      arg: string,
      opts: {
        json?: boolean;
        anchors?: string;
        requireAnchor?: boolean;
        requireExternal?: boolean;
        tsaCert?: string;
        rekorKey?: string;
      },
    ) => {
      const store = openStore();
      const run = loadRunOrEvidence(store, arg);
      const result = verifyRunFull(run);
      const anchors = checkAnchors(run, opts);

      // An anchor that disagrees, or a tampered anchors file, is a hard failure.
      let ok = result.ok;
      if (anchors) {
        if (!anchors.check.ok || !anchors.fileOk) ok = false;
        if (opts.requireAnchor && !anchors.check.matched) ok = false;
        if (opts.requireExternal && anchors.check.strength !== 'external') ok = false;
      } else if (opts.requireAnchor || opts.requireExternal) {
        store.close();
        return die('--require-anchor/--require-external need --anchors <file>.');
      }

      if (opts.json) {
        console.log(
          JSON.stringify(
            {
              runId: run.id,
              ...result,
              // Overrides result.ok deliberately: an anchor mismatch fails the
              // whole verification even when the chain and signature are fine.
              ok,
              ...(anchors
                ? {
                    anchor: anchors.check,
                    anchorsFile: { ok: anchors.fileOk, problems: anchors.fileProblems },
                  }
                : {}),
            },
            null,
            2,
          ),
        );
      } else {
        console.log(result.chain.message);
        console.log(result.signature.message);
        console.log(`runHash: ${result.chain.storedRunHash}`);
        if (!result.chain.ok) console.log(`expected: ${result.chain.expectedRunHash}`);
        if (anchors) {
          for (const line of anchors.check.messages) console.log(line);
          for (const p of anchors.fileProblems) console.log(`  ✗ ${p}`);
          for (const p of anchors.check.problems) console.log(`  ✗ ${p}`);
          if (anchors.check.provenExistedBy) {
            console.log(`  This record provably existed by ${anchors.check.provenExistedBy}.`);
          }
          if (opts.requireAnchor && !anchors.check.matched) {
            console.log('  ✗ --require-anchor: no matching anchor record.');
          }
          if (opts.requireExternal && anchors.check.strength !== 'external') {
            console.log(
              `  ✗ --require-external: strongest anchor is "${anchors.check.strength}", not bound to out-of-band trust material.`,
            );
          }
        }
      }
      store.close();
      if (!ok) process.exit(1);
    },
  );

program
  .command('check')
  .description(
    'Check a stored run or .tgev file against a guardrail policy; exit 1 on any violation',
  )
  .argument('<runId-or-file>', 'id of a stored run, or path to an exported evidence file')
  .requiredOption('-p, --policy <file>', 'policy JSON file (see README for the rule set)')
  .option('--json', 'machine-readable JSON output (for CI)')
  .action((arg: string, opts: { policy: string; json?: boolean }) => {
    const store = openStore();
    const run = loadRunOrEvidence(store, arg);
    let policy;
    try {
      policy = parsePolicy(JSON.parse(readFileSync(resolve(opts.policy), 'utf8')));
    } catch (e) {
      return die(`Could not read policy ${opts.policy}: ${friendly(e)}`);
    }
    // A policy verdict is only meaningful over an authentic record, so
    // integrity (chain + signature) is checked alongside the rules.
    const integrity = verifyRunFull(run);
    const result = evaluatePolicy(run, policy);
    const ok = integrity.ok && result.ok;
    if (opts.json) {
      console.log(JSON.stringify({ runId: run.id, ok, integrity, policy: result }, null, 2));
    } else {
      console.log(integrity.chain.message);
      console.log(integrity.signature.message);
      const name = result.policyName ? ` "${result.policyName}"` : '';
      if (result.ok) {
        console.log(`Policy${name}: PASS — no violations.`);
      } else {
        console.log(`Policy${name}: FAIL — ${result.violations.length} violation(s):`);
        for (const v of result.violations) {
          console.log(`  ✗ [${v.rule}] ${v.message}`);
        }
      }
    }
    store.close();
    if (!ok) process.exit(1);
  });

/* ── `diff` rendering ─────────────────────────────────────────────────────── */

/** One-line form of a payload value, safe for a terminal. */
function preview(value: unknown, max = 56): string {
  const text = (JSON.stringify(value) ?? 'undefined').replace(/\s+/g, ' ');
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function money(currency: string, amount: number): string {
  return `${currency} ${amount.toFixed(2)}`;
}

/** Signed delta, always explicit about direction: "+0.50", "-0.50". */
function signedFixed(value: number): string {
  return value > 0 ? `+${value.toFixed(2)}` : value.toFixed(2);
}

function signedInt(value: number): string {
  return value > 0 ? `+${value}` : String(value);
}

function stepPosition(diff: StepDiff): string {
  const a = diff.aIndex === null ? '#—' : `#${diff.aIndex}`;
  const b = diff.bIndex === null ? '#—' : `#${diff.bIndex}`;
  return `${a} → ${b}`;
}

function leafLine(leaf: LeafDiff): string {
  switch (leaf.status) {
    case 'changed':
      return `~ ${leaf.path}  ${preview(leaf.a)} → ${preview(leaf.b)}`;
    case 'added':
      return `+ ${leaf.path}  ${leaf.redactedOn ? '(redacted)' : preview(leaf.b)}`;
    case 'removed':
      return `- ${leaf.path}  ${leaf.redactedOn ? '(redacted)' : preview(leaf.a)}`;
    default: {
      const where =
        leaf.redactedOn === 'both' ? 'both records' : leaf.redactedOn === 'a' ? 'A' : 'B';
      return `⊘ ${leaf.path}  redacted on ${where} — not comparable`;
    }
  }
}

/** Print one run's header block: what it is, and whether it is authentic. */
function printDiffSide(
  label: 'A' | 'B',
  side: RunDiff['a'],
  totals: { cost: number; tokens: number },
  integrity: ReturnType<typeof verifyRunFull>,
): void {
  console.log(`  ${label}  ${side.id}  "${side.name}"`);
  console.log(
    `     ${side.steps} steps · ${money(side.currency, totals.cost)} · ${totals.tokens} tokens` +
      ` · tgcanon/${side.hashVersion} · ${side.signed ? 'signed' : 'unsigned'}`,
  );
  if (integrity.ok) {
    console.log('     ✓ chain intact');
  } else {
    console.log(`     ✗ ${integrity.chain.message}`);
    console.log(`     ✗ ${integrity.signature.message}`);
  }
}

const MAX_LEAF_LINES = 12;

function renderDiff(d: RunDiff, showAll: boolean): void {
  console.log('');
  const s = d.summary;
  if (d.equivalent) {
    console.log(`  No differences — ${s.same} step(s) match, in order.`);
  } else {
    console.log(
      `  Steps: ${s.same} same · ${s.changed} changed · ${s.added} added · ${s.removed} removed · ${s.moved} moved`,
    );
  }
  const cost = d.totals.cost;
  console.log(
    `  Cost:   ${money(d.currency.a, cost.a)} → ${money(d.currency.b, cost.b)}` +
      (cost.delta === null ? '  (no delta across currencies)' : `  (${signedFixed(cost.delta)})`),
  );
  const tokens = d.totals.tokens;
  console.log(`  Tokens: ${tokens.a} → ${tokens.b}  (${signedInt(tokens.delta)})`);

  const shown = d.steps.filter(
    (step) => showAll || step.kind !== 'same' || step.moved || step.incomparableLeaves > 0,
  );
  if (shown.length > 0) console.log('');
  for (const step of shown) {
    const mark =
      step.kind === 'added'
        ? '+'
        : step.kind === 'removed'
          ? '-'
          : step.kind === 'changed'
            ? '~'
            : step.moved
              ? '↕'
              : ' ';
    console.log(
      `  ${mark} ${stepPosition(step).padEnd(11)} ${step.label}${step.moved ? '   (moved)' : ''}`,
    );

    for (const field of step.fields) {
      console.log(`        ${field.field.padEnd(8)} ${field.a ?? '—'} → ${field.b ?? '—'}`);
    }
    if (step.cost.delta === null ? step.cost.a !== step.cost.b : step.cost.delta !== 0) {
      const suffix = step.cost.delta === null ? '' : `  (${signedFixed(step.cost.delta)})`;
      console.log(
        `        cost     ${money(d.currency.a, step.cost.a)} → ${money(d.currency.b, step.cost.b)}${suffix}`,
      );
    }
    if (step.tokens.delta !== 0) {
      console.log(
        `        tokens   ${step.tokens.a} → ${step.tokens.b}  (${signedInt(step.tokens.delta)})`,
      );
    }
    for (const leaf of step.leaves.slice(0, MAX_LEAF_LINES)) {
      console.log(`        ${leafLine(leaf)}`);
    }
    if (step.leaves.length > MAX_LEAF_LINES) {
      console.log(
        `        … and ${step.leaves.length - MAX_LEAF_LINES} more leaf difference(s) (--json for all)`,
      );
    }
    if (step.leaves.length === 0 && step.incomparableLeaves > 0) {
      console.log(
        `        ⊘ ${step.incomparableLeaves} redacted leaf value(s) in this step — not comparable`,
      );
    }
  }

  const tools = d.tools.filter((t) => showAll || t.delta !== 0);
  if (tools.length > 0) {
    console.log('\n  Tools');
    const width = Math.max(...tools.map((t) => t.toolName.length));
    for (const tool of tools) {
      const mark = tool.delta > 0 ? '+' : tool.delta < 0 ? '-' : ' ';
      console.log(
        `    ${mark} ${tool.toolName.padEnd(width)}  ${tool.a} → ${tool.b}` +
          (tool.delta === 0 ? '' : `  (${signedInt(tool.delta)})`),
      );
    }
  }

  const { appeared, cleared } = d.warnings;
  if (appeared.length > 0 || cleared.length > 0) {
    console.log('\n  Warnings');
    for (const w of appeared) console.log(`    ⚠ appeared  ${w.kind}: ${w.message}`);
    for (const w of cleared) console.log(`    ✓ cleared   ${w.kind}: ${w.message}`);
  }

  if (d.caveats.length > 0) {
    console.log('\n  What this diff cannot tell you');
    for (const caveat of d.caveats) console.log(`    ! ${caveat.message}`);
  }
  console.log('');
}

program
  .command('diff')
  .description(
    'Compare two runs or .tgev files: steps added, removed, reordered or altered, and where cost moved',
  )
  .argument('<a>', 'baseline: id of a stored run, or path to an exported evidence file')
  .argument('<b>', 'candidate: id of a stored run, or path to an exported evidence file')
  .option('--json', 'machine-readable JSON output (for CI)')
  .option('--all', 'also list steps and tools that did not change')
  .option('--fail-on-change', 'exit 1 if anything changed (regression gate for CI)')
  .action(
    (
      argA: string,
      argB: string,
      opts: { json?: boolean; all?: boolean; failOnChange?: boolean },
    ) => {
      const store = openStore();
      const runA = loadRunOrEvidence(store, argA);
      const runB = loadRunOrEvidence(store, argB);
      store.close();

      // A diff is only meaningful over authentic records, so both are verified
      // alongside it — the same reasoning as `check`.
      const integrityA = verifyRunFull(runA);
      const integrityB = verifyRunFull(runB);
      const diff = diffRuns(runA, runB);
      const ok = integrityA.ok && integrityB.ok && (opts.failOnChange !== true || diff.equivalent);

      if (opts.json) {
        console.log(
          JSON.stringify({ ok, integrity: { a: integrityA, b: integrityB }, diff }, null, 2),
        );
      } else {
        console.log('');
        printDiffSide(
          'A',
          diff.a,
          { cost: diff.totals.cost.a, tokens: diff.totals.tokens.a },
          integrityA,
        );
        printDiffSide(
          'B',
          diff.b,
          { cost: diff.totals.cost.b, tokens: diff.totals.tokens.b },
          integrityB,
        );
        renderDiff(diff, opts.all === true);
        if (opts.failOnChange === true && !diff.equivalent) {
          console.log('  ✗ --fail-on-change: this run differs from the baseline.\n');
        }
      }
      if (!ok) process.exit(1);
    },
  );

program
  .command('search')
  .description('Search every stored run for text in step labels, tools, and payloads')
  .argument('<text>', 'text to find (case-insensitive)')
  .option('--limit <n>', 'maximum hits to return', '50')
  .option('--json', 'machine-readable JSON output')
  .action((text: string, opts: { limit: string; json?: boolean }) => {
    const store = openStore();
    const hits = store.searchRuns(text, { limit: Number(opts.limit) || 50 });
    if (opts.json) {
      console.log(JSON.stringify(hits, null, 2));
    } else if (hits.length === 0) {
      console.log(`No steps matching "${text}".`);
    } else {
      for (const h of hits) {
        console.log(`${h.runId}\tstep #${h.stepIndex} (${h.stepType})\t${h.label}`);
        console.log(`  ${h.snippet}`);
      }
      console.log(`\n${hits.length} hit(s). Replay a run with: traceglass open --id <runId>`);
    }
    store.close();
  });

program
  .command('report')
  .description('Write a standalone HTML audit report for a stored run or a .tgev evidence file')
  .argument('<runId-or-file>', 'id of a stored run, or path to an exported evidence file')
  .requiredOption('-o, --out <file>', 'output HTML file path')
  .action((arg: string, opts: { out: string }) => {
    const store = openStore();
    const run = loadRunOrEvidence(store, arg);
    writeFileSync(resolve(opts.out), renderReport(run));
    console.log(`Wrote audit report → ${opts.out}`);
    store.close();
  });

program
  .command('list')
  .description('List ingested runs')
  .action(() => {
    const store = openStore();
    const runs = store.listRuns();
    if (runs.length === 0) {
      console.log('No runs ingested yet. Try: traceglass open <trace-file>');
    } else {
      for (const r of runs) {
        console.log(
          `${r.id}\t${r.status}\t${r.steps} steps\t${r.currency} ${r.cost.toFixed(2)}\t${r.name}`,
        );
      }
    }
    store.close();
  });

program
  .command('serve')
  .description('Run as a collector: fixed port, authenticated ingest API, optional retention')
  .option('--port <port>', 'port to listen on', '4318')
  .option('--host <host>', 'host to bind (non-loopback requires a token)', '127.0.0.1')
  .option('--token <token>', 'bearer token for ingest (or set TRACEGLASS_TOKEN)')
  .option(
    '--retain <days>',
    'delete runs older than this many days (audited); default: keep forever',
  )
  .option(
    '--body-limit <mib>',
    'largest accepted request body in MiB (or set TRACEGLASS_BODY_LIMIT)',
  )
  .option(
    '--rate-limit <n>',
    'ingest requests per minute per client, 0 to disable (or set TRACEGLASS_RATE_LIMIT)',
  )
  .action(
    async (opts: {
      port: string;
      host: string;
      token?: string;
      retain?: string;
      bodyLimit?: string;
      rateLimit?: string;
    }) => {
      const store = openStore();
      const token = opts.token ?? process.env.TRACEGLASS_TOKEN;
      const retainDays = opts.retain !== undefined ? Number(opts.retain) : null;
      if (retainDays !== null && (!Number.isFinite(retainDays) || retainDays <= 0)) {
        return die('--retain must be a positive number of days.');
      }

      const bodyLimitMib = numericOption(
        opts.bodyLimit ?? process.env.TRACEGLASS_BODY_LIMIT,
        '--body-limit',
        { min: 1 },
      );
      const rateLimit = numericOption(
        opts.rateLimit ?? process.env.TRACEGLASS_RATE_LIMIT,
        '--rate-limit',
        { min: 0 },
      );
      const bodyLimit = bodyLimitMib !== undefined ? bodyLimitMib * 1024 * 1024 : undefined;

      const sweep = () => {
        if (retainDays === null) return;
        const cutoff = new Date(Date.now() - retainDays * 24 * 60 * 60 * 1000).toISOString();
        const pruned = store.pruneOlderThan(cutoff);
        if (pruned.length > 0) {
          // One chained entry per deleted run: retention removes whole records,
          // so each deletion needs its own line an auditor can point at.
          for (const p of pruned) {
            record({
              actor: localActor(),
              action: 'prune',
              subject: p.id,
              outcome: 'ok',
              detail: { reason: 'retention', retainDays, runHash: p.runHash, name: p.name },
            });
          }
          console.log(
            `Retention: pruned ${pruned.length} run(s) older than ${retainDays}d (audited → ${auditPath()}).`,
          );
        }
      };

      let server;
      try {
        server = await startServe(store, {
          port: Number(opts.port),
          host: opts.host,
          token,
          signer: maybeSign,
          ...(bodyLimit !== undefined ? { bodyLimit } : {}),
          ...(rateLimit !== undefined ? { rateLimit } : {}),
        });
      } catch (e) {
        return die(friendly(e));
      }
      sweep();
      const timer = retainDays !== null ? setInterval(sweep, 6 * 60 * 60 * 1000) : null;

      const effectiveBodyLimit = bodyLimit ?? DEFAULT_BODY_LIMIT;
      const effectiveRateLimit = rateLimit ?? DEFAULT_RATE_LIMIT;

      console.log(`\n  traceglass collector → ${server.url}`);
      console.log(`  Dashboard: ${server.url}/?picker=1`);
      console.log(`  Ingest:    curl -X POST ${server.url}/api/ingest \\`);
      console.log(
        `               -H 'content-type: application/json' ${token ? `-H "Authorization: Bearer $TRACEGLASS_TOKEN" ` : ''}\\`,
      );
      console.log(`               --data @trace.json`);
      console.log(`  OTLP/HTTP: POST ${server.url}/v1/traces`);
      console.log(
        `  Auth:      ${token ? 'bearer token required on POST' : 'loopback only, no token set'}`,
      );
      console.log(
        `  Retention: ${retainDays !== null ? `${retainDays} days (audited deletions)` : 'keep forever'}`,
      );
      console.log(
        `  Limits:    ${(effectiveBodyLimit / (1024 * 1024)).toFixed(0)} MiB per request · ${
          effectiveRateLimit > 0
            ? `${effectiveRateLimit} ingests/min per client`
            : 'rate limiting OFF'
        }\n`,
      );
      console.log('  Press Ctrl+C to stop.\n');

      const shutdown = () => {
        if (timer) clearInterval(timer);
        server.close().finally(() => process.exit(0));
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
    },
  );

program
  .command('tail')
  .description('Watch a recording live as it happens — steps, cost, and warnings stream in')
  .argument('[runId]', 'run to follow (default: the most recently active recording)')
  .option('--interval <ms>', 'poll interval in milliseconds', '500')
  .option('--list', 'list in-progress recordings and exit')
  .action(async (runId: string | undefined, opts: { interval: string; list?: boolean }) => {
    if (opts.list) {
      const live = listLiveRecordings();
      if (live.length === 0) {
        console.log('No recordings in progress.');
        return;
      }
      for (const r of live) {
        console.log(`${r.runId}\t${r.steps} steps\t${r.updatedAt}\t${r.name}`);
      }
      return;
    }

    const initial = runId ? findLiveRecording(runId) : listLiveRecordings()[0];
    if (!initial) {
      return die(
        runId
          ? `No recording in progress with id "${runId}". Use \`traceglass tail --list\`.`
          : 'No recordings in progress. Start one with the SDK, then tail it.',
      );
    }

    const target = initial.runId;
    console.log(`\n  ▸ tailing "${initial.name}" (${target})\n`);
    let printed = 0;
    let warned = new Set<string>();
    const intervalMs = Math.max(100, Number(opts.interval) || 500);

    const render = (): boolean => {
      const live = findLiveRecording(target);
      if (!live) {
        // Journal gone: the run finalized and moved into the store.
        const store = openStore();
        const stored = store.getRun(target);
        store.close();
        if (stored) {
          console.log(
            `\n  ● run ${stored.status} — ${stored.totals.steps} steps, ${stored.currency} ${stored.totals.cost.toFixed(2)}, ${stored.totals.tokens} tokens`,
          );
          console.log(
            `    anchor ${stored.runHash.slice(0, 16)}…${stored.signature ? ' · signed' : ''}`,
          );
          console.log(`    replay: traceglass open --id ${target}\n`);
        } else {
          console.log('\n  ● recording ended.\n');
        }
        return false;
      }
      let run;
      try {
        run = liveRunFromJournal(readJournal(live.file));
      } catch {
        return true; // mid-write; try again next tick
      }
      for (const step of run.steps.slice(printed)) {
        const cost = step.cost > 0 ? ` ${run.currency} ${step.cost.toFixed(2)}` : '';
        const tok = step.tokens > 0 ? ` ${step.tokens}tok` : '';
        console.log(
          `  ${String(step.index).padStart(3)} ${step.type.padEnd(14)} ${step.label}${cost}${tok}`,
        );
      }
      printed = run.steps.length;
      for (const w of run.warnings) {
        const key = `${w.kind}:${w.stepIds.join(',')}`;
        if (warned.has(key)) continue;
        warned.add(key);
        console.log(`  ⚠ ${w.kind.toUpperCase()}: ${w.message}`);
      }
      return true;
    };

    render();
    await new Promise<void>((resolve) => {
      const timer = setInterval(() => {
        if (!render()) {
          clearInterval(timer);
          resolve();
        }
      }, intervalMs);
      const stop = () => {
        clearInterval(timer);
        console.log('\n  (stopped tailing; the recording continues)\n');
        resolve();
      };
      process.on('SIGINT', stop);
      process.on('SIGTERM', stop);
    });
  });

program
  .command('watch')
  .description(
    'Continuously turn finished Claude Code sessions into signed, policy-checked evidence',
  )
  .option('--dir <dir>', 'Claude Code projects dir (default: ~/.claude/projects)')
  .option('--interval <secs>', 'seconds between sweeps', '30')
  .option('--settle <secs>', 'ingest a session only after this long without changes', '60')
  .option('--policy <file>', 'check each new run against this guardrail policy')
  .option('--anchor', 'append each new run to the anchors file')
  .option('--once', 'run a single sweep and exit; exits 1 if any policy violation was found')
  .action(
    async (opts: {
      dir?: string;
      interval: string;
      settle: string;
      policy?: string;
      anchor?: boolean;
      once?: boolean;
    }) => {
      const store = openStore();
      let policy: Policy | undefined;
      if (opts.policy) {
        try {
          policy = parsePolicy(JSON.parse(readFileSync(resolve(opts.policy), 'utf8')));
        } catch (e) {
          return die(`Could not read policy ${opts.policy}: ${friendly(e)}`);
        }
      }
      const settleMs = Math.max(0, Number(opts.settle)) * 1000;
      const sweep = () =>
        sweepSessions(store, {
          dir: opts.dir,
          settleMs,
          policy,
          anchor: opts.anchor,
          log: (line) => console.log(`  ${line}`),
        });

      if (opts.once) {
        const result = await sweep();
        console.log(
          `Sweep done: ${result.ingested.length} session(s) recorded, ${result.skipped} skipped, ${result.violations} policy violation(s).`,
        );
        store.close();
        if (result.violations > 0) process.exit(1);
        return;
      }

      const intervalMs = Math.max(5, Number(opts.interval)) * 1000;
      console.log('\n  traceglass watch — every finished Claude Code session becomes evidence.');
      console.log(
        `  Sweeping every ${intervalMs / 1000}s (settle ${settleMs / 1000}s)${policy ? ' · policy checks on' : ''}${opts.anchor ? ' · anchoring on' : ''}.`,
      );
      console.log('  Press Ctrl+C to stop.\n');
      await sweep();
      const timer = setInterval(() => void sweep(), intervalMs);
      const shutdown = () => {
        clearInterval(timer);
        store.close();
        process.exit(0);
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
    },
  );

program
  .command('recover')
  .description(
    'Finalize orphaned recording journals (crashed SDK runs) into stored, verifiable runs',
  )
  .action(() => {
    const journalDir = join(dataDir(), 'journal');
    if (!existsSync(journalDir)) {
      console.log('No journals to recover.');
      return;
    }
    const files = readdirSync(journalDir).filter((f) => f.endsWith('.jsonl'));
    if (files.length === 0) {
      console.log('No journals to recover.');
      return;
    }
    const store = openStore();
    let recovered = 0;
    for (const f of files) {
      const file = join(journalDir, f);
      try {
        const contents = readJournal(file);
        if (store.getRun(contents.meta.id)) {
          console.log(`Journal ${f}: run already stored; removing journal.`);
          unlinkSync(file);
          continue;
        }
        const run = maybeSign(finalizeJournal(contents));
        store.saveRun(run);
        unlinkSync(file);
        recovered += 1;
        console.log(
          `Recovered "${run.id}" (${run.totals.steps} steps, status ${run.status}${run.status === 'failed' ? ' — recording did not end cleanly' : ''}).`,
        );
      } catch (e) {
        console.error(`✗ Journal ${f}: ${friendly(e)} (left in place)`);
      }
    }
    console.log(`Recovered ${recovered} run(s).`);
    store.close();
  });

program
  .command('keygen')
  .description('Generate a local Ed25519 signing keypair; new ingests are signed automatically')
  .option('--force', 'replace an existing keypair')
  .action((opts: { force?: boolean }) => {
    let result: ReturnType<typeof generateKeys>;
    try {
      result = generateKeys({ force: opts.force });
    } catch (e) {
      return die(friendly(e));
    }
    console.log(`Generated Ed25519 signing key (keyId ${result.keyId}).`);
    console.log(`Public key: ${result.publicKeyFile}`);
    if (result.ownerOnly) {
      console.log('New runs will be signed at ingest. The private key stays local (mode 0600).');
    } else {
      console.log('New runs will be signed at ingest. The private key stays local.');
      console.log(
        `⚠ This filesystem does not enforce owner-only permissions, so ${result.privateKeyFile}\n` +
          '  is readable by other accounts on this machine. Anyone who reads it can sign runs\n' +
          '  that verify as yours. Restrict it yourself, or keep signing keys off shared hosts.',
      );
    }
  });

program
  .command('redact')
  .description(
    'Irreversibly remove sensitive values from a stored run — the hash chain and signature still verify',
  )
  .argument('<runId>', 'id of a stored run')
  .option('--path <path...>', 'leaf path(s) to remove, e.g. "input.ssn" or "<stepId>#input.ssn"')
  .option(
    '--pattern <name...>',
    `built-in detector(s): ${DEFAULT_PATTERNS.map((p) => p.name).join(', ')}`,
  )
  .option('--reason <text>', 'recorded in the redaction audit trail')
  .option('--legacy', 're-chain + re-sign a pre-0.6 run (weaker guarantee — see docs)')
  .option('--yes', 'actually perform the redaction (without this, it is a dry run)')
  .option('--json', 'machine-readable output')
  .action(
    (
      runId: string,
      opts: {
        path?: string[];
        pattern?: string[];
        reason?: string;
        legacy?: boolean;
        yes?: boolean;
        json?: boolean;
      },
    ) => {
      const store = openStore();
      const run = store.getRun(runId);
      if (!run) return die(`No stored run with id "${runId}".`);
      if (!opts.path && !opts.pattern) {
        return die('Nothing to redact — pass --path and/or --pattern.');
      }
      let patterns;
      try {
        patterns = opts.pattern ? patternsByName(opts.pattern) : undefined;
      } catch (e) {
        return die(friendly(e));
      }

      const redactOpts = {
        ...(opts.path ? { paths: opts.path } : {}),
        ...(patterns ? { patterns } : {}),
        ...(opts.reason !== undefined ? { reason: opts.reason } : {}),
      };

      let result;
      let previousRunHash: string | undefined;
      try {
        if (opts.legacy) {
          const legacy = redactLegacyRun(run, redactOpts);
          result = legacy;
          previousRunHash = legacy.previousRunHash;
        } else {
          result = redactRun(run, redactOpts);
        }
      } catch (e) {
        return die(friendly(e));
      }

      if (result.redacted.length === 0) {
        const uncommitted = !opts.legacy && run.steps.some((s) => !s.commitments);
        console.log(
          uncommitted
            ? `Nothing removed — this run was recorded before v0.6 and carries no commitments.\n  Re-run with --legacy to redact it by re-chaining and re-signing (weaker guarantee:\n  the anchor changes, so the original values can no longer be proven).`
            : 'Nothing matched — no values removed.',
        );
        store.close();
        return;
      }

      // Legacy re-chaining invalidates the old signature; re-sign the new chain.
      let finalRun = result.run;
      if (opts.legacy) finalRun = maybeSign({ ...finalRun, signature: undefined } as Run);

      const integrity = verifyRunFull(finalRun);

      if (opts.json) {
        console.log(
          JSON.stringify(
            {
              runId,
              dryRun: !opts.yes,
              legacy: Boolean(opts.legacy),
              redacted: result.redacted,
              runHashUnchanged: !opts.legacy && finalRun.runHash === run.runHash,
              ...(previousRunHash ? { previousRunHash, newRunHash: finalRun.runHash } : {}),
              integrity,
            },
            null,
            2,
          ),
        );
      } else {
        console.log(
          `${opts.yes ? 'Redacted' : 'DRY RUN — would redact'} ${result.redacted.length} value(s):`,
        );
        for (const path of result.redacted) console.log(`  - ${path}`);
        if (opts.legacy) {
          console.log(
            `\n  ! Legacy mode: this run was re-chained and re-signed.\n    anchor ${previousRunHash} -> ${finalRun.runHash}\n    A verifier can confirm the redacted record is intact and signed,\n    but can no longer prove what the original values were.`,
          );
        } else {
          console.log(
            `\n  Integrity anchor UNCHANGED (${finalRun.runHash.slice(0, 16)}…) — the chain and signature still verify.`,
          );
        }
        console.log(`  ${integrity.chain.message}`);
        console.log(`  ${integrity.signature.message}`);
        if (!opts.yes) console.log('\n  Re-run with --yes to apply. This cannot be undone.');
      }

      if (opts.yes) {
        if (!integrity.ok) {
          return die('Refusing to save: the redacted run does not verify. Nothing was changed.');
        }
        // Fail closed: record the destruction BEFORE performing it. If the log
        // cannot be written we must not destroy the values, because an
        // unrecorded erasure is precisely what this trail exists to prevent.
        try {
          recordOrThrow({
            actor: localActor(),
            action: 'redact',
            subject: runId,
            outcome: 'ok',
            detail: {
              paths: result.redacted,
              legacy: Boolean(opts.legacy),
              reason: opts.reason,
              runHash: finalRun.runHash,
            },
          });
        } catch (e) {
          return die(
            `Refusing to redact: the audit entry could not be written (${friendly(e)}). ` +
              'Nothing was destroyed. Fix the audit log first — an unrecorded erasure is worse than none.',
          );
        }
        store.replaceRedacted(finalRun);
      }
      store.close();
    },
  );

program
  .command('vacuum')
  .description(
    'Purge freed pages so redacted and pruned values cannot be read back out of the store file',
  )
  .option('--json', 'machine-readable output')
  .action((opts: { json?: boolean }) => {
    const store = openStore();
    let result;
    try {
      result = store.vacuum();
    } catch (e) {
      store.close();
      return die(`Vacuum failed: ${friendly(e)}`);
    }
    const runs = store.listRuns().length;
    store.close();

    if (opts.json) {
      console.log(JSON.stringify({ ...result, schemaVersion: store.schemaVersion, runs }, null, 2));
      return;
    }
    console.log(`Vacuumed ${result.path}`);
    console.log(`  schema version: ${store.schemaVersion}`);
    console.log(`  runs kept:      ${runs} (vacuum never removes a run)`);
    console.log(
      `  file size:      ${humanBytes(result.bytesBefore)} → ${humanBytes(result.bytesAfter)}` +
        (result.reclaimed > 0
          ? ` (${humanBytes(result.reclaimed)} reclaimed)`
          : ' (nothing to reclaim)'),
    );
    console.log(
      '\n  Freed pages are gone: a value removed by `redact` or `serve --retain` can no\n' +
        '  longer be recovered from the file. Safe to run again any time.',
    );
  });

program
  .command('export')
  .description(
    'Export a stored run as a portable .tgev evidence file, verifiable offline by anyone',
  )
  .argument('<runId>', 'id of a stored run')
  .option('-o, --out <file>', 'output file (default: run-<id>.tgev)')
  .action((runId: string, opts: { out?: string }) => {
    const store = openStore();
    const run = store.getRun(runId);
    if (!run) {
      record({ actor: localActor(), action: 'export', subject: runId, outcome: 'error' });
      return die(`No stored run with id "${runId}".`);
    }
    const out = resolve(opts.out ?? `run-${runId}.tgev`);
    writeFileSync(out, JSON.stringify(createEnvelope(run), null, 2));
    // An export puts the full record — payloads included — somewhere the store
    // no longer controls. That is the access most worth being able to prove.
    record({
      actor: localActor(),
      action: 'export',
      subject: runId,
      outcome: 'ok',
      detail: { file: out, runHash: run.runHash },
    });
    console.log(`Exported evidence → ${out}`);
    console.log(`runHash: ${run.runHash}`);
    console.log(
      run.signature
        ? `signed:  yes (keyId ${run.signature.keyId})`
        : 'signed:  no (run `traceglass keygen` to sign future ingests)',
    );
    console.log('Anyone can check it with: traceglass verify <file> — no store or keys needed.');
    store.close();
  });

program
  .command('anchor')
  .description(
    'Pin run anchors to a JSONL file, and optionally to an external trust root (RFC 3161 TSA or a Sigstore/Rekor transparency log)',
  )
  .argument('[runId]', 'anchor a single stored run')
  .option('--all', 'anchor every stored run')
  .option('-o, --out <file>', 'anchors file (default: ~/.traceglass/anchors.jsonl)')
  .option(
    '--sink <kind>',
    'file (default, no network) | rfc3161 | rekor — the last two send one hash off this machine',
    'file',
  )
  .option('--tsa <url>', 'RFC 3161 Time Stamping Authority URL (required for --sink rfc3161)')
  .option('--tsa-cert <file>', "PEM of the TSA's certificate; pins the token to a known authority")
  .option('--tsa-policy <oid>', 'request a specific TSA policy OID')
  .option('--rekor <url>', 'Rekor instance URL (required for --sink rekor)')
  .option('--rekor-key <file>', "PEM of the log's public key; verifies the entry timestamp")
  .option(
    '--i-understand-public-log',
    'required for --sink rekor: submissions to a public log are permanent and cannot be retracted',
  )
  .option('--timeout <ms>', 'network timeout per request', '15000')
  .option('--verify', 'verify existing anchor records against the store instead of writing any')
  .option('--json', 'machine-readable output')
  .action(
    async (
      runId: string | undefined,
      opts: {
        all?: boolean;
        out?: string;
        sink: string;
        tsa?: string;
        tsaCert?: string;
        tsaPolicy?: string;
        rekor?: string;
        rekorKey?: string;
        iUnderstandPublicLog?: boolean;
        timeout: string;
        verify?: boolean;
        json?: boolean;
      },
    ) => {
      const anchorsPath = resolve(opts.out ?? defaultAnchorsPath());
      const store = openStore();

      /* ---------------------- verification mode ------------------------- */
      if (opts.verify) {
        const file = readAnchorFile(anchorsPath);
        const targets = runId ? [runId] : [...new Set(file.records.map((r) => r.runId))].sort();
        const tsaCertPem = readPem(opts.tsaCert, '--tsa-cert');
        const rekorKeyPem = readPem(opts.rekorKey, '--rekor-key');

        const results = targets.map((id) => {
          const run = store.getRun(id);
          if (!run) {
            return {
              runId: id,
              ok: false,
              strength: 'none' as const,
              problems: [
                `anchor record exists for "${id}" but NO SUCH RUN is stored — the record may be fabricated`,
              ],
              messages: [],
            };
          }
          const check = verifyRunAgainstAnchors(run, file.records, {
            tsaCertPem,
            rekorKeyPem,
          });
          return {
            runId: id,
            ok: check.ok && check.matched,
            strength: check.strength,
            problems: check.problems,
            messages: check.messages,
          };
        });

        const fileProblems = [
          ...file.malformed.map((m) => `line ${m.line}: ${m.reason}`),
          ...file.chainBreaks.map((c) => `line ${c.line}: ${c.reason}`),
        ];
        const ok = file.ok && results.every((r) => r.ok);

        if (opts.json) {
          console.log(
            JSON.stringify(
              {
                anchorsFile: anchorsPath,
                ok,
                file: { ok: file.ok, problems: fileProblems },
                runs: results,
              },
              null,
              2,
            ),
          );
        } else {
          console.log(`Anchors file: ${anchorsPath}`);
          console.log(
            file.ok
              ? `  File integrity OK — ${file.records.length} record(s), chain intact.`
              : `  ✗ FILE INTEGRITY FAILED — records may have been inserted, edited or removed:`,
          );
          for (const p of fileProblems) console.log(`    ✗ ${p}`);
          for (const r of results) {
            console.log(`  ${r.ok ? '✓' : '✗'} ${r.runId} [${r.strength}]`);
            for (const m of r.messages) console.log(`      ${m}`);
            for (const p of r.problems) console.log(`      ✗ ${p}`);
          }
        }
        store.close();
        if (!ok) process.exit(1);
        return;
      }

      /* ------------------------ anchoring mode -------------------------- */
      if (!runId && !opts.all) return die('Provide a runId or --all.');

      const runs: Run[] = [];
      if (opts.all) {
        for (const summary of store.listRuns()) {
          const run = store.getRun(summary.id);
          if (run) runs.push(run);
        }
      } else if (runId) {
        const run = store.getRun(runId);
        if (!run) return die(`No stored run with id "${runId}".`);
        runs.push(run);
      }

      const timeoutMs = numericOption(opts.timeout, '--timeout', { min: 1 }) ?? 15_000;
      const fileSink = new FileAnchorSink(anchorsPath);

      // Sink selection. The default never touches the network; the others are
      // reachable only via an explicit URL the operator typed.
      let sink: AnchorSink;
      switch (opts.sink) {
        case 'file':
          sink = fileSink;
          break;
        case 'rfc3161': {
          if (!opts.tsa) {
            return die(
              '--sink rfc3161 needs --tsa <url>. traceglass never contacts a timestamping\n' +
                '  authority you did not name. Only a SHA-256 hash is sent — no run content.',
            );
          }
          sink = new Rfc3161AnchorSink(fileSink, {
            tsaUrl: opts.tsa,
            timeoutMs,
            pinnedCertPem: readPem(opts.tsaCert, '--tsa-cert'),
            reqPolicy: opts.tsaPolicy,
          });
          break;
        }
        case 'rekor': {
          if (!opts.rekor) {
            return die(
              '--sink rekor needs --rekor <url>. traceglass never contacts a transparency\n' +
                '  log you did not name. Only a SHA-256 hash, a signature and your public\n' +
                '  key are sent — no run content.',
            );
          }
          if (!opts.iUnderstandPublicLog) {
            return die(
              'Refusing to publish without --i-understand-public-log.\n' +
                '  A Rekor entry is PERMANENT and PUBLIC. It cannot be retracted. It does not\n' +
                "  reveal your run's contents, but it does reveal that a record exists and when,\n" +
                '  and links every entry made with the same key. Re-run with the flag to accept.',
            );
          }
          sink = new SigstoreAnchorSink(fileSink, {
            rekorUrl: opts.rekor,
            timeoutMs,
            logKeyPem: readPem(opts.rekorKey, '--rekor-key'),
          });
          break;
        }
        default:
          return die(`Unknown --sink "${opts.sink}". Use file, rfc3161 or rekor.`);
      }

      // Dedupe on the PAIR (runId, runHash). A run id already present with a
      // DIFFERENT hash is a conflict, not a duplicate — surfacing it loudly is
      // the difference between "already done" and "someone got here first".
      const existing = fileSink.existingAnchors();
      const fresh: Run[] = [];
      const conflicts: Array<{ runId: string; anchored: string[] }> = [];
      let skipped = 0;
      for (const run of runs) {
        const hashes = existing.get(run.id);
        if (!hashes) {
          fresh.push(run);
        } else if (hashes.has(run.runHash)) {
          skipped += 1; // genuinely the same anchor, already recorded
        } else {
          conflicts.push({ runId: run.id, anchored: [...hashes] });
          fresh.push(run); // record the genuine anchor anyway — never suppress it
        }
      }

      const outcomes = await sink.append(fresh.map(anchorRecordForRun));
      const failures = outcomes.filter((o) => o.error !== null);
      const proven = outcomes.filter((o) => o.proof !== null).length;

      if (opts.json) {
        console.log(
          JSON.stringify(
            { anchorsFile: anchorsPath, sink: sink.kind, anchored: outcomes, skipped, conflicts },
            null,
            2,
          ),
        );
      } else {
        console.log(
          `Anchored ${outcomes.length} run(s)${skipped > 0 ? ` (${skipped} already anchored)` : ''} → ${anchorsPath}`,
        );
        if (sink.kind !== 'file') {
          console.log(
            `  Sink: ${sink.kind} · ${proven}/${outcomes.length} carry an external proof.`,
          );
        }
        for (const c of conflicts) {
          console.log(
            `  ! CONFLICT for "${c.runId}": the file already pins ${c.anchored.join(', ')}, which is NOT this run's hash.`,
          );
          console.log(
            `    The genuine anchor was appended anyway. Investigate — someone may have pre-registered a false anchor.`,
          );
        }
        for (const f of failures) {
          console.log(`  ✗ ${f.runId}: ${f.error}`);
        }
        if (failures.length > 0) {
          console.log(
            `\n  ${failures.length} run(s) were recorded locally but are NOT externally anchored.\n` +
              `  No evidence was lost. Re-run the command to retry the ${sink.kind} sink.`,
          );
        }
      }

      store.close();
      // A conflict or a failed external anchor must be visible to CI.
      if (failures.length > 0 || conflicts.length > 0) process.exit(1);
    },
  );

program
  .command('audit')
  .description(
    'Show the chain of custody: who read, exported, redacted or pruned the evidence — and prove the log itself was not edited',
  )
  .option('--verify', 'recompute the chain and exit 1 if the log was altered')
  .option(
    '--expect <hash>',
    'with --verify: require this exact head hash. A chain cannot detect entries trimmed off its own end — only a head you recorded earlier can',
  )
  .option('--run <runId>', 'only entries about this run')
  .option('--actor <who>', 'only entries by actors containing this text')
  .option('--action <name...>', 'only these actions (read, export, redact, prune, …)')
  .option('-n, --limit <count>', 'show at most this many, newest last', '50')
  .option('--json', 'machine-readable output')
  .action(
    (opts: {
      verify?: boolean;
      expect?: string;
      run?: string;
      actor?: string;
      action?: string[];
      limit: string;
      json?: boolean;
    }) => {
      const file = auditPath();
      let log;
      try {
        log = readAuditLog(file);
      } catch (e) {
        return die(friendly(e));
      }
      const integrity = verifyAuditLog(log);

      if (opts.verify) {
        // A chain commits each entry to the one before it, so nothing after the
        // head vouches for the head. Someone who deletes the newest entries —
        // which is exactly what a person covering their own tracks deletes —
        // leaves a shorter log that still verifies. Only a head recorded
        // earlier, elsewhere, closes that.
        const headMismatch =
          opts.expect !== undefined && opts.expect !== (integrity.lastHash ?? '');
        const ok = integrity.ok && !headMismatch;

        if (opts.json) {
          console.log(
            JSON.stringify(
              { ...integrity, ok, expectedHead: opts.expect ?? null, headMismatch },
              null,
              2,
            ),
          );
        } else {
          console.log(`  ${integrity.ok ? '✓' : '✗'} ${integrity.message}`);
          if (headMismatch) {
            console.log(
              `  ✗ Head is ${integrity.lastHash ?? '(empty log)'}, expected ${opts.expect}.\n` +
                '    Entries were trimmed off the end, or this is a different log.',
            );
          }
          if (integrity.lastHash) {
            console.log(`  last entry: ${integrity.lastHash}`);
            if (opts.expect === undefined) {
              console.log(
                '  Record that hash somewhere this machine cannot reach, and pass it back as\n' +
                  '  --expect next time. The chain proves no entry was edited or removed from the\n' +
                  '  middle; only a head you kept proves none were trimmed off the end.',
              );
            }
          }
        }
        process.exit(ok ? 0 : 1);
      }

      const limit = numericOption(opts.limit, '--limit', { min: 1 }) ?? 50;
      const wanted = new Set(opts.action ?? []);
      const matched = log.entries.filter(
        (e) =>
          (!opts.run || e.subject === opts.run) &&
          (!opts.actor || e.actor.includes(opts.actor)) &&
          (wanted.size === 0 || wanted.has(e.action)),
      );
      const shown = matched.slice(-limit);

      if (opts.json) {
        console.log(JSON.stringify({ integrity, entries: shown }, null, 2));
        return;
      }

      if (log.entries.length === 0 && log.legacy.length === 0) {
        console.log(`\n  No audit entries yet (${file}).\n`);
        console.log('  Reads, exports, redactions and prunes are recorded here as they happen.\n');
        return;
      }

      console.log(`\n  chain of custody — ${file}\n`);
      for (const e of shown) {
        const when = e.at.slice(0, 19).replace('T', ' ');
        const mark = e.outcome === 'ok' ? ' ' : e.outcome === 'denied' ? '⨯' : '!';
        const detail = e.detail ? summariseDetail(e.detail) : '';
        console.log(
          `  ${mark} ${String(e.seq).padStart(4)}  ${when}  ${e.action.padEnd(7)} ${e.subject}`,
        );
        console.log(`         ${e.actor}${detail ? `  ·  ${detail}` : ''}`);
      }
      if (matched.length > shown.length) {
        console.log(`\n  … ${matched.length - shown.length} older entr(ies) not shown (-n).`);
      }
      console.log(`\n  ${integrity.ok ? '✓' : '✗'} ${integrity.message}`);
      if (!integrity.ok) process.exitCode = 1;
      console.log('');
    },
  );

/** One-line gist of an entry's detail, so the listing stays scannable. */
function summariseDetail(detail: Record<string, unknown>): string {
  const parts: string[] = [];
  if (Array.isArray(detail.paths)) parts.push(`paths: ${detail.paths.join(', ')}`);
  if (typeof detail.file === 'string') parts.push(`→ ${detail.file}`);
  if (typeof detail.reason === 'string') parts.push(detail.reason);
  if (Array.isArray(detail.violations)) parts.push(`${detail.violations.length} violation(s)`);
  if (typeof detail.query === 'string') parts.push(`q="${detail.query}"`);
  return parts.join('  ·  ');
}

program.parseAsync(process.argv);
