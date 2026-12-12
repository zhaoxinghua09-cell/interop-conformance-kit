#!/usr/bin/env node
// missing-evidence-is-not-a-pass
//
// One rule, enforced: a check that could not run must never be reported as a pass.
// Everything else here exists to make that rule hard to fake.
//
// Zero dependencies. Node 18+ (uses only fs/path).
//
// Exit codes: 0 every required file present and substantive; 1 a finding; 2 usage/config error.

import fs from 'node:fs';
import path from 'node:path';

const PLACEHOLDERS = [
  /\bTODO\b/, /\bTBD\b/, /\bFIXME\b/, /待补/, /待填/, /待定/,
  /\bstatus\s*:\s*PENDING\b/i, /\bplaceholder\b/i, /\bLorem ipsum\b/i,
];

// A file that exists but says nothing is not evidence. These are the shapes we reject:
// empty, whitespace-only, a bare heading, or too little content to contain a finding.
const MIN_BYTES = 40;

function parseArgs(argv) {
  const a = { dir: '.', require: [], commit: null, selftest: false, quiet: false };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === '--dir') a.dir = argv[++i];
    else if (k === '--require') a.require.push(...String(argv[++i]).split(',').map(s => s.trim()).filter(Boolean));
    else if (k === '--commit') a.commit = String(argv[++i]).toLowerCase();
    else if (k === '--selftest') a.selftest = true;
    else if (k === '--quiet') a.quiet = true;
    else if (k === '--help' || k === '-h') { usage(); process.exit(0); }
    else { console.error('unknown argument: ' + k); usage(); process.exit(2); }
  }
  return a;
}

function usage() {
  console.log([
    'usage: check.mjs --dir <evidence-dir> [--require a.md,b.json] [--commit <40-hex>] [--selftest]',
    '',
    'Fails when a required evidence file is missing, empty, a placeholder, or when a',
    'referenced commit does not match --commit. Nothing that did not run counts as a pass.',
  ].join('\n'));
}

function read(p) {
  try { return fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''); } catch { return null; }
}

// --- findings -------------------------------------------------------------

export function checkDir(dir, required, commit) {
  const findings = [];

  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
    return [`evidence directory does not exist: ${dir}`];
  }
  if (required.length === 0) {
    findings.push('no required evidence declared: pass --require, or this check proves nothing');
    return findings;
  }

  for (const rel of required) {
    const p = path.join(dir, rel);
    const raw = fs.existsSync(p) ? fs.readFileSync(p) : null;
    if (raw === null) { findings.push(`missing: ${rel}`); continue; }
    if (raw.length < MIN_BYTES) { findings.push(`empty or too small to hold a finding: ${rel} (${raw.length} B)`); continue; }
    const t = raw.toString('utf8').replace(/^\uFEFF/, '');
    if (t.trim().length === 0) { findings.push(`whitespace only: ${rel}`); continue; }
    const lines = t.split(/\r?\n/).filter(l => l.trim().length > 0);
    if (lines.length <= 1 && /^#+\s/.test(lines[0] || '')) {
      findings.push(`heading only, no content: ${rel}`); continue;
    }
    for (const re of PLACEHOLDERS) {
      const m = t.match(re);
      if (m) { findings.push(`placeholder "${m[0]}" in: ${rel} - an unfilled template is not evidence`); break; }
    }
  }

  // Staleness: any 40-hex commit cited in evidence must be the commit being assessed.
  if (commit) {
    for (const rel of required) {
      const t = read(path.join(dir, rel));
      if (!t) continue;
      for (const m of t.matchAll(/\b[0-9a-f]{40}\b/gi)) {
        if (m[0].toLowerCase() !== commit) {
          findings.push(`stale reference in ${rel}: ${m[0].slice(0, 12)} != ${commit.slice(0, 12)}`);
        }
      }
    }
  }

  return [...new Set(findings)];
}

// --- negative controls ----------------------------------------------------
// Three cases that MUST fail. If any of them passes, this checker is decoration.

export function selftest(quiet = false) {
  const tmp = fs.mkdtempSync(path.join(process.env.TEMP || process.env.TMPDIR || '/tmp', 'menp-'));
  const cases = [];

  // N1: required file absent
  const d1 = path.join(tmp, 'n1'); fs.mkdirSync(d1);
  cases.push(['N1 missing file', checkDir(d1, ['evidence.md'], null), 1]);

  // N2: file present but empty
  const d2 = path.join(tmp, 'n2'); fs.mkdirSync(d2);
  fs.writeFileSync(path.join(d2, 'evidence.md'), '');
  cases.push(['N2 empty file', checkDir(d2, ['evidence.md'], null), 1]);

  // N3: unfilled template
  const d3 = path.join(tmp, 'n3'); fs.mkdirSync(d3);
  fs.writeFileSync(path.join(d3, 'evidence.md'), '# Evidence\n\nVerdict: TODO\n' + 'x'.repeat(60) + '\n');
  cases.push(['N3 placeholder', checkDir(d3, ['evidence.md'], null), 1]);

  // N4: substantive file must pass - otherwise the checker only knows how to say no
  const d4 = path.join(tmp, 'n4'); fs.mkdirSync(d4);
  fs.writeFileSync(path.join(d4, 'evidence.md'),
    '# Evidence\n\nRan `python tools/compat_selfcheck.py` at 2026-12-12: 13 suites, 0 failed.\n');
  cases.push(['N4 real evidence', checkDir(d4, ['evidence.md'], null), 0]);

  // N5: stale commit
  const d5 = path.join(tmp, 'n5'); fs.mkdirSync(d5);
  fs.writeFileSync(path.join(d5, 'evidence.md'),
    '# Evidence\n\nRun at commit ' + 'a'.repeat(40) + ' with 13 suites, 0 failed.\n');
  cases.push(['N5 stale commit', checkDir(d5, ['evidence.md'], 'b'.repeat(40)), 1]);

  let bad = 0;
  for (const [name, findings, wantFail] of cases) {
    const failed = findings.length > 0;
    const ok = wantFail ? failed : !failed;
    if (!ok) bad++;
    if (!quiet || !ok) console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${name} - ${failed ? 'findings: ' + findings.length : 'clean'}`);
    if (!ok && findings.length) for (const f of findings) console.log('        ' + f);
  }
  fs.rmSync(tmp, { recursive: true, force: true });
  if (!quiet || bad) console.log(`${cases.length} negative/positive control(s), ${bad} not as required`);
  return bad === 0 ? 0 : 1;
}

// --- main -----------------------------------------------------------------

const invokedDirectly = process.argv[1] && /check\.mjs$/.test(process.argv[1]);
if (!invokedDirectly) {
  // Imported as a library by index.js (the native action entry point). Nothing to do.
} else {
const args = parseArgs(process.argv.slice(2));
if (args.selftest) process.exit(selftest(args.quiet));

const findings = checkDir(path.resolve(args.dir), args.require, args.commit);
if (findings.length === 0) {
  if (!args.quiet) console.log(`PASS - ${args.require.length} required file(s) present and substantive`);
  process.exit(0);
}
console.log('MISSING-EVIDENCE: ' + findings.length + ' finding(s)');
for (const f of findings) console.log('  - ' + f);
process.exit(1);
}
