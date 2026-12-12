// Native entry point for the GitHub Action (runs.using: node24).
//
// The rule is unchanged; what changes is that this is a real node action rather than a composite
// one: no bash, no shell quoting, and it can emit annotations, set outputs and write a job summary
// the way the official actions do.
//
// Zero dependencies on purpose: everything below is node: builtins plus the workflow commands
// documented at https://docs.github.com/actions/reference/workflow-commands-for-github-actions

import fs from 'node:fs';
import { checkDir, selftest } from './check.mjs';

const input = (name) => (process.env['INPUT_' + name.toUpperCase()] || '').trim();

function setOutput(name, value) {
  const file = process.env.GITHUB_OUTPUT;
  if (!file) return;
  fs.appendFileSync(file, `${name}=${value}\n`);
}

// ::error file=...,line=...,title=...::message   -> shows on the changed file in the UI
function error(message, props = {}) {
  const p = Object.entries(props).filter(([, v]) => v != null && v !== '')
    .map(([k, v]) => `${k}=${String(v).replace(/(,|:)/g, '%$1')}`).join(',');
  console.log(`::error${p ? ' ' + p : ''}::${String(message).replace(/\n/g, '%0A')}`);
}

function notice(message) { console.log(`::notice::${message}`); }

function summary(md) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (!file) return;
  fs.appendFileSync(file, md.endsWith('\n') ? md : md + '\n');
}

function main() {
  // Self-test first: if the negative controls stop failing, this check is decoration and must not
  // be allowed to judge anything (or to report a green).
  const before = process.exitCode;
  process.exitCode = 0;
  selftest(true);
  if (process.exitCode !== 0) {
    error('self-test failed: the negative controls did not fail, so the checker is broken');
    summary('## no-empty-pass\n\n**FAILED its own self-test.** The negative controls no longer fail, so this run proves nothing. No verdict is reported.');
    process.exit(1);
  }
  process.exitCode = before || 0;

  const dir = input('DIR') || '.';
  const required = input('REQUIRE').split(',').map(s => s.trim()).filter(Boolean);
  const commit = (input('COMMIT') || '').toLowerCase();

  const findings = checkDir(dir, required, commit);
  setOutput('findings', findings.length);
  setOutput('checked', required.length);

  if (findings.length === 0) {
    notice(`${required.length} required file(s) present and substantive`);
    summary([
      '## no-empty-pass: pass',
      '',
      `Checked **${required.length}** required file(s) in \`${dir}\`.`,
      commit ? `Commit under assessment: \`${commit}\`.` : '',
      '',
      'This is a presence check, not a truth check. A blind test measured it catching 1 of 6',
      'deficient evidence sets - see `action/no-empty-pass/README.md`.',
    ].filter(Boolean).join('\n'));
    return;
  }

  for (const f of findings) {
    const m = /missing:\s*(\S+)/.exec(f) || /in:\s*(\S+)/.exec(f) || /in\s+(\S+?):/.exec(f)
      || /(\S+\.(?:md|json|ya?ml|txt))/.exec(f);
    error(f, m ? { file: m[1] } : {});
  }
  summary([
    '## no-empty-pass: fail',
    '',
    `**${findings.length} finding(s)** across ${required.length} required file(s) in \`${dir}\`.`,
    '',
    ...findings.map(f => `- ${f}`),
    '',
    'A check that could not run is not a pass. Fix the evidence or remove the step.',
  ].join('\n'));
  process.exit(1);
}

main();
