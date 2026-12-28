#!/usr/bin/env node
'use strict';
const { check, checkCommand, formatReport } = require('../src/index');
const args = process.argv.slice(2);
const json = args.includes('--json');
const minArg = args.find((a) => a.startsWith('--min-score='));
const minScore = minArg ? Number(minArg.split('=')[1]) : 90;
const cmdArg = args.find((a) => a.startsWith('--cmd='));
const cmdIdx = args.indexOf('--cmd');
try {
  let r;
  if (cmdArg) r = checkCommand(cmdArg.slice('--cmd='.length));
  else if (cmdIdx !== -1 && args[cmdIdx + 1]) r = checkCommand(args[cmdIdx + 1]);
  else {
    const target = args.find((a) => !a.startsWith('--')) || '.';
    r = check(target);
  }
  if (json) console.log(JSON.stringify(r, null, 2));
  else console.log(formatReport(r));
  process.exit(r.score >= minScore ? 0 : 1);
} catch (e) {
  console.error('agent-shell-check: ' + e.message);
  process.exit(2);
}
