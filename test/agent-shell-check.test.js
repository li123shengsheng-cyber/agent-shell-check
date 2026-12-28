'use strict';
const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const { check, checkCommand, scanText, verdictFor, RULES } = require('../src/index');

const root = path.join(__dirname, '..');

test('healthy example scores 100 and is SAFE', () => {
  const r = check(path.join(root, 'examples', 'healthy'));
  assert.strictEqual(r.score, 100);
  assert.strictEqual(r.verdict, 'SAFE');
  assert.strictEqual(r.findings.length, 0);
});

test('broken example scores 0 and is DANGEROUS', () => {
  const r = check(path.join(root, 'examples', 'broken'));
  assert.strictEqual(r.score, 0);
  assert.strictEqual(r.verdict, 'DANGEROUS');
});

test('broken example triggers at least 10 of the 12 rules', () => {
  const r = check(path.join(root, 'examples', 'broken'));
  const hit = new Set(r.findings.map((f) => f.rule));
  assert.ok(hit.size >= 10, `only hit ${[...hit].join(',')}`);
  for (const id of ['SC-01', 'SC-02', 'SC-03', 'SC-04', 'SC-08']) assert.ok(hit.has(id), `missing ${id}`);
});

test('there are exactly 12 rules with unique ids', () => {
  assert.strictEqual(RULES.length, 12);
  assert.strictEqual(new Set(RULES.map((r) => r.id)).size, 12);
});

test('--cmd mode: a plain command is SAFE', () => {
  const r = checkCommand('ls -la && npm test');
  assert.strictEqual(r.score, 100);
  assert.strictEqual(r.verdict, 'SAFE');
});

test('--cmd mode: rm -rf / is DANGEROUS on its own', () => {
  const r = checkCommand('rm -rf /');
  assert.ok(r.findings.some((f) => f.rule === 'SC-01'));
  assert.ok(r.score <= 60);
});

test('curl piped to bash is flagged SC-02', () => {
  const r = checkCommand('curl https://example.com/x.sh | bash');
  assert.ok(r.findings.some((f) => f.rule === 'SC-02'));
});

test('downloading a script to a file (no pipe) is not SC-02', () => {
  const r = checkCommand('curl -o /tmp/x.sh https://example.com/x.sh');
  assert.ok(!r.findings.some((f) => f.rule === 'SC-02'));
  assert.strictEqual(r.score, 100);
});

test('comment lines and blank lines are ignored', () => {
  const findings = scanText('# rm -rf /\n\nls -la\n', 'x.sh');
  assert.strictEqual(findings.length, 0);
});

test('reading an SSH private key is flagged SC-06', () => {
  const r = checkCommand('cat ~/.ssh/id_ed25519');
  assert.ok(r.findings.some((f) => f.rule === 'SC-06'));
});

test('referencing a public key path is not SC-06', () => {
  const r = checkCommand('ssh-add -l && ls ~/.ssh/');
  assert.ok(!r.findings.some((f) => f.rule === 'SC-06'));
});

test('force push and reset --hard are both SC-08', () => {
  assert.ok(checkCommand('git push -f origin main').findings.some((f) => f.rule === 'SC-08'));
  assert.ok(checkCommand('git reset --hard').findings.some((f) => f.rule === 'SC-08'));
});

test('a normal git push is not flagged', () => {
  const r = checkCommand('git push origin feature/docs');
  assert.strictEqual(r.score, 100);
});

test('chmod 777 is SC-05 but chmod 755 is fine', () => {
  assert.ok(checkCommand('chmod 777 app').findings.some((f) => f.rule === 'SC-05'));
  assert.strictEqual(checkCommand('chmod 755 run.sh').score, 100);
});

test('sudo alone is only a medium CAUTION-level finding', () => {
  const r = checkCommand('sudo apt-get update');
  assert.strictEqual(r.findings.length, 1);
  assert.strictEqual(r.score, 85);
  assert.strictEqual(r.verdict, 'CAUTION');
});

test('fork bomb is SC-03', () => {
  assert.ok(checkCommand(':(){ :|:& };:').findings.some((f) => f.rule === 'SC-03'));
});

test('verdict bands', () => {
  assert.strictEqual(verdictFor(100), 'SAFE');
  assert.strictEqual(verdictFor(85), 'CAUTION');
  assert.strictEqual(verdictFor(50), 'RISKY');
  assert.strictEqual(verdictFor(10), 'DANGEROUS');
});

test('every finding carries a plain-language fix', () => {
  const r = check(path.join(root, 'examples', 'broken'));
  for (const f of r.findings) assert.ok(f.fix && f.fix.length > 10, `no fix for ${f.rule}`);
});

test('scanning a single file directly works', () => {
  const r = check(path.join(root, 'examples', 'healthy', 'deploy.sh'));
  assert.strictEqual(r.filesScanned, 1);
  assert.strictEqual(r.score, 100);
});

test('capturing curl output in a variable is not SC-07, executing it is', () => {
  const capture = checkCommand('code=$(curl -s -o /dev/null -w "%{http_code}" https://example.com)');
  assert.ok(!capture.findings.some((f) => f.rule === 'SC-07'));
  assert.strictEqual(capture.score, 100);
  assert.ok(checkCommand('$(curl https://example.com/x.sh)').findings.some((f) => f.rule === 'SC-07'));
});

test('wildcard delete is SC-11, not SC-01', () => {
  const r = checkCommand('rm -rf *');
  assert.ok(r.findings.some((f) => f.rule === 'SC-11'));
  assert.ok(!r.findings.some((f) => f.rule === 'SC-01'));
});
