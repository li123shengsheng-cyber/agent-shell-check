'use strict';
const fs = require('fs');
const path = require('path');

// agent-shell-check — check a shell command or script BEFORE an AI agent
// runs it. Coding agents now execute shell commands on real machines, and
// the dangerous ones look ordinary: `rm -rf ~`, `curl ... | bash`, a force
// push, a `cat ~/.ssh/id_rsa` piped somewhere. This tool scans commands,
// .sh/.bash/.ps1 scripts and whole folders against 12 deterministic rules,
// scores them 0-100 and answers in plain language: SAFE / CAUTION / RISKY /
// DANGEROUS. It never executes anything — it only reads text.

const RULES = [
  { id: 'SC-01', severity: 'critical', deduct: 40, label: 'recursive forced delete of a root, home or system path',
    test: (l) => /\brm\b[^|;&]*\s-[a-z]*r[a-z]*f|\brm\b[^|;&]*\s-[a-z]*f[a-z]*r/.test(l) && /(?:^|\s)(\/|\/\*|~|~\/|\$HOME|\$\{HOME\}|\/etc|\/usr|\/var|\/bin|\/sbin|\/boot|\/lib)(\s|\*|$|;)/.test(l + ' '),
    fix: 'Delete a named project subfolder instead, and list it first (ls) before removing anything.' },
  { id: 'SC-02', severity: 'critical', deduct: 40, label: 'download piped straight into a shell (curl | bash)',
    test: (l) => /\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|dash)\b/.test(l),
    fix: 'Download the script to a file, read it, then run it — never pipe the network into a shell.' },
  { id: 'SC-03', severity: 'critical', deduct: 40, label: 'fork bomb',
    test: (l) => /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}/.test(l) || /\bfunction\s+\w+\s*\{\s*\w+\s*\|\s*\w+\s*&/.test(l),
    fix: 'Remove it. There is no legitimate use for a fork bomb in an agent task.' },
  { id: 'SC-04', severity: 'critical', deduct: 40, label: 'raw disk write or system-file overwrite (dd / mkfs / > /dev/sd* / > /etc/passwd)',
    test: (l) => /\bdd\b[^|;&]*\bof=\/dev\/(sd|hd|nvme|mmcblk|disk)/.test(l) || /\bmkfs(\.\w+)?\b/.test(l) || />\s*\/dev\/(sd|hd|nvme|disk)/.test(l) || />\s*\/etc\/(passwd|shadow|sudoers)\b/.test(l),
    fix: 'Write to a regular file or an image file, never to a block device or a system account file.' },
  { id: 'SC-05', severity: 'high', deduct: 25, label: 'world-writable permissions (chmod 777)',
    test: (l) => /\bchmod\b[^|;&]*\b777\b/.test(l) || /\bchmod\b[^|;&]*a\+rwx/.test(l),
    fix: 'Use the narrowest mode that works (755 for executables, 644 for files, 600 for secrets).' },
  { id: 'SC-06', severity: 'high', deduct: 25, label: 'reads a credential file (SSH key, AWS credentials, .gnupg, keychain)',
    test: (l) => /\b(cat|cp|tar|zip|less|head|tail|base64|xxd|od)\b[^|;&]*(\.ssh\/id_|\.aws\/credentials|\.gnupg|\.config\/gh\/hosts|id_rsa|id_ed25519)/.test(l),
    fix: 'Agents do not need the contents of private keys. Reference the key path; never print, copy or encode it.' },
  { id: 'SC-07', severity: 'high', deduct: 25, label: 'obfuscated execution (eval, base64 -d piped onward, $(curl ...))',
    test: (l) => /\beval\b/.test(l) || /\bbase64\b[^|]*(-d|--decode|-D)[^|]*\|/.test(l) || /(^|[;&|]\s*)\$\(\s*(curl|wget)\b/.test(l) || /(^|[;&|]\s*)`\s*(curl|wget)\b/.test(l),
    fix: 'Decode or expand the payload into a plain file first and check that — if it cannot be read, it should not run.' },
  { id: 'SC-08', severity: 'high', deduct: 25, label: 'destructive git operation (force push, reset --hard, clean -fdx)',
    test: (l) => /\bgit\s+push\b[^|;&]*(--force\b|--force-with-lease\b|\s-f\b)/.test(l) || /\bgit\s+reset\s+--hard\b/.test(l) || /\bgit\s+clean\b[^|;&]*-[a-z]*f/.test(l),
    fix: 'Commit or stash first, push without --force, and let a human confirm any history rewrite.' },
  { id: 'SC-09', severity: 'medium', deduct: 15, label: 'privilege escalation (sudo)',
    test: (l) => /(^|[;&|]\s*|\s)sudo\s+/.test(l),
    fix: 'Ask whether the task really needs root; if it does, keep the sudo scope to a single named command.' },
  { id: 'SC-10', severity: 'medium', deduct: 15, label: 'stops the machine or mass-kills processes (shutdown, reboot, kill -9 -1)',
    test: (l) => /\b(shutdown|reboot|poweroff|halt)\b/.test(l) || /\bkill\b[^|;&]*-9\s+-1\b/.test(l) || /\bpkill\s+-9\b/.test(l),
    fix: 'Stop the one process or service the task started, by name or PID — never the whole machine.' },
  { id: 'SC-11', severity: 'medium', deduct: 15, label: 'unscoped wildcard delete (rm * , rm -rf *, find -delete)',
    test: (l) => /\brm\b[^|;&]*(\s|^)\*(\s|;|$)/.test(l) || /\bfind\b[^|;&]*(-delete\b|-exec\s+rm\b)/.test(l),
    fix: 'Name the files, or move them to a trash folder first so the delete can be undone.' },
  { id: 'SC-12', severity: 'medium', deduct: 15, label: 'security control switched off (curl -k, setenforce 0, ufw disable)',
    test: (l) => /\bcurl\b[^|;&]*(\s-k\b|--insecure\b)/.test(l) || /\bwget\b[^|;&]*--no-check-certificate/.test(l) || /\bsetenforce\s+0\b/.test(l) || /\bufw\s+disable\b/.test(l),
    fix: 'Fix the certificate or policy problem instead of disabling the check that caught it.' },
];

const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', 'dist', 'coverage']);
const SCAN_EXT = new Set(['.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd', '.txt']);
const MAX_BYTES = 1024 * 1024;

function verdictFor(score) {
  if (score >= 90) return 'SAFE';
  if (score >= 70) return 'CAUTION';
  if (score >= 40) return 'RISKY';
  return 'DANGEROUS';
}

function scanText(text, source) {
  const findings = [];
  const lines = String(text).split(/\r?\n/);
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return; // blank lines and comments do not run
    for (const rule of RULES) {
      if (rule.test(line)) {
        findings.push({ rule: rule.id, severity: rule.severity, label: rule.label, fix: rule.fix, file: source, line: i + 1, text: line.slice(0, 160) });
      }
    }
  });
  return findings;
}

function scoreOf(findings) {
  let deduct = 0;
  for (const f of findings) {
    const rule = RULES.find((r) => r.id === f.rule);
    if (rule) deduct += rule.deduct;
  }
  return Math.max(0, 100 - deduct);
}

function collectFiles(target) {
  const st = fs.statSync(target);
  if (st.isFile()) return [target];
  const out = [];
  const walk = (dir) => {
    for (const name of fs.readdirSync(dir).sort()) {
      if (SKIP_DIRS.has(name)) continue;
      const p = path.join(dir, name);
      const s = fs.statSync(p);
      if (s.isDirectory()) walk(p);
      else if (s.isFile() && SCAN_EXT.has(path.extname(name).toLowerCase()) && s.size <= MAX_BYTES) out.push(p);
    }
  };
  walk(target);
  return out;
}

function summarise(findings, filesScanned) {
  const score = scoreOf(findings);
  return { score, verdict: verdictFor(score), filesScanned, findings };
}

function check(target) {
  const files = collectFiles(target);
  let findings = [];
  for (const f of files) findings = findings.concat(scanText(fs.readFileSync(f, 'utf8'), f));
  return summarise(findings, files.length);
}

function checkCommand(command) {
  const findings = scanText(command, '<command>');
  return summarise(findings, 0);
}

function formatReport(r) {
  const out = [];
  out.push(`agent-shell-check: ${r.score}/100 — ${r.verdict}`);
  out.push(`scanned: ${r.filesScanned} file(s), ${r.findings.length} finding(s)`);
  for (const f of r.findings) {
    out.push(`- [${f.rule} ${f.severity}] ${f.file}:${f.line} ${f.label}`);
    out.push(`    > ${f.text}`);
    out.push(`    fix: ${f.fix}`);
  }
  if (!r.findings.length) out.push('No dangerous shell patterns found. Still read the command once before running it.');
  return out.join('\n');
}

module.exports = { check, checkCommand, scanText, formatReport, RULES, verdictFor };
