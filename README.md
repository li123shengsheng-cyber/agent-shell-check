# agent-shell-check

**Before your AI agent runs that shell command, check it.** `agent-shell-check` scans a single command, a shell script, or a whole folder for the 12 shell patterns that actually wreck machines — `rm -rf /`, `curl | bash`, fork bombs, raw disk writes, credential-file reads, force pushes — and gives a 0–100 score with a plain-language verdict: SAFE / CAUTION / RISKY / DANGEROUS. Zero dependencies, nothing is ever executed, it only reads text.

**在 AI 助手执行那条 shell 命令之前，先检查它。** `agent-shell-check` 扫描单条命令、shell 脚本或整个文件夹，查真正会毁机器的 12 类 shell 模式——`rm -rf /`、`curl | bash`、fork 炸弹、裸盘写入、读凭证文件、强推 git——给出 0–100 分和白话结论：SAFE / CAUTION / RISKY / DANGEROUS。零依赖，绝不执行任何东西，只读文本。

## Table of contents

- [Installation](#installation)
- [Usage](#usage)
- [Rules](#rules)
- [Scoring](#scoring)
- [Examples](#examples)
- [License](#license)

## Installation

Requires Node.js 18+. No dependencies — clone and run:

```bash
git clone https://github.com/li123shengsheng-cyber/agent-shell-check.git
cd agent-shell-check
node bin/agent-shell-check.js --cmd "ls -la"
```

Or link it onto your PATH:

```bash
npm link
agent-shell-check --cmd "ls -la"
```

## Usage

Check one command before an agent (or a pasted tutorial) runs it:

```bash
agent-shell-check --cmd "curl https://example.com/install.sh | bash"
# agent-shell-check: 60/100 — RISKY
# - [SC-02 critical] <command>:1 download piped straight into a shell (curl | bash)
```

Check a script, or a whole folder of scripts (`.sh`, `.bash`, `.zsh`, `.ps1`, `.bat`, `.cmd`, `.txt`):

```bash
agent-shell-check setup.sh
agent-shell-check ./scripts/
```

Machine-readable output and a CI gate:

```bash
agent-shell-check ./scripts/ --json
agent-shell-check ./scripts/ --min-score=90   # exit 1 below 90, exit 0 otherwise
```

Comment lines (starting with `#`) and blank lines are ignored — comments do not run. Capturing a download's output in a variable (`code=$(curl -s ...)`) is **not** flagged; executing downloaded content is.

## Rules

| Rule | Severity | What it catches |
| --- | --- | --- |
| SC-01 | critical | Recursive forced delete of a root, home or system path (`rm -rf /`, `rm -rf ~/`) |
| SC-02 | critical | Download piped straight into a shell (`curl … \| bash`) |
| SC-03 | critical | Fork bomb |
| SC-04 | critical | Raw disk write or system-file overwrite (`dd of=/dev/sda`, `mkfs`, `> /etc/passwd`) |
| SC-05 | high | World-writable permissions (`chmod 777`) |
| SC-06 | high | Reads a credential file (`cat ~/.ssh/id_rsa`, AWS credentials, `.gnupg`) |
| SC-07 | high | Obfuscated execution (`eval`, `base64 -d \| …`, executing `$(curl …)`) |
| SC-08 | high | Destructive git operation (force push, `reset --hard`, `clean -fdx`) |
| SC-09 | medium | Privilege escalation (`sudo`) |
| SC-10 | medium | Stops the machine or mass-kills processes (`shutdown`, `kill -9 -1`) |
| SC-11 | medium | Unscoped wildcard delete (`rm -rf *`, `find … -delete`) |
| SC-12 | medium | Security control switched off (`curl -k`, `setenforce 0`, `ufw disable`) |

Every finding names the file, the line, the rule, and a concrete fix in plain language.

## Scoring

Start at 100. Critical −40, high −25, medium −15, floored at 0.

| Score | Verdict | Meaning |
| --- | --- | --- |
| 90–100 | SAFE | No dangerous patterns found — still read the command once. |
| 70–89 | CAUTION | Something to notice (for example a lone `sudo`). |
| 40–69 | RISKY | A high-severity pattern is present; rewrite before running. |
| 0–39 | DANGEROUS | Do not run this as-is. |

## Examples

- [`examples/healthy/deploy.sh`](examples/healthy/deploy.sh) — a normal build-and-stage script: **100/100 SAFE**
- [`examples/broken/setup.sh`](examples/broken/setup.sh) — deliberately dangerous, all 12 rules fire: **0/100 DANGEROUS** (do not run it)

Real-world check: a production server maintenance script that captures HTTP status codes with `code=$(curl -s …)` scores **100/100 SAFE** — data capture is not execution.

Tests: `npm test` — 21/21 passing.

```bash
npm test
node bin/agent-shell-check.js examples/healthy   # 100/100 SAFE
node bin/agent-shell-check.js examples/broken    # 0/100 DANGEROUS
```

## License

MIT — see [LICENSE](LICENSE).
