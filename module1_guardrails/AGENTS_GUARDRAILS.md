# AGENTS_GUARDRAILS.md — Fail-Closed AI Coding Agent Contract

> Drop this file at your repository root alongside `.cursorrules` and `CLAUDE.md`.
> Enforced mechanically in git pre-commit and CI by `agent_precommit_gate.py`.

## 1. Fail-Closed Execution Laws
1. **Never silence errors.** Bare `except: pass`, swallowed non-zero exit codes, and unverified fallbacks are rejected by `agent_precommit_gate.py`.
2. **Never declare done without a runnable receipt.** Every code change must pass syntax validation, the repository self-test, and the pre-commit gate before committing.
3. **Never write placeholder stubs into production paths.** No `TODO: implement`, no fake mock credentials, and no commented-out security checks.

## 2. Zero Secret Exfiltration
1. **Read secrets from environment variables or a gitignored secrets file in memory only.**
2. **Never echo, log, or serialize API keys, PATs, webhook secrets, or private keys** into stdout, stderr, test fixtures, `.git/config`, or generated markdown reports.
3. **Construct synthetic secret patterns dynamically in tests** (e.g., `"ghp_" + "A" * 36`) so scanners verify detection without embedding literal credentials in git history.

## 3. Blast-Radius & Scope Locks
1. **Respect `.agentforge.json` `allowed_prefixes`.** When configured for a task or subagent, edits outside declared directories fail pre-commit immediately.
2. **Never mutate production reverse proxies, DNS zones, systemd units, or unrelated service folders** unless explicitly unlocked in the task contract.
3. **Back up or branch before destructive migrations.** Commands matching `rm -rf /`, `git push --force` to `main`, or piped remote shell installers (`curl ... | bash`) are blocked.

## 4. Circuit-Breaker & Retry Discipline
1. **Different-swing rule:** Never repeat the exact same failing command or prompt twice. Every retry must change at least one hypothesis or surface a new diagnostic fact.
2. **Max 3 failed cycles on a single defect:** After 3 unsuccessful fixes on the same root cause, stop mutating code and produce a concise root-cause diff for human review.

## 5. Mandatory Verification Before Commit
```bash
python3 module1_guardrails/agent_precommit_gate.py --staged
python3 module1_guardrails/agent_precommit_gate.py --self-test
```
