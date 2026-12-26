# CLAUDE.md — Production Coding Agent Project Instructions

## Operating Standard
This repository uses **AgentForge Fail-Closed Guardrails**. Follow `AGENTS_GUARDRAILS.md` on every turn.

## Writable Boundaries
- Check `.agentforge.json` for `allowed_prefixes` and `blocked_filenames`.
- Never edit files in `.env*`, `*.pem`, `*.key`, or system infrastructure configs unless explicitly authorized.

## Mandatory Verification Commands
Run these commands after edits and before opening a PR or reporting completion:
```bash
python3 module1_guardrails/agent_precommit_gate.py --all-files
python3 module1_guardrails/agent_precommit_gate.py --self-test
```

## Hard Refusals & Secret Hygiene
- Never print environment variables containing `TOKEN`, `SECRET`, `KEY`, `PAT`, or `PASSWORD`.
- Never write credentials into `.git/config`; use ephemeral `GIT_ASKPASS` or SSH keys for remote git pushes.
- Never commit generated build dumps, binaries larger than `max_file_kb`, or unverified AI scaffolding.

## Commit & PR Checklist
1. Every modified `.py`, `.json`, `.yml`, `.toml`, and `.mjs`/`.js` compiles cleanly with zero errors.
2. Zero secret matches, zero bare `except: pass`, zero debug breakpoints, zero conflict markers.
3. Unit and integration self-tests pass deterministically with exit code `0`.
