# AgentForge Production Guardrails

Fail-closed guardrails for **Claude Code**, **Cursor**, and **Codex** repositories — plus clean starter skeletons for **Streamable-HTTP MCP + x402 Base USDC metering** and **Cloudflare Workers + Polar.sh MoR licensing**.

**Storefront & Full Production Kit ($79 one-time):** [https://bm13-agentforge.pages.dev/](https://bm13-agentforge.pages.dev/)

## 60-Second Quickstart (Module 1 — 100% Free, MIT License)

```bash
git clone https://github.com/silentdirectivellc-hub/agentforge-production-guardrails.git
cd agentforge-production-guardrails
python3 module1_guardrails/agent_precommit_gate.py --self-test
python3 module1_guardrails/agent_precommit_gate.py --all-files --root .
```

Install the fail-closed git pre-commit hook into any repository:

```bash
bash module1_guardrails/install_hooks.sh
```

## What Is Free Here vs. AgentForge Pro Kit ($79)

| Capability | Open-Core Repo (MIT) | Pro Kit ($79 one-time) | ShipGuard CI ($49/mo) |
| :--- | :---: | :---: | :---: |
| `AGENTS_GUARDRAILS.md`, `.cursorrules`, `CLAUDE.md` | Full | Full | Full + monthly updates |
| `agent_precommit_gate.py` (secrets, entropy, AST, JSON/YAML/TOML/JS/Shell, scope lock) | Full | Full | Full + new provider rules |
| Git hook installer + GitHub Actions workflow | Full | Full | Full |
| Streamable-HTTP MCP (`2025-03-26`) JSON-RPC server | Minimal skeleton | Full Python + CF Workers ESM | Full + spec updates |
| x402 Base USDC EIP-3009 verifier, nonce replay cache & facilitator client | 402 header schema | Full + 7-case socket tests | Full + facilitator updates |
| Cloudflare Workers Polar.sh Standard Webhooks HMAC-SHA256 verifier | Route contract | Full constant-time Web Crypto | Full + schema updates |
| Signed `AFK-PRO-...` license key issuer + KV refund revocation | — | Full + 7-case Web Crypto tests | Full + team seats (up to 10) |

## Repository Layout

```text
.
├── .github/workflows/shipguard.yml              # Ready-to-run GitHub Actions gate
├── module1_guardrails/                          # 100% Full (MIT)
│   ├── AGENTS_GUARDRAILS.md
│   ├── .cursorrules
│   ├── CLAUDE.md
│   ├── .agentforge.json
│   ├── agent_precommit_gate.py                  # Zero-dep Python 3.10+ CLI + --self-test
│   └── install_hooks.sh
├── module2_mcp_x402_starter/                    # Open-core skeleton
│   ├── mcp_x402_skeleton.py
│   └── x402_config.json
└── module3_cf_polar_starter/                    # Open-core skeleton
    ├── wrangler.toml
    └── src/worker_skeleton.mjs
```

## Upgrade to the Complete Production Bundle

Get the complete tested Modules 2 & 3 source code, live-socket MCP/x402 tests, constant-time Polar.sh webhook & license key worker, and commercial single-org license at **[https://bm13-agentforge.pages.dev/](https://bm13-agentforge.pages.dev/)**.

---

Built by **Silent Directive LLC** (`silentdirectivellc@gmail.com`). Module 1 is MIT licensed.
