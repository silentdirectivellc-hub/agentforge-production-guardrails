#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
HOOK_PATH="${REPO_ROOT}/.git/hooks/pre-commit"
GATE_SCRIPT="${REPO_ROOT}/module1_guardrails/agent_precommit_gate.py"

if [ ! -f "${GATE_SCRIPT}" ]; then
  echo "ERROR: agent_precommit_gate.py not found at ${GATE_SCRIPT}" >&2
  exit 1
fi

cat > "${HOOK_PATH}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
python3 "${REPO_ROOT}/module1_guardrails/agent_precommit_gate.py" --staged --root "${REPO_ROOT}"
EOF

chmod +x "${HOOK_PATH}"
echo "[AgentForge] Installed fail-closed pre-commit hook at ${HOOK_PATH}"
