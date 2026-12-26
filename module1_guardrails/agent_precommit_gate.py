#!/usr/bin/env python3
"""AgentForge Fail-Closed Pre-Commit Secret, Syntax & AI-Regression Gate.

Zero third-party dependencies (Python 3.10+ stdlib only).
Checks:
  1. High-precision secret & credential patterns + high-entropy quoted secret heuristic.
  2. Blocked sensitive filenames/extensions and oversized file guard.
  3. Scope allowlist enforcement (`--allow-prefix` or `.agentforge.json`).
  4. AI coding regression checks: merge conflict markers, leftover breakpoints,
     bare `except: pass` swallow blocks (Python AST), destructive shell pipes.
  5. Deterministic compiler/parser checks: Python AST + py_compile, JSON, YAML, TOML,
     Shell (`bash -n`), and JS/MJS (`node --check` when available).

Usage:
  python3 agent_precommit_gate.py --staged
  python3 agent_precommit_gate.py --all-files
  python3 agent_precommit_gate.py --paths src/app.py config.json
  python3 agent_precommit_gate.py --self-test
"""
from __future__ import annotations

import argparse
import ast
import json
import math
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

DEFAULT_CONFIG: dict[str, Any] = {
    "max_file_kb": 512,
    "allowed_prefixes": [],
    "blocked_filenames": [
        ".env",
        ".env.local",
        ".env.production",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
    ],
    "blocked_extensions": [".pem", ".key", ".p12", ".pfx", ".jks"],
    "ignore_dirs": [".git", "node_modules", "__pycache__", ".venv", "venv", "dist"],
    "require_node_check": True,
    "entropy_threshold": 4.5,
    "entropy_min_length": 28,
}

# Secret patterns built carefully so this scanner never embeds a real credential.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("SEC-AWS-KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC-GH-PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("SEC-GH-FINE", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("SEC-STRIPE-LIVE", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("SEC-POLAR-WHSEC", re.compile(r"\bwhsec_[A-Za-z0-9+/=_-]{24,}\b")),
    ("SEC-POLAR-PAT", re.compile(r"\bpolar_oat_[A-Za-z0-9_-]{24,}\b")),
    ("SEC-OPENAI", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("SEC-ANTHROPIC", re.compile(r"\bsk-ant-api[0-9A-Za-z_-]{24,}\b")),
    ("SEC-SLACK", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("SEC-PRIVATE-KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("SEC-BASIC-AUTH-URL", re.compile(r"https?://[^/\s:@]{2,}:[^/\s@]{6,}@[^/\s]+")),
]

HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:api_?key|secret|token|password|passwd|private_?key|webhook_?secret)\b\s*[:=]\s*["']([^"'\s]{24,})["']"""
)

CONFLICT_MARKER_RE = re.compile(r"^(?:<{7}\s|={7}$|>{7}\s)", re.MULTILINE)
JS_DEBUGGER_RE = re.compile(r"^\s*debugger\s*;?\s*(?://.*)?$")
DESTRUCTIVE_SHELL_RE = re.compile(
    r"(?:\brm\s+-rf\s+/(?:\s|$|\*)|\bcurl\b[^\n|]{1,120}\|\s*(?:sh|bash)\b)"
)

PLACEHOLDER_SUBSTRINGS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "replace_me",
    "dummy",
    "redacted",
    "00000000",
    "xxxxxxxx",
)


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(tok in low for tok in PLACEHOLDER_SUBSTRINGS):
        return True
    if len(set(value)) <= 4:
        return True
    return False


def load_config(root: Path, config_path: Path | None) -> dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    candidates = [config_path] if config_path else [root / ".agentforge.json", Path(__file__).parent / ".agentforge.json"]
    for cand in candidates:
        if cand and cand.is_file():
            loaded = json.loads(cand.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cfg.update(loaded)
            break
    return cfg


def validate_basic_yaml(text: str) -> str | None:
    """Zero-dependency strict YAML structural sanity checker for CI & config files."""
    if "\t" in text:
        for idx, line in enumerate(text.splitlines(), 1):
            if "\t" in line and not line.lstrip().startswith("#"):
                return f"line {idx}: tab indentation is forbidden in YAML"
    lines = text.splitlines()
    non_empty = 0
    for idx, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        non_empty += 1
        # Validate balanced single/double quotes on single-line scalars
        in_sq = False
        in_dq = False
        esc = False
        for ch in stripped:
            if esc:
                esc = False
                continue
            if ch == "\\" and in_dq:
                esc = True
                continue
            if ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq:
                break
        if in_sq or in_dq:
            return f"line {idx}: unclosed quote in YAML"
        if not stripped.startswith("-") and ":" not in stripped and not stripped.endswith(("|", ">")):
            # Allow multi-line block scalar content when indented deeper than previous key
            if idx == 1 or len(raw) - len(raw.lstrip(" ")) == 0:
                return f"line {idx}: expected mapping key ':' or sequence item '-'"
    if non_empty == 0:
        return "YAML document is empty"
    return None


def check_python_ast(path: Path, text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        findings.append(
            Finding("SYN-PY", "ERROR", rel, exc.lineno or 1, f"Python syntax error: {exc.msg}")
        )
        return findings

    # Compile check into temp cfile so repo stays spotless
    with tempfile.NamedTemporaryFile(suffix=".pyc", delete=True) as tmp:
        try:
            py_compile.compile(str(path), cfile=tmp.name, doraise=True)
        except py_compile.PyCompileError as exc:
            findings.append(Finding("SYN-PY-COMPILE", "ERROR", rel, 1, str(exc)))

    lines = text.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            is_bare_or_broad = node.type is None or (
                isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException")
            )
            if is_bare_or_broad and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    Finding(
                        "REG-BARE-EXCEPT-PASS",
                        "ERROR",
                        rel,
                        node.lineno,
                        "Fail-closed violation: bare/broad `except: pass` swallows errors silently",
                    )
                )
        elif isinstance(node, ast.Call):
            src_line = lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else ""
            if "agentforge:allow-debug" in src_line:
                continue
            func = node.func
            is_bp = isinstance(func, ast.Name) and func.id == "breakpoint"
            is_pdb = (
                isinstance(func, ast.Attribute)
                and func.attr == "set_trace"
                and isinstance(func.value, ast.Name)
                and func.value.id in ("pdb", "ipdb")
            )
            if is_bp or is_pdb:
                findings.append(
                    Finding("REG-DEBUG", "ERROR", rel, node.lineno, "Leftover Python debugger call detected")
                )
    return findings


def scan_file(path: Path, root: Path, cfg: dict[str, Any], allow_prefixes: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = path.as_posix()

    if allow_prefixes:
        if not any(rel == p.rstrip("/") or rel.startswith(p.rstrip("/") + "/") for p in allow_prefixes):
            findings.append(
                Finding(
                    "SCOPE-BOUNDARY",
                    "ERROR",
                    rel,
                    1,
                    f"Path outside allowed prefixes {allow_prefixes}",
                )
            )

    name = path.name
    if name in cfg.get("blocked_filenames", []):
        findings.append(Finding("FILE-BLOCKED-NAME", "ERROR", rel, 1, f"Sensitive file `{name}` cannot be committed"))
        return findings

    suffix = path.suffix.lower()
    if suffix in cfg.get("blocked_extensions", []):
        findings.append(
            Finding("FILE-BLOCKED-EXT", "ERROR", rel, 1, f"Sensitive key/cert extension `{suffix}` cannot be committed")
        )
        return findings

    size_bytes = path.stat().st_size
    max_bytes = int(cfg.get("max_file_kb", 512)) * 1024
    if size_bytes > max_bytes:
        findings.append(
            Finding(
                "FILE-TOO-LARGE",
                "ERROR",
                rel,
                1,
                f"File size {size_bytes} bytes exceeds max_file_kb={cfg.get('max_file_kb', 512)}",
            )
        )
        return findings

    raw_bytes = path.read_bytes()
    if b"\x00" in raw_bytes[:4096]:
        # Binary asset within size budget — skip text checks
        return findings

    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()

    # 1. Secret pattern scan (line-level pragma `agentforge:allow-secret` ignored for private keys)
    for line_no, line in enumerate(lines, 1):
        allow_inline = "agentforge:allow-secret" in line
        for rule_id, pat in SECRET_PATTERNS:
            m = pat.search(line)
            if m:
                if allow_inline and rule_id != "SEC-PRIVATE-KEY":
                    continue
                if rule_id == "SEC-BASIC-AUTH-URL" and is_placeholder(m.group(0)):
                    continue
                findings.append(
                    Finding(rule_id, "ERROR", rel, line_no, f"Detected credential pattern ({rule_id})")
                )

        if not allow_inline:
            hm = HIGH_ENTROPY_ASSIGN_RE.search(line)
            if hm:
                val = hm.group(1)
                if (
                    len(val) >= int(cfg.get("entropy_min_length", 28))
                    and not is_placeholder(val)
                    and shannon_entropy(val) >= float(cfg.get("entropy_threshold", 4.5))
                ):
                    findings.append(
                        Finding(
                            "SEC-HIGH-ENTROPY",
                            "ERROR",
                            rel,
                            line_no,
                            "High-entropy literal assigned to secret/token variable",
                        )
                    )

        if suffix in (".js", ".mjs", ".cjs", ".ts", ".tsx") and JS_DEBUGGER_RE.match(line):
            if "agentforge:allow-debug" not in line:
                findings.append(Finding("REG-DEBUG", "ERROR", rel, line_no, "Leftover JS debugger statement detected"))

        if suffix in (".sh", ".bash", ".py", ".js", ".mjs") and DESTRUCTIVE_SHELL_RE.search(line):
            if "agentforge:allow-shell" not in line:
                findings.append(
                    Finding("REG-DESTRUCTIVE-SHELL", "ERROR", rel, line_no, "Unguarded destructive shell command")
                )

    for m in CONFLICT_MARKER_RE.finditer(text):
        line_no = text[: m.start()].count("\n") + 1
        findings.append(Finding("REG-CONFLICT-MARKER", "ERROR", rel, line_no, "Git merge conflict marker detected"))

    # 2. Language-specific compile/parse validation
    if suffix == ".py":
        findings.extend(check_python_ast(path, text, rel))
    elif suffix == ".json":
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            findings.append(Finding("SYN-JSON", "ERROR", rel, exc.lineno, f"Invalid JSON: {exc.msg}"))
    elif suffix in (".yml", ".yaml"):
        err = validate_basic_yaml(text)
        if err:
            findings.append(Finding("SYN-YAML", "ERROR", rel, 1, f"Invalid YAML: {err}"))
    elif suffix == ".toml" and tomllib is not None:
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            findings.append(Finding("SYN-TOML", "ERROR", rel, 1, f"Invalid TOML: {exc}"))
    elif suffix in (".js", ".mjs", ".cjs") and cfg.get("require_node_check", True):
        node_bin = shutil.which("node")
        if node_bin:
            proc = subprocess.run([node_bin, "--check", str(path)], capture_output=True, text=True, timeout=15)
            if proc.returncode != 0:
                msg = (proc.stderr or proc.stdout).strip().splitlines()[0] if (proc.stderr or proc.stdout) else "Syntax error"
                findings.append(Finding("SYN-JS", "ERROR", rel, 1, f"Node syntax error: {msg}"))
    elif suffix == ".sh":
        bash_bin = shutil.which("bash")
        if bash_bin:
            proc = subprocess.run([bash_bin, "-n", str(path)], capture_output=True, text=True, timeout=15)
            if proc.returncode != 0:
                findings.append(Finding("SYN-SH", "ERROR", rel, 1, f"Shell syntax error: {proc.stderr.strip()}"))

    return findings


def collect_staged_files(root: Path) -> list[Path]:
    proc = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        cwd=str(root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff --cached failed: {proc.stderr.strip()}")
    return [root / line.strip() for line in proc.stdout.splitlines() if line.strip() and (root / line.strip()).is_file()]


def collect_all_files(root: Path, ignore_dirs: set[str]) -> list[Path]:
    out: list[Path] = []
    for cur_root, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in ignore_dirs)
        for fname in sorted(files):
            p = Path(cur_root) / fname
            if p.is_file():
                out.append(p)
    return out


def run_self_test() -> int:
    """Adversarial end-to-end self-test verifying pass & fail-closed triggers."""
    with tempfile.TemporaryDirectory(prefix="agentforge_gate_test_") as td:
        root = Path(td)
        (root / "src").mkdir()
        (root / "outside").mkdir()

        # 1. Clean fixtures across Python, JSON, YAML, MJS
        clean_py = root / "src" / "clean.py"
        clean_py.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        clean_json = root / "src" / "config.json"
        clean_json.write_text('{"ok": true, "version": 1}\n', encoding="utf-8")
        clean_yaml = root / "src" / "ci.yml"
        clean_yaml.write_text("name: ShipGuard\non:\n  push:\n    branches:\n      - main\n", encoding="utf-8")
        clean_mjs = root / "src" / "util.mjs"
        clean_mjs.write_text("export function sum(a, b) { return a + b; }\n", encoding="utf-8")

        clean_findings: list[Finding] = []
        for p in (clean_py, clean_json, clean_yaml, clean_mjs):
            clean_findings.extend(scan_file(p, root, DEFAULT_CONFIG, ["src"]))
        assert not clean_findings, f"Expected 0 findings on clean fixtures, got {clean_findings}"

        # 2. Synthetic secret injection (built dynamically so zero literals live in source)
        secret_py = root / "src" / "leak.py"
        fake_aws = "AKIA" + "9X8Y7Z6W5V4U3T2S"
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        secret_py.write_text(f'AWS_ID = "{fake_aws}"\nGH = "{fake_gh}"\n', encoding="utf-8")
        sec_rules = {f.rule for f in scan_file(secret_py, root, DEFAULT_CONFIG, ["src"])}
        assert "SEC-AWS-KEY" in sec_rules and "SEC-GH-PAT" in sec_rules, f"Secret detection missed: {sec_rules}"

        # 3. Bare `except: pass`, real `breakpoint()` call, + merge conflict regression
        bad_py = root / "src" / "swallow.py"
        bad_py.write_text("def f():\n    breakpoint()\n    try:\n        return 1\n    except Exception:\n        pass\n", encoding="utf-8")
        bad_rules = {f.rule for f in scan_file(bad_py, root, DEFAULT_CONFIG, ["src"])}
        assert "REG-BARE-EXCEPT-PASS" in bad_rules, f"Bare except missed: {bad_rules}"
        assert "REG-DEBUG" in bad_rules, f"AST debugger call missed: {bad_rules}"

        conflict_txt = root / "src" / "readme.md"
        conflict_txt.write_text("hello\n" + "<" * 7 + " HEAD\nworld\n" + "=" * 7 + "\n" + ">" * 7 + " main\n", encoding="utf-8")
        conf_rules = {f.rule for f in scan_file(conflict_txt, root, DEFAULT_CONFIG, ["src"])}
        assert "REG-CONFLICT-MARKER" in conf_rules, f"Conflict marker missed: {conf_rules}"

        # 4. Scope allowlist violation
        outside_py = root / "outside" / "drift.py"
        outside_py.write_text("x = 1\n", encoding="utf-8")
        scope_rules = {f.rule for f in scan_file(outside_py, root, DEFAULT_CONFIG, ["src"])}
        assert "SCOPE-BOUNDARY" in scope_rules, f"Scope boundary missed: {scope_rules}"

        # 5. Broken JSON syntax
        broken_json = root / "src" / "broken.json"
        broken_json.write_text("{bad json", encoding="utf-8")
        json_rules = {f.rule for f in scan_file(broken_json, root, DEFAULT_CONFIG, ["src"])}
        assert "SYN-JSON" in json_rules, f"Broken JSON missed: {json_rules}"

    print(
        json.dumps(
            {
                "gate": "agent_precommit_gate",
                "self_test": "PASS",
                "cases_verified": 6,
                "rules_proven": [
                    "CLEAN-PASS",
                    "SEC-AWS-KEY",
                    "SEC-GH-PAT",
                    "REG-BARE-EXCEPT-PASS",
                    "REG-CONFLICT-MARKER",
                    "SCOPE-BOUNDARY",
                    "SYN-JSON",
                ],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AgentForge Fail-Closed Pre-Commit Gate")
    parser.add_argument("--staged", action="store_true", help="Scan git staged files")
    parser.add_argument("--all-files", action="store_true", help="Scan all non-ignored files under --root")
    parser.add_argument("--paths", nargs="*", help="Explicit file paths to scan")
    parser.add_argument("--root", default=".", help="Repository root directory")
    parser.add_argument("--config", help="Optional path to .agentforge.json")
    parser.add_argument("--allow-prefix", action="append", default=[], help="Restrict edits to prefix(es)")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--self-test", action="store_true", help="Run adversarial self-test suite")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    root = Path(args.root).resolve()
    cfg = load_config(root, Path(args.config) if args.config else None)
    allow_prefixes = args.allow_prefix or list(cfg.get("allowed_prefixes") or [])

    targets: list[Path] = []
    if args.paths:
        targets = [Path(p).resolve() for p in args.paths if Path(p).is_file()]
    elif args.staged:
        targets = collect_staged_files(root)
    elif args.all_files:
        targets = collect_all_files(root, set(cfg.get("ignore_dirs", [])))
    else:
        parser.error("Specify one of --staged, --all-files, --paths, or --self-test")

    all_findings: list[Finding] = []
    for target in targets:
        all_findings.extend(scan_file(target, root, cfg, allow_prefixes))

    status = "PASS" if not all_findings else "FAIL"
    payload = {
        "status": status,
        "files_scanned": len(targets),
        "finding_count": len(all_findings),
        "findings": [asdict(f) for f in all_findings],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"[AgentForge Gate] {status}: scanned {len(targets)} file(s), {len(all_findings)} finding(s)")
        for f in all_findings:
            print(f"  - [{f.rule}] {f.path}:{f.line} — {f.message}")

    return 0 if not all_findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
