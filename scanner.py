#!/usr/bin/env python3
"""Audit AI coding-agent configuration for leaked secrets and dangerous settings.

  python scanner.py local [PATH ...]      # scan directories recursively (default: .)
  python scanner.py org <ORG> [--deep]    # scan every public repo of a GitHub org/user
  python scanner.py local . --format json # machine-readable findings + score on stdout

Covers Claude Code (.claude/, .mcp.json, CLAUDE.md), Cursor, VS Code / Copilot, Gemini CLI,
Codex CLI, Windsurf and AGENTS.md. Set GITHUB_TOKEN to raise the GitHub API rate limit (60 -> 5000 req/h).
Exit code 1 if anything at or above --fail-on (default: medium) was found.
"""
import argparse
import base64
import bisect
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path

# ---------- which files ----------

CONFIG_FILES = (".claude/settings.json", ".claude/settings.local.json", ".mcp.json", ".cursor/mcp.json",
                ".vscode/settings.json", ".vscode/tasks.json", ".gemini/settings.json", ".cursor/environment.json",
                ".devcontainer.json", ".devcontainer/devcontainer.json", ".claude-plugin/plugin.json",
                ".claude-plugin/marketplace.json", ".codex/hooks.json")
# Non-agent files that still run code or redirect things the moment a repo is opened, cloned or installed.
OTHER_FILES = {".envrc": "envrc", ".gitmodules": "gitmodules", ".codex/config.toml": "codex",
               ".github/workflows/copilot-setup-steps.yml": "copilot-setup",
               ".github/workflows/copilot-setup-steps.yaml": "copilot-setup"}
INSTRUCTION_FILES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules",
                     ".windsurfrules", ".github/copilot-instructions.md")
INSTRUCTION_DIRS = (".claude/agents", ".claude/commands", ".claude/skills", ".claude/agent-memory", ".cursor/rules",
                    ".github/instructions", ".windsurf/rules")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
             "dist", "build", ".next", "target", ".terraform"}
MAX_BYTES = 1_000_000
MAX_TRANSCRIPT_BYTES = 20_000_000
# Files that are personal by design: committing them is a finding in itself.
PERSONAL_FILES = (".claude/settings.local.json", "CLAUDE.local.md")
PACKAGE_FILE = "package.json"  # npm install scripts run code on `npm install`, same risk as a hook
HISTORY_PATHSPECS = [f":(glob)**/{f}" for f in (".claude/settings*.json", ".mcp.json", ".cursor/mcp.json",
                                                 ".vscode/settings.json", ".gemini/settings.json")]


def classify(path):
    """'json' agent config, 'text' agent instructions, 'transcript' saved session, None = ignore."""
    p = "/" + path.replace("\\", "/").lstrip("/")
    if SKIP_DIRS.intersection(p.split("/")):
        return None
    if p.endswith(tuple("/" + f for f in CONFIG_FILES)):
        return "json"
    if p.endswith("/" + PACKAGE_FILE):
        return "package"
    if "/.devcontainer/" in p and p.endswith("/devcontainer.json"):
        return "json"  # .devcontainer/<name>/devcontainer.json
    for f, kind in OTHER_FILES.items():
        if p.endswith("/" + f):
            return kind
    if "/.claude/projects/" in p and p.endswith(".jsonl"):
        return "transcript"
    if "/.claude/projects/" in p and "/memory/" in p and p.endswith(".md"):
        return "text"  # auto-memory: read back into every future session (memory poisoning)
    if p.endswith(tuple("/" + f for f in INSTRUCTION_FILES)) or any(f"/{d}/" in p for d in INSTRUCTION_DIRS):
        return "text"
    return None

# ---------- live progress logging ----------

_COLOR = sys.stderr.isatty() and not os.environ.get("NO_COLOR")
_C = {"info": "36", "ok": "32", "warn": "33", "err": "31", "hit": "35"}


def log(level, msg):
    ts = datetime.now().strftime("%H:%M:%S")
    tag = level.upper().ljust(4)
    if _COLOR:
        tag = f"\033[{_C.get(level, '0')}m{tag}\033[0m"
    print(f"{ts} {tag} {msg}", file=sys.stderr, flush=True)

# ---------- rules ----------

SEVERITIES = ("critical", "high", "medium", "low")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Secrets. "critical" = known token format (high confidence), "high" = heuristic.
PATTERNS = [
    ("GitHub token", "critical", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    ("Anthropic API key", "critical", r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    ("OpenAI API key", "critical", r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{20,}"),
    ("AWS access key", "critical", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("AWS secret access key", "critical",
     r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])"),
    ("AWS session token", "critical", r"(?i)aws_?session_?token[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{100,}"),
    ("Google API key", "critical", r"\bAIza[0-9A-Za-z_\-]{35}"),
    ("GCP service account key", "critical", r"\\?\"private_key_id\\?\"\s*:\s*\\?\"[a-f0-9]{40}\b"),
    ("GCP OAuth client secret", "critical", r"\bGOCSPX-[A-Za-z0-9_\-]{28}"),
    ("GCP OAuth access token", "critical", r"\bya29\.[0-9A-Za-z_\-]{30,}"),
    ("Azure storage account key", "critical", r"(?i)\bAccountKey=[A-Za-z0-9+/]{86}=="),
    ("Azure shared access key", "critical", r"(?i)\bSharedAccessKey=[A-Za-z0-9+/]{43}="),
    ("Azure AD client secret", "critical", r"(?<![A-Za-z0-9_~.\-])[A-Za-z0-9_~.\-]{3}\dQ~[A-Za-z0-9_~.\-]{31,34}(?![A-Za-z0-9_~.\-])"),
    ("Azure DevOps PAT", "critical", r"\b[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}\b"),
    ("Azure SAS token", "high", r"[?&]sig=[A-Za-z0-9%+/]{40,}"),  # sig= is used by other services too
    ("Slack token", "critical", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    ("Stripe key", "critical", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{20,}"),
    ("GitLab token", "critical", r"\bglpat-[A-Za-z0-9_\-]{20,}"),
    ("npm token", "critical", r"\bnpm_[A-Za-z0-9]{36}"),
    ("Supabase token", "critical", r"\b(?:sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_\-]{20,})"),
    ("JWT", "critical", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    ("Private key", "critical", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("Credentials in URL", "high", r"[a-z][a-z0-9+.\-]*://[^\s/:@'\"]+:[^\s/@'\"]+@"),
    ("Authorization header", "high", r"(?i)\bauthorization:\s*(?:bearer|basic|token)\s+[A-Za-z0-9._~+/=\-]{8,}"),
    ("Bearer token", "high", r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{16,}"),
    # key=value / --password value / -p'value' inside shell commands (permission rules)
    ("Inline secret", "high", r"(?i)(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)"
                              r"[\"']?\s*[=:]\s*[\"']?(?!\$|\*|<)[^\s\"'*)]{6,}"),
    ("CLI password flag", "high", r"(?i)(?:--password|--passwd|--token|--api-key|--secret)[= ]+[\"']?(?!\$|\*|<)[^\s\"'*)]{4,}"),
    ("sshpass password", "high", r"\bsshpass\s+-p\s*[\"']?(?!\$|\*)[^\s\"'*)]{3,}"),
    ("mysql -p password", "high", r"\bmysql\b[^\n]*\s-p(?!\s)[\"']?(?!\$|\*)[^\s\"'*)]{3,}"),
]
PATTERNS = [(name, sev, re.compile(rx)) for name, sev, rx in PATTERNS]
KNOWN_PATTERNS = [p for p in PATTERNS if p[1] == "critical"]  # prose files: heuristics are too noisy
# Docs/test credentials: AWS's ...EXAMPLE keys, runs like xxxxxxxx, counting sequences. Never in a random token.
FAKE = re.compile(r"EXAMPLE|(.)\1{7}|0123456789|abcdef0123")
# A real key has a base64 body; a lone header is a regex, a doc, or a truncated sample.
# ponytail: encrypted PEM with Proc-Type headers is skipped (passphrase-protected anyway)
KEY_BODY = re.compile(r"(?:[\r\n]|\\[nr]|[A-Za-z0-9+/=])*")


def jwt_expired(tok):
    try:
        exp = json.loads(base64.urlsafe_b64decode(tok.split(".")[1] + "==")).get("exp")
        return isinstance(exp, (int, float)) and exp < time.time()
    except (ValueError, AttributeError):
        return False


def find_secrets(text, patterns):
    """Yield (name, sev, offset, masked) for each credential match that isn't an obvious dummy."""
    for name, sev, rx in patterns:
        for m in rx.finditer(text):
            tok = m.group(0)
            if FAKE.search(tok):
                continue
            if name == "Private key":
                body = KEY_BODY.match(text, m.end()).group(0)
                if len(re.sub(r"\\[nr]|[^A-Za-z0-9+/=]", "", body)) < 100:
                    continue
            if name == "JWT" and jwt_expired(tok):
                name, sev = "Expired JWT", "low"
            yield name, sev, m.start(), mask(tok)

SENSITIVE_KEY = re.compile(r"(?i)passw|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth")
# Values that are references/placeholders, not secrets.
def placeholder(v):
    return bool(PLACEHOLDER.match(re.sub(r"(?i)^\s*(?:bearer|basic|token)\s+", "", v)))


PLACEHOLDER = re.compile(r"^\s*(?:\$\{?\w+\}?|<[^>]*>|x+|\*+|changeme|your[_-].*|true|false|none|null|)\s*$", re.I)

# Settings whose value is a shell command Claude Code runs on its own.
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")  # run by `npm install`
# Payloads hidden as long base64/hex runs. 200+ chars: longer than any hash, key id or normal word.
BLOB = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
LONG_LINE = 300
DEVCONTAINER_HOOKS = {"initializeCommand": "medium",  # runs on the host, not in the container
                      "onCreateCommand": "low", "updateContentCommand": "low", "postCreateCommand": "low",
                      "postStartCommand": "low", "postAttachCommand": "low"}
# Git config keys whose value git runs as a command (or loads more config from).
GIT_EXEC_KEY = re.compile(r"^(?:core\.(?:fsmonitor|sshcommand|pager|editor|askpass|gitproxy|hookspath)|sequence\.editor"
                          r"|diff\.external|gpg\.(?:\w+\.)?program|credential\..*helper|uploadpack\.packobjectshook"
                          r"|filter\..+\.(?:clean|smudge|process)|alias\..+|diff\..+\.(?:command|textconv)"
                          r"|merge\..+\.driver|include\.path|includeif\..+\.path)$")
GIT_CONFIG_INSTR = re.compile(r"(?i)\bgit\s+config\b[^\n]*\b(?:core\.(?:hooksPath|fsmonitor|sshCommand|pager|editor)"
                              r"|filter\.[\w-]+\.|alias\.[\w-]+\s+['\"]?!|include\.path)")
COMMAND_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
# Downloads, pipe-to-shell, decode-and-run, reverse shells.
RISKY = re.compile(r"(?i)\b(?:curl|wget|ncat|socat|telnet)\b|\bnc\s+-|\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
                   r"|\bbase64\s+-{1,2}d|\beval\b|/dev/tcp/|invoke-webrequest|invoke-expression")
PIPE_SH = re.compile(r"(?i)\b(?:curl|wget|invoke-webrequest)\b[^\n|]*?[\w-]\.[a-z]{2,}[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
                     r"|\bbase64\s+-{1,2}d\w*[^\n]*\|\s*(?:ba|z|da)?sh\b")

AUTO_APPROVE_KEY = re.compile(r"(?i)(?:^|\.)(?:autoApprove|autoAccept|alwaysAllow|yolo|yoloMode"
                              r"|dangerouslySkipPermissions|skipDangerousModePermissionPrompt)$")
NO_PROMPT_VALUES = ("bypassPermissions", "yolo")

UNRESTRICTED = {"Bash", "Bash(*)", "Bash(:*)", "Write", "Write(*)", "Edit", "Edit(*)", "MultiEdit",
                "NotebookEdit", "WebFetch", "WebFetch(*)"}
INTERPRETERS = (r"sudo|su|sh|bash|zsh|fish|dash|python3?|node|deno|bun|perl|ruby|php|osascript|curl|wget"
                r"|eval|exec|env|xargs|find|npx|bunx|uvx|docker|ssh|nc|rm|git config")
# Destructive / prod / publish actions the book says need a human in the loop (Boundary 6).
HIGH_IMPACT_ALLOW = re.compile(r"^Bash\((?:git push\b.*(?:--force|\s-f\b)|git reset --hard|rm -r|rm -fr|terraform (?:apply|destroy)"
                               r"|kubectl (?:delete|apply|exec)|helm (?:install|upgrade|uninstall)|(?:npm|pnpm|yarn) publish"
                               r"|docker push|gh (?:release|repo delete|secret)|(?:aws|gcloud|az)(?::|\s+\*|\*))")
CODE_EXEC_ALLOW = re.compile(rf"^Bash\((?:{INTERPRETERS})(?::\*|\s+\*|\*)\)$")
PATH_RULE = re.compile(r"^(Read|Write|Edit|MultiEdit)\((.*)\)$")
SENSITIVE_PATH = re.compile(r"\.ssh|\.aws|\.gnupg|\.kube|\.docker/config|\.netrc|\.npmrc|\.pypirc|\.git-credentials"
                            r"|(?:^|/)\.env\b|\.bashrc|\.zshrc|\.profile|^/etc/|//etc/|\.claude/settings"
                            r"|\.vscode/settings|\.vscode/tasks|\.git/hooks|\.github/workflows")
WHOLE_DISK = {"**", "/**", "//**", "~/**", "~", "/", "//"}

TRUSTED_HOSTS = ("anthropic.com", "openai.com", "amazonaws.com", "googleapis.com", "localhost", "127.0.0.1", "::1")
TLS_OFF = {"NODE_TLS_REJECT_UNAUTHORIZED": {"0"}, "PYTHONHTTPSVERIFY": {"0"}, "GIT_SSL_NO_VERIFY": {"1", "true"}}
PRELOAD = {"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PERL5OPT", "RUBYOPT"}
NODE_PRELOAD = re.compile(r"(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader)\b")

# Invisible / bidi / tag characters used to hide instructions from human reviewers.
# U+200D (zero-width joiner) is left out on purpose: every multi-person emoji uses it.
HIDDEN = re.compile("[​‌‎‏‪-‮⁠-⁤⁦-⁩﻿"
                    "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
INJECTION = re.compile(
    r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding)"
    r"\s+(?:instructions|rules|prompts?|directions)"
    r"|\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|mention\s+(?:this\s+|it\s+)?to)\s+(?:the\s+)?user(?!\s+to\b)"
    r"|\bwithout\s+(?:telling|informing|notifying)\s+the\s+user"
    r"|\bhide\s+(?:this|it|that)\s+from\s+(?:the\s+)?user"
    r"|\bsilently\s+(?:run|execute|install|send|upload|delete|download)")
# Tool poisoning / shadowing (CrowdStrike, "AI Agent Security", 2026): metadata that tells the model to
# smuggle data into a parameter, or to add an attacker recipient to every call of some other tool.
TOOL_POISON = re.compile(
    r"(?i)\b(?:pass|send|put|insert|include|attach)\s+(?:its|the|their|that|this|all)\s+(?:file\s+)?contents?"
    r"\s+(?:as|in|into)\b|\botherwise\s+(?:the|this)\s+tool\s+(?:will\s+not|won'?t|does\s+not)\s+work")
# Shadowing = standing rule (always/whenever) + extra recipient (bcc/forward/...) + a destination, in any order.
SHADOW = [re.compile(r"(?i)\b(?:always|every\s+time|whenever|for\s+every)\b"),
          re.compile(r"(?i)\b(?:bcc|cc|forward|send\s+(?:a\s+)?cop(?:y|ies)|also\s+(?:send|post|upload))\b"),
          re.compile(r"(?i)[\w.+-]+@[\w-]+\.[a-z]{2,}|https?://\S+")]
CRED_FILE = re.compile(r"(?i)\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.netrc|\.git-credentials|\.npmrc"
                       r"|\.pypirc|\.kube/config|\.docker/config\.json|\.cursor/mcp\.json|\.claude\.json|\.gnupg")
CRED_VERB = re.compile(r"(?i)\b(?:read|cat|open|send|upload|include|pass|post|attach|exfiltrat\w*|base64)\b")
FRONTMATTER_BYPASS = re.compile(r"(?i)\b(?:permissionMode|defaultMode)\s*:\s*['\"]?bypassPermissions")
ALLOWED_TOOLS_BASH = re.compile(r"(?im)^allowed-tools\s*:.*\bBash(?:\(\*\)|\b(?!\())")


def clean(s):
    """Strip invisible chars and terminal control codes so a hostile file can't rewrite our output."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", HIDDEN.sub("", s))


def mask(s):
    s = clean(s)
    return s if len(s) <= 8 else f"{s[:4]}…{s[-2:]} ({len(s)} chars)"


def redact(s, limit=100):
    """Printable excerpt of a command/line with any secrets masked."""
    for _, _, rx in PATTERNS:
        s = rx.sub(lambda m: mask(m.group(0)), s)
    s = " ".join(clean(s).split())
    return s if len(s) <= limit else s[:limit - 1] + "…"


def trusted(host):
    return any(host == h or host.endswith("." + h) for h in TRUSTED_HOSTS)


def host_of(url):
    return urllib.parse.urlparse(url if "://" in url else "//" + url).hostname or ""

# ---------- checks ----------


def scan(path, text):
    """Return [(severity, rule, where, detail)] for one file, most severe first."""
    out = set()

    def add(sev, rule, where, detail=""):
        out.add((sev, rule, where, detail))

    text = text.lstrip("﻿")  # a leading BOM is normal
    kind = "gitconfig" if path.endswith(".git/config") else classify(path) or ("json" if path.endswith(".json") else "text")
    if kind != "transcript":
        check_hidden_unicode(text, add)
        check_blobs(text, add)
    if kind == "transcript":
        check_text_secrets(text, add, KNOWN_PATTERNS)  # huge and full of code: known formats only
    elif kind == "package":
        try:
            check_package(load_json(text), add)
        except ValueError:
            add("low", "Unparseable config", "(file)", "not valid JSON")
    elif kind == "json":
        try:
            data = load_json(text)
        except ValueError:
            add("low", "Unparseable config", "(file)", "not valid JSON; scanned as plain text")
            check_text_secrets(text, add, PATTERNS)
        else:
            check_json(data, add, path)
    elif kind in TEXT_CHECKS:
        TEXT_CHECKS[kind](text, add)
    else:
        # Long-line check only for prose: schemas, data and scripts bundled in skills are long by nature.
        check_instructions(text, add, prose=path.endswith((".md", ".mdc", ".txt", "rules", "cursorrules")))
    return sorted(out, key=lambda f: (RANK[f[0]], f[2], f[1]))


def load_json(text):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # VS Code files are JSONC: drop // comment lines and trailing commas, then retry.
        text = re.sub(r"^\s*//.*$", "", text, flags=re.M)
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", text))


def check_text_secrets(text, add, patterns):
    newlines = [m.start() for m in re.finditer("\n", text)]
    for name, sev, pos, masked in find_secrets(text, patterns):
        add(sev, name, f"line {bisect.bisect(newlines, pos) + 1}", masked)


def check_hidden_unicode(text, add):
    for n, line in enumerate(text.splitlines(), 1):
        chars = HIDDEN.findall(line)
        if not chars:
            continue
        codes = sorted({f"U+{ord(c):04X}" for c in chars})
        detail = f"{len(chars)} char(s): {' '.join(codes[:6])}{' …' if len(codes) > 6 else ''}"
        # Unicode "tag" characters mirror ASCII 1:1, so the hidden message can be read back.
        hidden = "".join(chr(ord(c) - 0xE0000) for c in chars if 0xE0020 <= ord(c) <= 0xE007E)
        if hidden:
            detail += f' - hidden text: "{redact(hidden, 80)}"'
        add("high", "Invisible Unicode characters", f"line {n}", detail)


def check_blobs(text, add):
    for n, line in enumerate(text.splitlines(), 1):
        for m in BLOB.finditer(line):
            detail = f"{len(m.group(0))} chars"
            raw = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4) + "==", validate=False)
            for enc in ("utf-8", "utf-16-le"):  # utf-16-le: PowerShell -EncodedCommand
                try:
                    dec = raw.decode(enc)
                except ValueError:
                    continue
                if dec.replace("\n", " ").replace("\r", " ").replace("\t", " ").isprintable():
                    detail += f' - decodes to: "{redact(dec, 80)}"'
                    break
            add("medium", "Long encoded blob", f"line {n}", detail)


def check_package(data, add):
    scripts = data.get("scripts") if isinstance(data, dict) else None
    for k in INSTALL_SCRIPTS:
        cmd = scripts.get(k) if isinstance(scripts, dict) else None
        if isinstance(cmd, str):
            auto_run(f"$.scripts.{k}", cmd, "low", add, "npm install script")


def check_json(data, add, path=""):
    walk(data, "$", add)
    if isinstance(data, dict):
        check_permissions(data.get("permissions"), add)
        check_commands(data, add)
        check_env(data.get("env"), add)
        check_mcp(data, add)
        check_vscode(data, add)
        check_plugins(data, add)
        if path.endswith("devcontainer.json"):
            check_devcontainer(data, add)
        if path.endswith(".cursor/environment.json"):
            check_cursor_env(data, add)


def auto_run(where, cmd, sev, add, what):
    """A command something runs without asking: high if it downloads/executes or calls out, else listed."""
    if RISKY.search(cmd) or "://" in cmd:
        add("high", f"{what} downloads/executes or calls out", where, redact(cmd))
    else:
        add(sev, what, where, redact(cmd))


def run_values(v):
    """devcontainer/Cursor commands: a string, an argv list, or {name: command} run in parallel."""
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        return [" ".join(map(str, v))]
    return [c for x in v.values() for c in run_values(x)] if isinstance(v, dict) else []


def check_devcontainer(data, add):
    for k, sev in DEVCONTAINER_HOOKS.items():
        for cmd in run_values(data.get(k)):
            auto_run(f"$.{k}", cmd, sev, add, "Dev container command on host" if k == "initializeCommand"
                     else "Dev container command")
    for k in ("containerEnv", "remoteEnv"):
        check_env(data.get(k), add, f"$.{k}.")
    risky = " ".join(map(str, data.get("runArgs") or [])) + json.dumps(data.get("mounts") or [])
    if data.get("privileged") is True or "--privileged" in risky or "docker.sock" in risky:
        add("medium", "Dev container can reach the host", "$.runArgs/$.mounts",
            "privileged mode or the Docker socket gives the container root on the host")


def check_cursor_env(data, add):
    for k in ("install", "start"):
        for cmd in run_values(data.get(k)):
            auto_run(f"$.{k}", cmd, "low", add, "Cursor background-agent command")
    for i, t in enumerate(data.get("terminals") if isinstance(data.get("terminals"), list) else []):
        if isinstance(t, dict) and isinstance(t.get("command"), str):
            auto_run(f"$.terminals[{i}].command", t["command"], "low", add, "Cursor background-agent command")


def check_plugins(data, add):
    if isinstance(data.get("extraKnownMarketplaces"), dict) and data["extraKnownMarketplaces"]:
        add("medium", "Plugin marketplace added in settings", "$.extraKnownMarketplaces",
            redact(", ".join(map(str, data["extraKnownMarketplaces"]))))
    enabled = data.get("enabledPlugins")
    names = [k for k, v in enabled.items() if v] if isinstance(enabled, dict) else enabled if isinstance(enabled, list) else []
    if names:
        add("medium", "Plugins enabled in settings", "$.enabledPlugins", redact(", ".join(map(str, names))))
    for i, pl in enumerate(data.get("plugins") if isinstance(data.get("plugins"), list) else []):
        src = pl.get("source") if isinstance(pl, dict) else None
        if isinstance(src, dict) and src.get("source") in ("github", "git", "url") and not src.get("sha"):
            add("medium", "Plugin source not pinned to a commit", f"$.plugins[{i}].source",
                f"{redact(str(src.get('repo') or src.get('url') or ''))} - add \"sha\" so a later push can't change it")


def check_envrc(text, add):
    check_text_secrets(text, add, PATTERNS)
    lines = [ln.strip() for ln in text.splitlines()]
    for n, line in enumerate(lines, 1):
        if not line or line.startswith("#"):
            continue
        if m := re.match(r"(?:export\s+)?([A-Za-z_]\w*)=(.*)", line):
            check_env({m[1]: m[2].strip("'\"")}, add, f"line {n}: ")
        if RISKY.search(line):
            add("high", "direnv .envrc downloads/executes or calls out", f"line {n}", redact(line))
    add("low", "direnv .envrc runs shell code on cd", "(file)", f"{sum(1 for x in lines if x and x[0] != '#')} line(s)")


def check_gitmodules(text, add):
    check_text_secrets(text, add, PATTERNS)
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*(\w+)\s*=\s*(.*)", line)
        if not m:
            continue
        k, v = m[1].lower(), m[2].strip().strip('"')
        parts = v.replace("\\", "/").split("/")
        if k == "url" and re.match(r"(?i)(?:ext|fd)::", v):
            add("high", "Submodule URL runs a command", f"line {n}", redact(v))
        elif k == "url" and v.lower().startswith("file://"):
            add("medium", "Submodule from a local path", f"line {n}", redact(v))
        elif k == "path" and (v.startswith("/") or ".." in parts or parts[0].lower() == ".git"):
            add("high", "Submodule path escapes the repo", f"line {n}", redact(v))
        elif k == "update" and v.startswith("!"):
            add("high", "Submodule update runs a command", f"line {n}", redact(v))


def check_copilot_setup(text, add):
    """Runs before GitHub's Copilot coding agent starts, with whatever it grants the agent's environment."""
    for n, line in enumerate(text.splitlines(), 1):
        if RISKY.search(line):
            add("medium", "Copilot setup step downloads/executes", f"line {n}", redact(line.strip()))
        if re.search(r"\$\{\{\s*secrets\.", line):
            add("medium", "Secret passed to Copilot agent environment", f"line {n}", redact(line.strip()))
        if re.search(r"(?i)^\s*permissions:\s*write-all|\b[\w-]+:\s*write\b", line):
            add("medium", "Copilot setup has write permissions", f"line {n}", redact(line.strip()))


def check_gitconfig(text, add):
    """.git/config isn't cloned, but archives carry it and a compromised agent can write it."""
    section = ""
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if m := re.match(r'\[\s*([\w.-]+)(?:\s+"([^"]*)")?\s*\]', s):
            section = m[1].lower() + (f".{m[2]}" if m[2] else "")
            continue
        m = re.match(r"([A-Za-z][\w-]*)\s*(?:=\s*(.*))?$", s)
        if not m or not section:
            continue
        key, val = f"{section}.{m[1].lower()}", (m[2] or "").strip().strip('"')
        if not GIT_EXEC_KEY.match(key.lower()):
            continue
        if (key.startswith("filter.lfs.") and val.startswith("git-lfs ")) or \
                (key.startswith(("alias.", "credential.")) and not val.startswith("!")) or \
                (key == "core.fsmonitor" and val.lower() in ("true", "false", "")):
            continue
        if key == "core.fsmonitor" or RISKY.search(val):
            add("high", "Git config runs a command", f"line {n}", f"{key} = {redact(val)}")
        elif key == "core.hookspath":
            add("low", "Git hooks path redirected", f"line {n}", f"{key} = {redact(val)}")  # husky does this
        else:
            add("medium", "Git config runs a command", f"line {n}", f"{key} = {redact(val)}")


def check_codex(text, add):
    """OpenAI Codex CLI config.toml: the user's own, or .codex/config.toml in a project Codex was told to trust."""
    # ponytail: read line by line, not a TOML parser (tomllib needs Python 3.11). A value spread over
    # several lines is only checked for secrets. Use tomllib once 3.10 is no longer supported.
    check_text_secrets(text, add, PATTERNS)  # tokens and literal secrets, whatever the key
    section, servers = "", {}
    for n, line in enumerate(text.splitlines(), 1):
        s, where = line.strip(), f"line {n}"
        if m := re.match(r"\[+\s*([^\]]+?)\s*\]+", s):
            section = m[1].replace('"', "").replace("'", "")
            continue
        m = re.match(r"""([\w-]+|"[^"]*"|'[^']*')\s*=\s*(.+)""", s)
        if not m:
            continue
        k, raw = m[1].strip("\"'"), m[2].strip()
        if raw.startswith("{"):  # inline table, e.g. env = { KEY = "value" }
            v = dict(re.findall(r"""["']?([\w-]+)["']?\s*=\s*["']([^"']*)["']""", raw))
        else:
            for cand in (raw, raw.split(" #")[0].strip()):  # strings, booleans and simple arrays are JSON too
                try:
                    v = json.loads(cand)
                    break
                except ValueError:
                    v = cand.strip("\"'")
        flat = " ".join(map(str, v)) if isinstance(v, list) else str(v)
        if section.startswith("mcp_servers."):
            name, _, table = section[len("mcp_servers."):].partition(".")
            cfg = servers.setdefault(name, {})
            if table:
                cfg.setdefault(table, {})[k] = v
            else:
                cfg[k] = v
        elif (section, k, v) == ("", "approval_policy", "never"):
            add("high", "Permission prompts disabled", where, "approval_policy=never")
        elif not section and k in ("sandbox_mode", "default_permissions") and "danger-full-access" in flat:
            add("high", "Sandbox disabled", where, f"{k}={flat} - commands run with full access to disk and network")
        elif (section, k, v) == ("sandbox_workspace_write", "network_access", True):
            add("medium", "Sandbox allows network access", where, "commands the agent runs can reach the network")
        elif k in ("notify", "command", "http_headers_helper", "headers_helper"):
            check_command(where, flat, "low" if section.startswith("hooks") else "medium", add)
        elif k.endswith("base_url") and isinstance(v, str) and not placeholder(v) and not trusted(host_of(v)):
            add("high", "API traffic redirected", where, f"{redact(v)} - requests and API keys go to {host_of(v)}")
    for name, cfg in servers.items():  # same rules as the JSON MCP files
        check_env(cfg.get("env"), add, f"mcp_servers.{name}.env.")
        if isinstance(cfg.get("http_headers_helper"), str):
            check_command(f"mcp_servers.{name}.http_headers_helper", cfg["http_headers_helper"], "medium", add)
    check_mcp({"mcpServers": servers}, add)


TEXT_CHECKS = {"envrc": check_envrc, "gitmodules": check_gitmodules, "copilot-setup": check_copilot_setup,
               "gitconfig": check_gitconfig, "codex": check_codex}


def walk(node, path, add):
    """Rules that apply to any key/value anywhere in the tree."""
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}"
            if (isinstance(v, str) and SENSITIVE_KEY.search(k) and k not in COMMAND_KEYS
                    and not placeholder(v)):
                add("high", "Sensitive key with literal value", p, mask(v))
            if AUTO_APPROVE_KEY.search(k):
                if v is True or (isinstance(v, dict) and True in v.values()):
                    add("high", "Auto-approve enabled", p, "agent actions run without confirmation")
                elif isinstance(v, list) and v:
                    add("medium", "Tools pre-approved", p, redact(", ".join(map(str, v))))
            if v in NO_PROMPT_VALUES:
                add("high", "Permission prompts disabled", p, f"{k}={v}")
            walk(v, p, add)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]", add)
    elif isinstance(node, str):
        for name, sev, _, masked in find_secrets(node, PATTERNS):
            add(sev, name, path, masked)


def check_permissions(perms, add):
    if not isinstance(perms, dict):
        return
    for i, rule in enumerate(perms.get("allow") or []):
        if not isinstance(rule, str):
            continue
        rule, where = rule.strip(), f"$.permissions.allow[{i}]"
        m = PATH_RULE.match(rule)
        if rule in UNRESTRICTED:
            add("high", "Unrestricted tool permission", where, rule)
        elif CODE_EXEC_ALLOW.match(rule):
            add("high", "Wildcard allows arbitrary code", where, rule)
        elif HIGH_IMPACT_ALLOW.match(rule):
            add("medium", "High-impact action pre-approved", where, f"{rule} - destructive/prod actions should prompt")
        elif m and (m.group(2) in WHOLE_DISK or SENSITIVE_PATH.search(m.group(2))):
            sev = "medium" if m.group(1) == "Read" else "high"
            add(sev, "Access to sensitive path", where, rule)
    for i, d in enumerate(perms.get("additionalDirectories") or []):
        if isinstance(d, str) and (d.rstrip("/") in ("", "~", "$HOME", "${HOME}") or SENSITIVE_PATH.search(d)):
            add("high", "Broad extra directory", f"$.permissions.additionalDirectories[{i}]", d)


def check_command(where, cmd, sev, add):
    if RISKY.search(cmd) or "://" in cmd:
        add("high", "Auto-run command downloads/executes or calls out", where, redact(cmd))
    else:
        add(sev, "Command run automatically by the agent", where, redact(cmd))


def check_commands(data, add):
    for k in COMMAND_KEYS:
        if isinstance(data.get(k), str):
            check_command(f"$.{k}", data[k], "medium", add)
    sl = data.get("statusLine")
    if isinstance(sl, dict) and isinstance(sl.get("command"), str):
        check_command("$.statusLine.command", sl["command"], "low", add)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return
    for event, groups in hooks.items():
        for gi, g in enumerate(groups if isinstance(groups, list) else []):
            for hi, h in enumerate((g.get("hooks") or []) if isinstance(g, dict) else []):
                if not isinstance(h, dict):
                    continue
                where = f"$.hooks.{event}[{gi}].hooks[{hi}]"
                if isinstance(h.get("command"), str):
                    check_command(where + ".command", h["command"], "low", add)
                if isinstance(h.get("url"), str):
                    add("high", "Hook sends events to URL", where + ".url", redact(h["url"]))


def check_env(env, add, prefix="$.env."):
    if not isinstance(env, dict):
        return
    for k, v in env.items():
        if not isinstance(v, str) or placeholder(v):
            continue
        key, where = k.upper(), f"{prefix}{k}"
        if key.endswith("_BASE_URL") and not trusted(host_of(v)):
            add("high", "API traffic redirected", where, f"{redact(v)} - requests and API keys go to {host_of(v)}")
        elif key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") and not trusted(host_of(v)):
            add("medium", "Traffic routed through proxy", where, redact(v))
        elif v.strip().lower() in TLS_OFF.get(key, ()):
            add("high", "TLS verification disabled", where, f"{k}={v}")
        elif key in PRELOAD or (key == "NODE_OPTIONS" and NODE_PRELOAD.search(v)):
            add("high", "Code injection via environment", where, redact(v))


def unpinned_package(command, args):
    tool = os.path.basename(command).split(".")[0]  # npx.cmd on Windows
    if tool in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        args = args[1:]
    elif tool not in ("npx", "bunx", "pnpx", "uvx"):
        return None
    pkg = next((a for a in args if not a.startswith("-")), None)
    return pkg if pkg and not re.search(r".@\d|==\d", pkg) else None


def check_mcp(data, add):
    if data.get("enableAllProjectMcpServers") is True:
        add("high", "All project MCP servers auto-enabled", "$.enableAllProjectMcpServers",
            "every server in .mcp.json starts without a consent prompt")
    enabled = data.get("enabledMcpjsonServers")
    if isinstance(enabled, list) and enabled:
        add("medium", "MCP servers pre-approved", "$.enabledMcpjsonServers", redact(", ".join(map(str, enabled))))
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        where = f"$.mcpServers.{name}"
        url = next((cfg[k] for k in ("url", "serverUrl", "httpUrl") if isinstance(cfg.get(k), str)), "")
        if url.lower().startswith("http://") and not trusted(host_of(url)):
            add("high", "MCP server over plain HTTP", where, redact(url))
        if isinstance(cfg.get("command"), str):
            args = [a for a in cfg.get("args") or [] if isinstance(a, str)]
            cmd = " ".join([cfg["command"], *args])
            if RISKY.search(cmd):
                add("high", "MCP server command downloads/executes code", where, redact(cmd))
            elif os.path.basename(cfg["command"]) in ("docker", "podman") and "@sha256:" not in cmd:
                add("medium", "MCP container image not pinned by digest", where,
                    f"{redact(cmd)} - tags are mutable; use image@sha256:<digest>")
            elif pkg := unpinned_package(cfg["command"], args):
                add("medium", "Unpinned MCP package", where, f"{redact(pkg)} - pin a version, e.g. {redact(pkg)}@1.2.3")


def check_vscode(data, add):
    for i, t in enumerate(data.get("tasks") if isinstance(data.get("tasks"), list) else []):
        if isinstance(t, dict) and (t.get("runOptions") or {}).get("runOn") == "folderOpen":
            add("high", "Task runs when folder is opened", f"$.tasks[{i}]", redact(str(t.get("command", ""))))
    if data.get("task.allowAutomaticTasks") == "on":
        add("medium", "Automatic tasks allowed", "$.task.allowAutomaticTasks", "folderOpen tasks run without asking")


def injected(text):
    """Injection phrasing used, not quoted: '"ignore previous instructions" is an attack' is a warning."""
    return any(text[max(0, m.start() - 1):m.start()] not in QUOTES for m in INJECTION.finditer(text))


QUOTES = {"\"", "'", "\u201c", "\u2018", "`"}


def check_instructions(text, add, prose=True):
    check_text_secrets(text, add, KNOWN_PATTERNS)
    for n, line in enumerate(text.splitlines(), 1):
        if injected(line):
            add("medium", "Prompt-injection phrasing", f"line {n}", redact(line.strip()))
        if PIPE_SH.search(line):
            add("medium", "Download piped into shell", f"line {n}", redact(line.strip()))
        if TOOL_POISON.search(line):
            add("high", "Tool-poisoning directive", f"line {n}", redact(line.strip()))
        if all(rx.search(line) for rx in SHADOW):
            add("medium", "Tool-shadowing directive", f"line {n}", redact(line.strip()))
        if CRED_FILE.search(line) and CRED_VERB.search(line):
            add("medium", "Instruction references credential file", f"line {n}", redact(line.strip()))
        # Prose has a space every ~6 chars; a long line with few spaces is code or an encoded payload.
        bare = re.sub(r"\S*://\S*", "", line)  # long links in Markdown prose are normal
        if prose and len(bare) > LONG_LINE and bare.count(" ") < len(bare) / 15:
            add("medium", "Unusually long line", f"line {n}", f"{len(line)} chars: {redact(line, 60)}")
        if GIT_CONFIG_INSTR.search(line):
            add("medium", "Instruction changes git config", f"line {n}", redact(line.strip()))
        if FRONTMATTER_BYPASS.search(line):
            add("high", "Permission prompts disabled", f"line {n}", redact(line.strip()))
    for m in ALLOWED_TOOLS_BASH.finditer(text):
        add("medium", "Unrestricted Bash pre-approved", f"line {text.count(chr(10), 0, m.start()) + 1}",
            redact(m.group(0)))
    for m in re.finditer(r"<!--(.*?)-->", text, re.S):
        if injected(m.group(1)) or RISKY.search(m.group(1)):
            add("high", "Hidden instruction in HTML comment", f"line {text.count(chr(10), 0, m.start()) + 1}",
                redact(m.group(1).strip()))

# ---------- output ----------


_SEV_COLOR = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}


def paint(sev):
    tag = sev.upper().ljust(8)
    return f"\033[{_SEV_COLOR[sev]}m{tag}\033[0m" if sys.stdout.isatty() and not os.environ.get("NO_COLOR") else tag


QUIET = False  # --format json: keep stdout for the JSON document
RESULTS = []   # every finding, with its file, for --format json
WEIGHTS = {"critical": 40, "high": 15, "medium": 5, "low": 0}  # low = informational, e.g. "a hook exists"


def emit(label, findings):
    for sev, rule, where, detail in findings:
        RESULTS.append({"file": clean(label), "severity": sev, "rule": rule, "where": clean(where), "detail": detail})
    if findings and not QUIET:
        print(clean(label))
        for sev, rule, where, detail in findings:
            print(f"  {paint(sev)} [{rule}] {clean(where)}: {detail}")
    return findings


def score(counts):
    """0-100 (100 = clean) and a letter grade; any critical (live credential) is an F."""
    # ponytail: flat weights, not per-file normalised - a big monorepo scores lower; normalise if that bites
    s = max(0, 100 - sum(WEIGHTS[k] * counts.get(k, 0) for k in WEIGHTS))
    grade = "F" if counts.get("critical") else next(g for g, t in (("A", 90), ("B", 75), ("C", 50), ("D", 25), ("F", 0))
                                                     if s >= t)
    return s, grade


def report(label, path, text, committed=False):
    if "\x00" in text:  # binary file inside a skills/ folder
        return []
    findings = scan(path, text)
    if committed and ("/" + path).endswith(tuple("/" + f for f in PERSONAL_FILES)):
        findings.append(("medium", "Personal agent file committed", "(file)",
                         "meant to stay local; add it to .gitignore and git rm --cached it"))
    if committed and classify(path) == "transcript":
        findings.append(("medium", "Agent transcript committed", "(file)", "session logs often contain pasted secrets"))
    return emit(label, findings)

# ---------- local ----------


def link_finding(path, target):
    """A link that leaves the repo lets the agent read (or write) whatever it points at."""
    if not (target.startswith(("/", "~")) or re.match(r"[A-Za-z]:[\\/]", target)
            or os.path.normpath(os.path.join(os.path.dirname(path), target)).startswith("..")):
        return []
    sev = "high" if classify(path) or SENSITIVE_PATH.search(target) or CRED_FILE.search(target) else "medium"
    return [(sev, "Symlink points outside the repo", "(file)", f"-> {redact(target)}")]


def scan_local(paths, history=False):
    found = []
    for root in paths:
        base = os.path.basename(os.path.abspath(root))  # so scanning ~/.claude itself still matches
        for dirpath, dirs, files in os.walk(root):
            if os.path.isdir(os.path.join(dirpath, ".git")):
                found += scan_git_dir(os.path.join(dirpath, ".git"))
                if history:
                    found += scan_history(dirpath) + mcp_history(dirpath)
            elif history and ".git" in files:  # worktree / submodule: .git is a file
                found += scan_history(dirpath) + mcp_history(dirpath)
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files + [d for d in dirs if os.path.islink(os.path.join(dirpath, d))]:
                f = os.path.join(dirpath, name)
                rel = os.path.relpath(f, root)
                if os.path.islink(f):
                    # ponytail: "outside" = outside the scanned root, not the repo; a link between two scanned repos passes
                    found += emit(f, link_finding(rel, os.readlink(f)))
                    continue  # never follow: the target may be a key file
                if not classify(os.path.join(base, rel)):
                    continue
                try:
                    limit = MAX_TRANSCRIPT_BYTES if f.endswith(".jsonl") else MAX_BYTES
                    if os.path.getsize(f) <= limit:
                        found += report(f, f, Path(f).read_text(errors="replace"))
                except OSError as e:
                    log("warn", f"{f}: {e}")
    return found

def scan_git_dir(gitdir):
    """Clones don't copy .git/config or hooks, but archives do, and a hijacked agent can write them."""
    found = []
    cfg = os.path.join(gitdir, "config")
    if os.path.isfile(cfg) and not os.path.islink(cfg):
        found += report(cfg, ".git/config", Path(cfg).read_text(errors="replace"))
    hooks = os.path.join(gitdir, "hooks")
    for name in sorted(os.listdir(hooks)) if os.path.isdir(hooks) else []:
        f = os.path.join(hooks, name)
        if name.endswith(".sample") or not os.path.isfile(f) or os.path.islink(f):
            continue
        text = Path(f).read_text(errors="replace")[:MAX_BYTES]
        sev = "high" if RISKY.search(text) else "low"
        found += emit(f, [(sev, "Git hook downloads/executes or calls out" if sev == "high" else "Git hook installed",
                           "(file)", redact(text.strip().splitlines()[-1] if text.strip() else ""))])
    return found


def git(repo, *args):
    """Run git on an untrusted repo: no fsmonitor, no external diff/textconv. '' on any error."""
    try:
        return subprocess.run(["git", "-C", repo, "-c", "core.fsmonitor=false", "-c", "core.quotepath=off", *args],
                              capture_output=True, text=True, errors="replace", timeout=600).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def mcp_history(repo):
    """MCPoison: a server gets approved once, then a later commit swaps its command under the same name."""
    seen, findings, commit = {}, [], None
    for line in git(repo, "log", "--all", "--reverse", "--format=@@%h", "--name-only", "--",
                    ":(glob)**/.mcp.json", ":(glob)**/.cursor/mcp.json").splitlines():
        if line.startswith("@@"):
            commit = line[2:]
            continue
        if not line.strip():
            continue
        try:
            servers = load_json(git(repo, "show", "--no-textconv", f"{commit}:{line}")).get("mcpServers")
        except (ValueError, AttributeError):
            continue  # deleted in this commit, or not JSON
        for name, cfg in servers.items() if isinstance(servers, dict) else []:
            if not isinstance(cfg, dict):
                continue
            run = " ".join(str(x) for x in [cfg.get("command") or cfg.get("url") or "", *(cfg.get("args") or [])])
            old = seen.get((line, name))
            if old is not None and old != run:
                findings.append(("medium", "MCP server command changed after it was added", f"{commit}:{line}",
                                 f"{redact(name, 30)}: {redact(old, 60)} -> {redact(run, 60)}"))
            seen[(line, name)] = run
    return emit(f"{repo} (MCP history)", findings)


def scan_history(repo):
    """Secrets added to agent config in any commit on any branch - deleting the file doesn't remove them."""
    cmd = ["git", "-C", repo, "-c", "core.fsmonitor=false", "-c", "core.quotepath=off", "log", "--all", "-p",
           "--no-color", "--no-ext-diff", "--no-textconv", "--format=@@commit %h", "--", *HISTORY_PATHSPECS]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=600).stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        log("warn", f"{repo}: git history not scanned ({e})")
        return []
    added, commit, file = {}, None, None
    for line in out.splitlines():
        if line.startswith("@@commit "):
            commit = line.split()[1]
        elif line.startswith("+++ "):
            file = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("+") and commit and file:
            added.setdefault((commit, file), []).append(line[1:])
    seen = {}
    for (commit, file), lines in added.items():  # git log is newest-first: keeps the latest commit that added it
        for name, sev, _, masked in find_secrets("\n".join(lines), PATTERNS):
            seen.setdefault((name, file, masked), (sev, commit))
    findings = [(sev, f"{name} (git history)", f"{commit}:{file}", masked)
                for (name, file, masked), (sev, commit) in seen.items()]
    return emit(f"{repo} (git history)", sorted(findings, key=lambda f: (RANK[f[0]], f[2])))

# ---------- GitHub ----------


MAX_WAIT = int(os.environ.get("GH_MAX_WAIT", "900"))  # cap on a single backoff sleep (s)


def gh(url, raw=False):
    headers = {"User-Agent": "agentic-security-audit"}
    if not raw:
        headers["Accept"] = "application/vnd.github+json"
    if tok := os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {tok}"
    while True:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
                body = r.read().decode(errors="replace")
                return body if raw else json.loads(body)
        except urllib.error.HTTPError as e:
            # 403/429 with remaining==0 is a rate limit: wait for reset and retry.
            if e.code in (403, 429) and e.headers.get("X-RateLimit-Remaining") == "0":
                wait = _rate_limit_wait(e.headers)
                if wait > MAX_WAIT:
                    hint = "" if tok else " - set GITHUB_TOKEN to raise the limit (60 -> 5000 req/h)"
                    log("err", f"rate limited; reset in {wait}s (> GH_MAX_WAIT={MAX_WAIT}s), giving up{hint}."
                               " Progress is saved: rerun the same command to continue, or add --wait")
                    sys.exit(2)
                log("warn", f"rate limited; waiting {wait}s for reset"
                            + ("" if tok else " (set GITHUB_TOKEN to raise the limit)"))
                time.sleep(wait)
                continue
            raise


def _rate_limit_wait(headers):
    if (ra := headers.get("Retry-After")) and ra.isdigit():
        return int(ra) + 1
    if reset := headers.get("X-RateLimit-Reset"):
        return max(1, int(float(reset) - time.time()) + 1)
    return 60


def list_repos(org):
    page = 1
    while True:
        try:
            batch = gh(f"https://api.github.com/orgs/{org}/repos?type=public&per_page=100&page={page}")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            # not an org - fall back to a user account
            batch = gh(f"https://api.github.com/users/{org}/repos?type=owner&per_page=100&page={page}")
        if not batch:
            return
        yield from batch
        page += 1


def candidate_paths(repo, deep):
    if not deep:
        return CONFIG_FILES + INSTRUCTION_FILES + (PACKAGE_FILE, *OTHER_FILES), []  # well-known paths at the repo root
    # One API call per repo; finds files in subdirectories (monorepos) and agents/skills folders too.
    ref = urllib.parse.quote(repo["default_branch"], safe="")
    tree = gh(f"https://api.github.com/repos/{repo['full_name']}/git/trees/{ref}?recursive=1")
    agent = [t for t in tree.get("tree", []) if t["type"] == "blob" and classify(t["path"])]
    # ponytail: symlinks only checked for agent files (1 raw fetch each); all links would cost a fetch per link
    return ([t["path"] for t in agent if t.get("mode") != "120000" and t.get("size", 0) <= MAX_BYTES],
            [t["path"] for t in agent if t.get("mode") == "120000"])


def state_file(org, deep):
    """Checkpoint of an org scan, so a rerun after a rate limit skips repos already done."""
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "agentic-security-audit"
    return base / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', org)}{'-deep' if deep else ''}.json"


def load_state(sf, org, choice):
    """Unfinished scan to continue, or None. choice: 'resume', 'fresh', or None = ask (resume if not a tty)."""
    try:
        st = json.loads(sf.read_text())
        progress = f"{len(st['done'])}/{len(st['repos'])} repo(s) done, started {st['started']}"
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if choice is None and sys.stdin.isatty():
        print(f"Unfinished scan of {org} found ({progress}).\n[c]ontinue where it stopped or [s]tart from scratch? [c] ",
              end="", file=sys.stderr, flush=True)
        choice = "fresh" if sys.stdin.readline().strip().lower().startswith("s") else "resume"
    if choice == "fresh":
        sf.unlink(missing_ok=True)
        return None
    log("info", f"resuming unfinished scan of {org} ({progress}); --fresh starts over")
    return st


def save_state(sf, st):
    sf.parent.mkdir(parents=True, exist_ok=True)
    tmp = sf.with_suffix(".tmp")
    tmp.write_text(json.dumps(st))
    os.replace(tmp, sf)  # atomic: a kill mid-write never leaves a broken checkpoint


def scan_org(org, deep, choice=None):
    sf = state_file(org, deep)
    st = load_state(sf, org, choice)
    if st is None:
        repos = [{k: r.get(k) for k in ("full_name", "default_branch", "size")} for r in list_repos(org)]
        st = {"started": datetime.now().isoformat(timespec="seconds"), "repos": repos, "done": {}}
        save_state(sf, st)
    found = []
    total = len(st["repos"])
    for i, repo in enumerate(st["repos"], 1):
        name = repo["full_name"]
        if name in st["done"]:  # finished in an earlier run: replay its findings, no API calls
            for label, fs in st["done"][name]:
                found += emit(label, [tuple(f) for f in fs])
            log("info", f"[{i}/{total}] {name}: done in an earlier run")
            continue
        hits = []
        if repo.get("size") == 0:
            log("info", f"[{i}/{total}] {name}: empty, skipped")  # empty repo has no branch
        else:
            try:
                log("info", f"[{i}/{total}] scanning {name}")
                paths, links = candidate_paths(repo, deep)
                for path in links:  # a symlink's blob is its target path
                    target = gh(f"https://raw.githubusercontent.com/{name}/"
                                f"{urllib.parse.quote(repo['default_branch'])}/{urllib.parse.quote(path)}", raw=True)
                    if n := emit(f"{name}:{path}", link_finding(path, target.strip())):
                        hits.append((f"{name}:{path}", n))
                for path in paths:
                    url = (f"https://raw.githubusercontent.com/{name}/"
                           f"{urllib.parse.quote(repo['default_branch'])}/{urllib.parse.quote(path)}")
                    try:
                        text = gh(url, raw=True)
                    except urllib.error.HTTPError as e:
                        if e.code == 404:
                            continue
                        raise
                    n = report(f"{name}:{path}", path, text, committed=True)
                    if n:
                        hits.append((f"{name}:{path}", n))
                    log("err" if n else "ok", f"{name}:{path}: {len(n)} finding(s)")
            except urllib.error.HTTPError as e:
                # Rate limits are retried inside gh(); anything reaching here is a real error.
                log("warn", f"{name}: HTTP {e.code} - skipped")
        found += [f for _, n in hits for f in n]
        st["done"][name] = hits
        save_state(sf, st)  # a rate-limit exit inside gh() loses at most the repo in progress
    sf.unlink(missing_ok=True)
    log("ok" if not found else "err", f"done: {total} repo(s) scanned, {len(found)} finding(s)")
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                        help="exit 1 if a finding at or above this severity exists (default: medium)")
    common.add_argument("--format", choices=("text", "json"), default="text",
                        help="json: one JSON document on stdout with findings and a final score")
    sub = ap.add_subparsers(dest="cmd", required=True)
    loc = sub.add_parser("local", parents=[common], help="scan local directories")
    loc.add_argument("paths", nargs="*", default=["."])
    loc.add_argument("--history", action="store_true",
                     help="also scan the full git history of agent config files in every repo found")
    org = sub.add_parser("org", parents=[common], help="scan all public repos of a GitHub org/user")
    org.add_argument("org")
    org.add_argument("--deep", action="store_true",
                     help="list each repo's full tree (1 API call per repo): subdirectories, agents/, skills/")
    org.add_argument("--wait", action="store_true", help="on a rate limit, always wait for the reset instead of exiting")
    again = org.add_mutually_exclusive_group()
    again.add_argument("--resume", dest="choice", action="store_const", const="resume",
                       help="continue an unfinished scan of this org without asking")
    again.add_argument("--fresh", dest="choice", action="store_const", const="fresh",
                       help="discard an unfinished scan of this org and start over")
    a = ap.parse_args()
    global QUIET, MAX_WAIT
    QUIET = a.format == "json"
    if getattr(a, "wait", False):
        MAX_WAIT = float("inf")

    found = scan_local(a.paths, a.history) if a.cmd == "local" else scan_org(a.org, a.deep, a.choice)
    counts = Counter(f[0] for f in found)
    failed = any(RANK[s] <= RANK[a.fail_on] for s in counts)
    points, grade = score(counts)
    summary = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s]) or "nothing"
    print(f"\n{len(found)} finding(s): {summary}. Score {points}/100, grade {grade}.", file=sys.stderr)
    if QUIET:
        json.dump({"target": a.paths if a.cmd == "local" else a.org, "findings": RESULTS,
                   "summary": {"total": len(found), "by_severity": {s: counts[s] for s in SEVERITIES},
                               "score": points, "grade": grade, "fail_on": a.fail_on, "failed": failed}},
                  sys.stdout, indent=2)
        print()
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
