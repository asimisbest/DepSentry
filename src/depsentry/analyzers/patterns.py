"""Shared security indicators, entropy helpers, and string matchers."""

from __future__ import annotations

import math
import re

# Sensitive credential files commonly stolen by supply-chain malware
CREDENTIAL_PATH_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|[/\\~'\"\s])\.npmrc\b", re.I), "~/.npmrc (npm auth token)"),
    (re.compile(r"(?:^|[/\\~'\"\s])\.pypirc\b", re.I), "~/.pypirc (PyPI token)"),
    (re.compile(r"\.ssh[/\\](?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|config)", re.I), "~/.ssh private keys/config"),
    (re.compile(r"\.aws[/\\](?:credentials|config)", re.I), "~/.aws/credentials"),
    (re.compile(r"\.kube[/\\]config\b", re.I), "~/.kube/config (Kubernetes credentials)"),
    (re.compile(r"\.git-credentials\b", re.I), "~/.git-credentials"),
    (re.compile(r"(?:^|[/\\~'\"\s])\.netrc\b", re.I), "~/.netrc"),
    (re.compile(r"\.docker[/\\]config\.json\b", re.I), "~/.docker/config.json"),
    (re.compile(r"\.gnupg[/\\]", re.I), "~/.gnupg keys"),
    (re.compile(r"/etc/shadow\b"), "/etc/shadow"),
    (re.compile(r"(?:^|[/\\~'\"\s])\.env(?:\.local|\.production)?\b"), ".env secrets file"),
]

# Browser credential stores and crypto wallet paths
WALLET_BROWSER_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:Google[/\\]Chrome|BraveSoftware|Microsoft[/\\]Edge|Chromium).{0,60}(?:Login Data|Cookies|Local State|Web Data)", re.I), "Chromium browser credential/cookie store"),
    (re.compile(r"Mozilla[/\\]Firefox.{0,40}(?:logins\.json|key4\.db|cookies\.sqlite)", re.I), "Firefox credential store"),
    (re.compile(r"Login Data\b"), "Browser Login Data SQLite database"),
    (re.compile(r"(?:nkbihfbeogaeaoehlefnkodbefgpgknn|MetaMask)", re.I), "MetaMask wallet extension"),
    (re.compile(r"(?:Exodus[/\\]exodus\.wallet|Electrum[/\\]wallets|\.solana[/\\]id\.json|\.ethereum[/\\]keystore|wallet\.dat)", re.I), "Cryptocurrency wallet file"),
    (re.compile(r"Library[/\\]Keychains[/\\]login\.keychain", re.I), "macOS login keychain"),
]

# Persistence / startup locations
PERSISTENCE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:~|/home/|\$HOME).{0,30}\.(?:bashrc|zshrc|bash_profile|profile)\b"), "shell startup profile"),
    (re.compile(r"\.(?:bashrc|zshrc|bash_profile)\b"), "shell startup profile"),
    (re.compile(r"/etc/cron\.|crontab\b|LaunchAgents|LaunchDaemons", re.I), "scheduled task / autostart"),
    (re.compile(r"AppData[/\\]Roaming[/\\]Microsoft[/\\]Windows[/\\]Start Menu[/\\]Programs[/\\]Startup", re.I), "Windows Startup folder"),
]

# High-value secret environment variable names
SECRET_ENV_VARS = {
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "STRIPE_SECRET_KEY",
    "PYPI_API_TOKEN",
    "TWINE_PASSWORD",
    "SLACK_TOKEN",
    "DISCORD_TOKEN",
    "DATABASE_URL",
    "PRIVATE_KEY",
}

# Known webhook / C2 / collector endpoints
WEBHOOK_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[^\s'\"\x60]+", re.I), "Discord webhook"),
    (re.compile(r"https?://api\.telegram\.org/bot[^\s'\"\x60]+", re.I), "Telegram Bot API"),
    (re.compile(r"https?://hooks\.slack\.com/services/[^\s'\"\x60]+", re.I), "Slack incoming webhook"),
    (re.compile(r"https?://[^\s'\"\x60]*\.(?:webhook\.site|pipedream\.net|oastify\.com|interact\.sh|burpcollaborator\.net|ngrok\.io|ngrok-free\.app|requestbin\.net)", re.I), "exfiltration collector / tunnel"),
    (re.compile(r"https?://pastebin\.com/raw/[^\s'\"\x60]+", re.I), "Pastebin raw payload host"),
]

# Non-loopback raw IPv4 URL or host literal
RAW_IP_URL_RE = re.compile(
    r"(?:https?|tcp|ws|wss)://(?!(?:127\.0\.0\.1|0\.0\.0\.0)\b)(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?",
    re.I,
)
RAW_IP_LITERAL_RE = re.compile(r"^(?!(?:127\.0\.0\.1|0\.0\.0\.0)$)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$")

# Base64 & hex candidate regexes for high-entropy blob detection
BASE64_BLOB_RE = re.compile(r"^[A-Za-z0-9+/]{80,}={0,2}$")
HEX_BLOB_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{96,}$")

# Dangerous download-and-execute shell chains
DROPPER_CMD_RE = re.compile(
    r"(?:curl|wget|fetch|Invoke-WebRequest|iwr)\b[^\n]{0,180}(?:\|\s*(?:sh|bash|zsh|python3?|node|iex)\b|&&\s*(?:chmod\s+\+x|sh|bash|\./))",
    re.I,
)

REVERSE_SHELL_RE = re.compile(
    r"(?:/dev/tcp/\d|nc\s+-[a-z]*e\s+/bin/(?:ba)?sh|bash\s+-i\s+>&\s*/dev/tcp|mkfifo\s+/tmp/)",
    re.I,
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def is_valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def is_suspicious_blob(value: str) -> tuple[bool, str]:
    s = value.strip()
    if len(s) < 80:
        return False, ""
    if s.startswith(("data:image/", "sha256-", "sha384-", "sha512-", "-----BEGIN PUBLIC KEY")):
        return False, ""
    if BASE64_BLOB_RE.match(s):
        ent = shannon_entropy(s)
        if ent >= 4.5:
            return True, f"base64 blob ({len(s)} chars, entropy {ent:.2f})"
    if HEX_BLOB_RE.match(s):
        ent = shannon_entropy(s)
        if ent >= 3.5:
            return True, f"hex blob ({len(s)} chars, entropy {ent:.2f})"
    return False, ""


def line_snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:160]
    return ""
