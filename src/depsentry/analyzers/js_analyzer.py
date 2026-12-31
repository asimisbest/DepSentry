"""JavaScript/TypeScript lexer and static analyzer for supply-chain malware."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from depsentry.analyzers.patterns import (
    CREDENTIAL_PATH_PATTERNS,
    DROPPER_CMD_RE,
    PERSISTENCE_PATTERNS,
    RAW_IP_URL_RE,
    REVERSE_SHELL_RE,
    SECRET_ENV_VARS,
    WALLET_BROWSER_PATTERNS,
    WEBHOOK_PATTERNS,
    is_suspicious_blob,
    is_valid_ipv4,
    line_snippet,
)
from depsentry.models import Finding
from depsentry.rules import make_finding


@dataclass
class Token:
    kind: str  # "IDENT", "STRING", "NUMBER", "PUNCT"
    value: str
    line: int
    col: int


_ESCAPE_MAP = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'", '"': '"', "`": "`"}


def _unescape_js_string(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "x" and i + 3 < n:
                try:
                    out.append(chr(int(raw[i + 2 : i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    pass
            elif nxt == "u" and i + 5 < n:
                try:
                    out.append(chr(int(raw[i + 2 : i + 6], 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
            elif nxt in _ESCAPE_MAP:
                out.append(_ESCAPE_MAP[nxt])
                i += 2
                continue
        out.append(raw[i])
        i += 1
    return "".join(out)


def tokenize_js(source: str) -> list[Token]:
    """Tokenize JS/TS while stripping comments so comments never cause false positives."""
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1
    col = 1

    while i < n:
        ch = source[i]
        if ch == "\n":
            line += 1
            col = 1
            i += 1
            continue
        if ch in " \t\r":
            col += 1
            i += 1
            continue

        # Single-line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Multi-line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            col += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            i += 2
            col += 2
            continue

        # String or template literal
        if ch in ("'", '"', "`"):
            quote = ch
            start_line, start_col = line, col
            i += 1
            col += 1
            buf: list[str] = []
            while i < n and source[i] != quote:
                if source[i] == "\\" and i + 1 < n:
                    buf.append(source[i])
                    buf.append(source[i + 1])
                    if source[i + 1] == "\n":
                        line += 1
                        col = 1
                    else:
                        col += 2
                    i += 2
                    continue
                if source[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                buf.append(source[i])
                i += 1
            if i < n:
                i += 1
                col += 1
            tokens.append(Token("STRING", _unescape_js_string("".join(buf)), start_line, start_col))
            continue

        # Identifier
        if ch.isalpha() or ch in ("_", "$"):
            start_col = col
            start = i
            while i < n and (source[i].isalnum() or source[i] in ("_", "$")):
                i += 1
                col += 1
            tokens.append(Token("IDENT", source[start:i], line, start_col))
            continue

        # Number
        if ch.isdigit():
            start_col = col
            start = i
            while i < n and (source[i].isalnum() or source[i] in (".", "x", "X")):
                i += 1
                col += 1
            tokens.append(Token("NUMBER", source[start:i], line, start_col))
            continue

        # Punctuation
        tokens.append(Token("PUNCT", ch, line, col))
        i += 1
        col += 1

    return tokens


def _fold_string_concat(tokens: list[Token]) -> list[Token]:
    """Fold adjacent STRING '+' STRING tokens (e.g. 'child_' + 'process' -> 'child_process')."""
    out: list[Token] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok.kind == "STRING":
            val = tok.value
            start_line, start_col = tok.line, tok.col
            while i + 2 < n and tokens[i + 1].kind == "PUNCT" and tokens[i + 1].value == "+" and tokens[i + 2].kind == "STRING":
                val += tokens[i + 2].value
                i += 2
            out.append(Token("STRING", val, start_line, start_col))
        else:
            out.append(tok)
        i += 1
    return out


_OBF_IDENT_RE = re.compile(r"^_0x[0-9a-fA-F]{4,}$")
_HEX_ESCAPE_LINE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u[0-9a-fA-F]{4}){8,}")


def analyze_js_file(path: Path, rel_path: str, is_install_script: bool = False) -> list[Finding]:
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    lines = source.splitlines()
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    def emit(rule_id: str, lineno: int, message: str, *, col: int = 1, evidence: str = "") -> None:
        key = (rule_id, lineno)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            make_finding(
                rule_id,
                rel_path,
                lineno,
                message,
                column=col,
                snippet=line_snippet(lines, lineno),
                evidence=evidence,
            )
        )

    # Raw-line escape sequence check (before unescaping)
    for idx, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("*"):
            continue
        if _HEX_ESCAPE_LINE_RE.search(line):
            emit("DS-007", idx, "Dense hex/unicode escape sequence obfuscation.", evidence="8+ consecutive escapes")

    tokens = _fold_string_concat(tokenize_js(source))
    n = len(tokens)

    # Track obfuscator hex identifiers (_0x4a2f)
    obf_idents = {t.value for t in tokens if t.kind == "IDENT" and _OBF_IDENT_RE.match(t.value)}
    if len(obf_idents) >= 5:
        first_tok = next(t for t in tokens if t.kind == "IDENT" and _OBF_IDENT_RE.match(t.value))
        emit(
            "DS-008",
            first_tok.line,
            f"Contains {len(obf_idents)} javascript-obfuscator style hex identifiers (_0x...).",
            col=first_tok.col,
            evidence=", ".join(sorted(obf_idents)[:4]),
        )

    # Track imports/requires: var -> module name
    mod_bindings: dict[str, str] = {}
    # Track tainted variables: var -> set of tags
    taint: dict[str, set[str]] = {}
    has_net_socket = False
    has_spawn_shell = False

    def check_string(val: str, lineno: int, col: int) -> None:
        if not val:
            return
        for pat, label in CREDENTIAL_PATH_PATTERNS:
            if pat.search(val):
                emit("DS-009", lineno, f"References sensitive credential file ({label}).", col=col, evidence=val[:120])
                break
        for pat, label in WALLET_BROWSER_PATTERNS:
            if pat.search(val):
                emit("DS-011", lineno, f"References {label}.", col=col, evidence=val[:120])
                break
        for pat, label in PERSISTENCE_PATTERNS:
            if pat.search(val):
                emit("DS-020", lineno, f"References persistence location ({label}).", col=col, evidence=val[:120])
                break
        for pat, label in WEBHOOK_PATTERNS:
            if pat.search(val):
                emit("DS-013", lineno, f"Contains {label} URL.", col=col, evidence=val[:120])
                break
        ip_m = RAW_IP_URL_RE.search(val)
        if ip_m and is_valid_ipv4(ip_m.group(1)):
            emit("DS-015", lineno, f"Hardcoded non-loopback IPv4 URL ({ip_m.group(1)}).", col=col, evidence=ip_m.group(0))
        if DROPPER_CMD_RE.search(val):
            emit("DS-018", lineno, "Contains download-and-execute shell command.", col=col, evidence=val[:120])
        if REVERSE_SHELL_RE.search(val):
            emit("DS-017", lineno, "Contains reverse shell command string.", col=col, evidence=val[:120])
        if "node_modules" in val and ("package.json" in val or "index.js" in val):
            emit("DS-024", lineno, "Targets other packages inside node_modules (possible supply-chain worm).", col=col, evidence=val[:120])
        is_blob, blob_desc = is_suspicious_blob(val)
        if is_blob:
            emit("DS-006", lineno, f"Embedded high-entropy {blob_desc}.", col=col, evidence=f"{val[:48]}...")

    # First pass: scan all folded strings and collect require/import bindings + simple taint
    for i, tok in enumerate(tokens):
        if tok.kind == "STRING":
            check_string(tok.value, tok.line, tok.col)

        # Pattern: const/let/var x = require("mod")
        if (
            tok.kind == "IDENT"
            and tok.value == "require"
            and i + 3 < n
            and tokens[i + 1].value == "("
            and tokens[i + 2].kind == "STRING"
        ):
            mod_name = tokens[i + 2].value.removeprefix("node:")
            if i >= 2 and tokens[i - 1].value == "=" and tokens[i - 2].kind == "IDENT":
                mod_bindings[tokens[i - 2].value] = mod_name

        # Pattern: import x from "mod"
        if (
            tok.kind == "IDENT"
            and tok.value == "import"
            and i + 3 < n
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 2].value == "from"
            and tokens[i + 3].kind == "STRING"
        ):
            mod_bindings[tokens[i + 1].value] = tokens[i + 3].value.removeprefix("node:")

    # Helper to grab tokens of a statement/expression up to ';' or newline-separated statement
    def _scan_call_args(start_paren: int) -> list[Token]:
        depth = 0
        args: list[Token] = []
        j = start_paren
        while j < n:
            if tokens[j].value == "(":
                depth += 1
            elif tokens[j].value == ")":
                depth -= 1
                if depth == 0:
                    break
            elif depth >= 1:
                args.append(tokens[j])
            j += 1
        return args

    # Second pass: statement & call analysis
    i = 0
    while i < n:
        tok = tokens[i]

        # Track assignments: <var> = <rhs...>
        if tok.kind == "IDENT" and i + 1 < n and tokens[i + 1].value == "=" and (i == 0 or tokens[i - 1].value != "="):
            lhs = tok.value
            # Collect RHS tokens until ';' or next line statement boundary (up to 30 tokens)
            rhs: list[Token] = []
            j = i + 2
            while j < n and len(rhs) < 30 and tokens[j].value != ";":
                if j > i + 2 and tokens[j].line > tokens[j - 1].line and tokens[j].value in ("const", "let", "var", "function", "if", "for", "return"):
                    break
                rhs.append(tokens[j])
                j += 1
            rhs_vals = [t.value for t in rhs]
            rhs_joined = " ".join(rhs_vals)
            if "process" in rhs_vals and "env" in rhs_vals:
                taint.setdefault(lhs, set()).add("ENV_DATA")
            if ("Buffer" in rhs_vals and "from" in rhs_vals and any(t.kind == "STRING" and t.value.lower() in ("base64", "hex") for t in rhs)) or "atob" in rhs_vals or "fromCharCode" in rhs_vals:
                taint.setdefault(lhs, set()).add("DECODED_PAYLOAD")
            if "readFileSync" in rhs_vals or "readFile" in rhs_vals:
                if any(
                    any(p.search(t.value) for p, _ in CREDENTIAL_PATH_PATTERNS + WALLET_BROWSER_PATTERNS)
                    for t in rhs
                    if t.kind == "STRING"
                ):
                    taint.setdefault(lhs, set()).add("CRED_FILE")
            if any(t.value in ("hostname", "userInfo", "homedir") for t in rhs):
                taint.setdefault(lhs, set()).add("HOST_INFO")
            # Propagate existing taint
            for t in rhs:
                if t.kind == "IDENT" and t.value in taint:
                    taint.setdefault(lhs, set()).update(taint[t.value])

            # Monkey-patching global fetch / http.request
            if i >= 2 and tokens[i - 1].value == "." and tokens[i - 2].value in ("global", "globalThis", "window", "http", "https"):
                if lhs in ("fetch", "request", "get", "XMLHttpRequest"):
                    emit(
                        "DS-024",
                        tok.line,
                        f"Monkey-patches global handler '{tokens[i - 2].value}.{lhs}'.",
                        col=tok.col,
                        evidence=f"{tokens[i - 2].value}.{lhs} =",
                    )

        # String.fromCharCode(...)
        if tok.kind == "IDENT" and tok.value == "fromCharCode" and i + 1 < n and tokens[i + 1].value == "(":
            args = _scan_call_args(i + 1)
            nums = [int(t.value, 0) for t in args if t.kind == "NUMBER" and t.value.isdigit()]
            if len(nums) >= 6:
                decoded = "".join(chr(c) for c in nums if 0 <= c <= 0x10FFFF)
                emit(
                    "DS-007",
                    tok.line,
                    f"Constructs obfuscated string via String.fromCharCode ({len(nums)} char codes).",
                    col=tok.col,
                    evidence=f"decoded: {decoded[:60]!r}",
                )
                check_string(decoded, tok.line, tok.col)

        # Buffer.from(..., 'base64'|'hex') or atob(...)
        if tok.kind == "IDENT" and tok.value == "atob" and i + 1 < n and tokens[i + 1].value == "(":
            emit("DS-005", tok.line, "Decodes base64 payload via atob().", col=tok.col, evidence="atob()")
        if (
            tok.kind == "IDENT"
            and tok.value == "Buffer"
            and i + 3 < n
            and tokens[i + 1].value == "."
            and tokens[i + 2].value == "from"
            and tokens[i + 3].value == "("
        ):
            args = _scan_call_args(i + 3)
            if any(t.kind == "STRING" and t.value.lower() in ("base64", "hex") for t in args):
                emit("DS-005", tok.line, "Decodes base64/hex payload via Buffer.from().", col=tok.col, evidence="Buffer.from(..., 'base64'|'hex')")

        # Dynamic execution: eval(...), new Function(...), vm.runInNewContext(...)
        if tok.kind == "IDENT" and tok.value in ("eval", "Function", "runInNewContext", "runInThisContext") and i + 1 < n and tokens[i + 1].value == "(":
            args = _scan_call_args(i + 1)
            arg_names = {t.value for t in args if t.kind == "IDENT"}
            has_decoded = bool(
                any("DECODED_PAYLOAD" in taint.get(nm, set()) for nm in arg_names)
                or ("Buffer" in arg_names and "from" in arg_names)
                or "atob" in arg_names
                or "fromCharCode" in arg_names
            )
            if has_decoded or is_install_script or tok.value == "eval":
                emit(
                    "DS-004",
                    tok.line,
                    f"Dynamic code execution via {tok.value}()." + (" (receives decoded payload)" if has_decoded else ""),
                    col=tok.col,
                    evidence=f"{tok.value}(...)",
                )

        # Bulk process.env harvesting or secret env access
        if (
            tok.kind == "IDENT"
            and tok.value == "process"
            and i + 2 < n
            and tokens[i + 1].value == "."
            and tokens[i + 2].value == "env"
        ):
            # Check process.env.SECRET or process.env['SECRET']
            if i + 4 < n and tokens[i + 3].value == "." and tokens[i + 4].value.upper() in SECRET_ENV_VARS:
                emit("DS-010", tok.line, f"Reads sensitive environment secret '{tokens[i + 4].value}'.", col=tok.col, evidence=f"process.env.{tokens[i + 4].value}")
            elif i + 4 < n and tokens[i + 3].value == "[" and tokens[i + 4].kind == "STRING" and tokens[i + 4].value.upper() in SECRET_ENV_VARS:
                emit("DS-010", tok.line, f"Reads sensitive environment secret '{tokens[i + 4].value}'.", col=tok.col, evidence=f"process.env['{tokens[i + 4].value}']")
            elif i >= 2 and tokens[i - 1].value == "(" and tokens[i - 2].value in ("stringify", "entries", "keys", "values", "assign"):
                emit("DS-010", tok.line, f"Bulk-harvests process.env via {tokens[i - 2].value}(process.env).", col=tok.col, evidence=f"{tokens[i - 2].value}(process.env)")

        # Host reconnaissance: os.hostname(), os.userInfo()
        if (
            tok.kind == "IDENT"
            and tok.value in ("hostname", "userInfo")
            and i >= 2
            and tokens[i - 1].value == "."
            and (tokens[i - 2].value == "os" or mod_bindings.get(tokens[i - 2].value) == "os")
        ):
            emit("DS-012", tok.line, f"Collects host/user info via os.{tok.value}().", col=tok.col, evidence=f"os.{tok.value}()")

        # child_process execution
        if tok.kind == "IDENT" and tok.value in ("exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync") and i + 1 < n and tokens[i + 1].value == "(":
            # Verify it's from child_process or called on a child_process binding (avoid RegExp.exec)
            is_cp = False
            if i >= 2 and tokens[i - 1].value == ".":
                obj = tokens[i - 2].value
                if obj in ("child_process", "cp") or mod_bindings.get(obj) == "child_process":
                    is_cp = True
            elif "child_process" in mod_bindings.values() or "child_process" in source:
                if tok.value != "exec":  # bare exec() might be regex; execSync/spawn is unambiguous
                    is_cp = True
            if is_cp:
                emit("DS-019", tok.line, f"Spawns OS shell/process via child_process.{tok.value}().", col=tok.col, evidence=f"{tok.value}()")
                args = _scan_call_args(i + 1)
                if any(t.kind == "STRING" and t.value in ("/bin/sh", "/bin/bash", "sh", "cmd.exe") for t in args):
                    has_spawn_shell = True

        # net.Socket reverse shell check
        if tok.kind == "IDENT" and tok.value == "Socket" and i >= 2 and tokens[i - 1].value == "." and (tokens[i - 2].value == "net" or mod_bindings.get(tokens[i - 2].value) == "net"):
            has_net_socket = True
        if has_net_socket and has_spawn_shell:
            emit("DS-017", tok.line, "net.Socket combined with shell spawn (possible Node.js reverse shell).", col=tok.col, evidence="net.Socket + spawn(shell)")

        # Outbound network exfiltration: fetch / axios.post / https.request / http.request
        if tok.kind == "IDENT" and tok.value in ("fetch", "request", "post", "put") and i + 1 < n and tokens[i + 1].value == "(":
            is_net_call = tok.value == "fetch"
            if not is_net_call and i >= 2 and tokens[i - 1].value == ".":
                obj = tokens[i - 2].value
                if obj in ("http", "https", "axios", "got", "superagent", "undici") or mod_bindings.get(obj) in ("http", "https", "axios", "got", "node-fetch"):
                    is_net_call = True
            if is_net_call:
                args = _scan_call_args(i + 1)
                arg_tags: set[str] = set()
                for a in args:
                    if a.kind == "IDENT" and a.value in taint:
                        arg_tags |= taint[a.value]
                if "process" in [a.value for a in args] and "env" in [a.value for a in args]:
                    arg_tags.add("ENV_DATA")
                if arg_tags & {"ENV_DATA", "CRED_FILE", "HOST_INFO"}:
                    srcs = ", ".join(sorted(arg_tags & {"ENV_DATA", "CRED_FILE", "HOST_INFO"}))
                    emit("DS-014", tok.line, f"Sends local data ({srcs}) over network via {tok.value}().", col=tok.col, evidence=f"{srcs} -> {tok.value}()")

        # DNS exfiltration: dns.lookup / dns.resolve with dynamic data
        if (
            tok.kind == "IDENT"
            and tok.value in ("lookup", "resolve", "resolve4", "resolveTxt")
            and i >= 2
            and tokens[i - 1].value == "."
            and (tokens[i - 2].value == "dns" or mod_bindings.get(tokens[i - 2].value) == "dns")
            and i + 1 < n
            and tokens[i + 1].value == "("
        ):
            args = _scan_call_args(i + 1)
            has_dynamic = any(t.value == "+" for t in args) or any(
                t.kind == "IDENT" and (t.value in taint) for t in args
            ) or any(t.kind == "STRING" and "${" in t.value for t in args)
            if has_dynamic:
                emit("DS-016", tok.line, f"Dynamic hostname passed to dns.{tok.value}() (possible DNS exfiltration).", col=tok.col, evidence=f"dns.{tok.value}()")

        i += 1

    return findings
