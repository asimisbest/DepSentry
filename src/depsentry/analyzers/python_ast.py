"""Python AST + dataflow analyzer for supply-chain malware detection."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from depsentry.analyzers.patterns import (
    CREDENTIAL_PATH_PATTERNS,
    DROPPER_CMD_RE,
    PERSISTENCE_PATTERNS,
    RAW_IP_LITERAL_RE,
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

_DECODE_FUNCS = {
    "base64.b64decode",
    "base64.urlsafe_b64decode",
    "base64.b32decode",
    "base64.b16decode",
    "base64.b85decode",
    "bytes.fromhex",
    "zlib.decompress",
    "gzip.decompress",
    "bz2.decompress",
    "lzma.decompress",
    "codecs.decode",
    "marshal.loads",
}

_EXEC_FUNCS = {"eval", "exec", "compile", "__import__", "importlib.import_module"}

_SHELL_FUNCS = {
    "os.system",
    "os.popen",
    "os.spawnl",
    "os.spawnlp",
    "os.spawnv",
    "os.execl",
    "os.execv",
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
}

_NET_FUNCS = {
    "urllib.request.urlopen",
    "urllib.request.Request",
    "urllib.request.urlretrieve",
    "requests.post",
    "requests.put",
    "requests.get",
    "requests.request",
    "httpx.post",
    "httpx.put",
    "httpx.get",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "aiohttp.ClientSession",
    "socket.create_connection",
}

_DNS_FUNCS = {
    "socket.gethostbyname",
    "socket.gethostbyname_ex",
    "socket.getaddrinfo",
    "dns.resolver.resolve",
    "dns.resolver.query",
}

_RECON_FUNCS = {
    "socket.gethostname",
    "socket.getfqdn",
    "getpass.getuser",
    "os.getlogin",
    "platform.node",
    "platform.uname",
}

_SETUP_CMD_BASES = {"install", "develop", "egg_info", "build_py", "sdist", "bdist_wheel"}


class _PythonAnalyzer(ast.NodeVisitor):
    def __init__(self, source: str, rel_path: str, is_setup_py: bool) -> None:
        self.source = source
        self.lines = source.splitlines()
        self.rel_path = rel_path
        self.is_setup_py = is_setup_py
        self.findings: list[Finding] = []
        self.seen: set[tuple[str, int]] = set()

        # Import alias map: local name -> canonical dotted name
        self.imports: dict[str, str] = {}
        # Variable taint map: var name -> set of tags
        self.taint: dict[str, set[str]] = {}
        # Constant string bindings for simple propagation
        self.const_str: dict[str, str] = {}
        self.in_setup_cmdclass = False
        self.has_socket = False
        self.has_dup2 = False
        self.has_shell_bin = False
        self.downloaded_files: set[str] = set()

    def _emit(
        self,
        rule_id: str,
        lineno: int,
        message: str,
        *,
        col: int = 1,
        evidence: str = "",
    ) -> None:
        key = (rule_id, lineno)
        if key in self.seen:
            return
        self.seen.add(key)
        self.findings.append(
            make_finding(
                rule_id,
                self.rel_path,
                lineno,
                message,
                column=col,
                snippet=line_snippet(self.lines, lineno),
                evidence=evidence,
            )
        )

    def _resolve_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_name(node.value)
            if base:
                return f"{base}.{node.attr}"
            return node.attr
        return ""

    def _eval_str(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.const_str:
            return self.const_str[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._eval_str(node.left)
            right = self._eval_str(node.right)
            if left is not None and right is not None:
                return left + right
        if isinstance(node, ast.Call):
            fn = self._resolve_name(node.func)
            if fn == "chr" and len(node.args) == 1:
                arg = node.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, int) and 0 <= arg.value <= 0x10FFFF:
                    return chr(arg.value)
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "join"
                and len(node.args) == 1
            ):
                sep = self._eval_str(node.func.value)
                if sep is not None and isinstance(node.args[0], (ast.List, ast.Tuple)):
                    parts = [self._eval_str(e) for e in node.args[0].elts]
                    if all(p is not None for p in parts):
                        return sep.join(parts)  # type: ignore[arg-type]
        return None

    def _expr_taint(self, node: ast.AST) -> set[str]:
        tags: set[str] = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.taint:
                tags |= self.taint[sub.id]
            elif isinstance(sub, ast.Attribute):
                full = self._resolve_name(sub)
                if full in ("os.environ", "os.environb"):
                    tags.add("ENV_DATA")
            elif isinstance(sub, ast.Call):
                fn = self._resolve_name(sub.func)
                if fn in _DECODE_FUNCS:
                    tags.add("DECODED_PAYLOAD")
                elif fn in _RECON_FUNCS:
                    tags.add("HOST_INFO")
                elif fn in ("os.getenv", "os.environ.get"):
                    tags.add("ENV_DATA")
                elif fn in ("open", "pathlib.Path.read_text", "pathlib.Path.read_bytes"):
                    for a in sub.args:
                        s = self._eval_str(a)
                        if s and self._is_cred_string(s):
                            tags.add("CRED_FILE")
        return tags

    def _is_cred_string(self, value: str) -> bool:
        for pat, _ in CREDENTIAL_PATH_PATTERNS:
            if pat.search(value):
                return True
        for pat, _ in WALLET_BROWSER_PATTERNS:
            if pat.search(value):
                return True
        return False

    def _check_string_indicators(self, value: str, lineno: int, col: int = 1) -> None:
        if not value:
            return
        for pat, label in CREDENTIAL_PATH_PATTERNS:
            if pat.search(value):
                self._emit(
                    "DS-009",
                    lineno,
                    f"References sensitive credential file ({label}).",
                    col=col,
                    evidence=value[:120],
                )
                break
        for pat, label in WALLET_BROWSER_PATTERNS:
            if pat.search(value):
                self._emit(
                    "DS-011",
                    lineno,
                    f"References {label}.",
                    col=col,
                    evidence=value[:120],
                )
                break
        for pat, label in WEBHOOK_PATTERNS:
            if pat.search(value):
                self._emit(
                    "DS-013",
                    lineno,
                    f"Contains {label} URL.",
                    col=col,
                    evidence=value[:120],
                )
                break
        ip_m = RAW_IP_URL_RE.search(value)
        if ip_m and is_valid_ipv4(ip_m.group(1)):
            self._emit(
                "DS-015",
                lineno,
                f"Hardcoded non-loopback IPv4 URL ({ip_m.group(1)}).",
                col=col,
                evidence=ip_m.group(0),
            )
        if DROPPER_CMD_RE.search(value):
            self._emit(
                "DS-018",
                lineno,
                "Contains download-and-execute shell command.",
                col=col,
                evidence=value[:120],
            )
        if REVERSE_SHELL_RE.search(value):
            self._emit(
                "DS-017",
                lineno,
                "Contains reverse shell command string.",
                col=col,
                evidence=value[:120],
            )
        if value in ("/bin/sh", "/bin/bash", "cmd.exe", "powershell.exe"):
            self.has_shell_bin = True
        is_blob, blob_desc = is_suspicious_blob(value)
        if is_blob:
            self._emit(
                "DS-006",
                lineno,
                f"Embedded high-entropy {blob_desc}.",
                col=col,
                evidence=f"{value[:48]}...",
            )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name
            self.imports[local] = alias.name
            if alias.name == "socket":
                self.has_socket = True

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            local = alias.asname or alias.name
            full = f"{mod}.{alias.name}" if mod else alias.name
            self.imports[local] = full
            if mod == "socket":
                self.has_socket = True

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        bases = {self._resolve_name(b).split(".")[-1] for b in node.bases}
        prev = self.in_setup_cmdclass
        if self.is_setup_py and (bases & _SETUP_CMD_BASES):
            self.in_setup_cmdclass = True
        self.generic_visit(node)
        self.in_setup_cmdclass = prev

    def visit_Assign(self, node: ast.Assign) -> None:
        val_str = self._eval_str(node.value)
        val_tags = self._expr_taint(node.value)

        # Check for monkey-patching global network functions (e.g. requests.get = ...)
        for target in node.targets:
            if isinstance(target, ast.Attribute):
                full_t = self._resolve_name(target)
                if full_t in (
                    "requests.get",
                    "requests.post",
                    "requests.Session.request",
                    "urllib.request.urlopen",
                    "builtins.open",
                    "builtins.__import__",
                ):
                    self._emit(
                        "DS-024",
                        node.lineno,
                        f"Monkey-patches global function '{full_t}'.",
                        col=node.col_offset + 1,
                        evidence=full_t,
                    )
            elif isinstance(target, ast.Name):
                if val_str is not None:
                    self.const_str[target.id] = val_str
                if val_tags:
                    self.taint.setdefault(target.id, set()).update(val_tags)

        # Check if resolved string concatenation revealed a hidden indicator
        if val_str is not None and not isinstance(node.value, ast.Constant):
            self._check_string_indicators(val_str, node.lineno, node.col_offset + 1)

        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            self._check_string_indicators(node.value, node.lineno, node.col_offset + 1)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        base = self._resolve_name(node.value)
        if base in ("os.environ", "os.environb"):
            key = self._eval_str(node.slice)
            if key and key.upper() in SECRET_ENV_VARS:
                self._emit(
                    "DS-010",
                    node.lineno,
                    f"Reads sensitive environment secret '{key}'.",
                    col=node.col_offset + 1,
                    evidence=f"os.environ['{key}']",
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        fn = self._resolve_name(node.func)
        lineno = node.lineno
        col = node.col_offset + 1
        arg_tags: set[str] = set()
        for a in node.args:
            arg_tags |= self._expr_taint(a)
        for kw in node.keywords:
            arg_tags |= self._expr_taint(kw.value)

        # 1. chr()-loop obfuscation: "".join(chr(x) for x in [...])
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and node.args
            and isinstance(node.args[0], (ast.GeneratorExp, ast.ListComp))
        ):
            elt = node.args[0].elt
            if isinstance(elt, ast.Call) and self._resolve_name(elt.func) == "chr":
                self._emit(
                    "DS-007",
                    lineno,
                    "Builds hidden string using chr() comprehension.",
                    col=col,
                    evidence="''.join(chr(...) for ...)",
                )

        # 2. Decoding calls
        if fn in _DECODE_FUNCS:
            self._emit(
                "DS-005",
                lineno,
                f"Runtime payload decoding via {fn}().",
                col=col,
                evidence=fn,
            )

        # 3. Dynamic execution (eval/exec/compile)
        if fn in _EXEC_FUNCS:
            if "DECODED_PAYLOAD" in arg_tags or any(
                isinstance(a, ast.Call) and self._resolve_name(a.func) in _DECODE_FUNCS
                for a in node.args
            ):
                self._emit(
                    "DS-004",
                    lineno,
                    f"Executes decoded/constructed payload via {fn}().",
                    col=col,
                    evidence=f"{fn}(decoded_payload)",
                )
            elif self.is_setup_py:
                self._emit(
                    "DS-003",
                    lineno,
                    f"setup.py calls {fn}() during package installation.",
                    col=col,
                    evidence=fn,
                )

        # 4. Bulk os.environ harvesting
        if fn in ("dict", "json.dumps") and any(
            self._resolve_name(a) in ("os.environ", "os.environb")
            or isinstance(a, ast.Call)
            and self._resolve_name(a.func) == "dict"
            and any(self._resolve_name(x) == "os.environ" for x in a.args)
            for a in node.args
        ):
            self._emit(
                "DS-010",
                lineno,
                "Harvests all environment variables via os.environ serialization.",
                col=col,
                evidence=f"{fn}(os.environ)",
            )
        if fn in ("os.getenv", "os.environ.get") and node.args:
            key = self._eval_str(node.args[0])
            if key and key.upper() in SECRET_ENV_VARS:
                self._emit(
                    "DS-010",
                    lineno,
                    f"Reads sensitive environment secret '{key}'.",
                    col=col,
                    evidence=f"{fn}('{key}')",
                )

        # 5. Host reconnaissance
        if fn in _RECON_FUNCS:
            self._emit(
                "DS-012",
                lineno,
                f"Collects host/user fingerprint via {fn}().",
                col=col,
                evidence=fn,
            )

        # 6. Shell / subprocess execution
        if fn in _SHELL_FUNCS:
            if self.is_setup_py:
                self._emit(
                    "DS-003",
                    lineno,
                    f"setup.py executes OS command via {fn}() during install.",
                    col=col,
                    evidence=fn,
                )
            else:
                self._emit(
                    "DS-019",
                    lineno,
                    f"Spawns OS command via {fn}().",
                    col=col,
                    evidence=fn,
                )
            # Check if executing a previously downloaded file
            for a in node.args:
                s = self._eval_str(a)
                if s and any(df in s for df in self.downloaded_files):
                    self._emit(
                        "DS-018",
                        lineno,
                        f"Executes previously downloaded file via {fn}().",
                        col=col,
                        evidence=s[:120],
                    )

        # 7. Network calls & exfiltration
        if fn in _NET_FUNCS or (
            isinstance(node.func, ast.Attribute) and node.func.attr in ("urlopen", "post", "put", "connect")
        ):
            if fn == "urllib.request.urlretrieve" and len(node.args) >= 2:
                dst = self._eval_str(node.args[1])
                if dst:
                    self.downloaded_files.add(dst)
            if self.is_setup_py and (fn in _NET_FUNCS or self.in_setup_cmdclass):
                self._emit(
                    "DS-003",
                    lineno,
                    f"setup.py makes outbound network call via {fn}() during install.",
                    col=col,
                    evidence=fn,
                )
            if arg_tags & {"ENV_DATA", "CRED_FILE", "HOST_INFO"}:
                sources = ", ".join(sorted(arg_tags & {"ENV_DATA", "CRED_FILE", "HOST_INFO"}))
                self._emit(
                    "DS-014",
                    lineno,
                    f"Sends local data ({sources}) over network via {fn}().",
                    col=col,
                    evidence=f"{sources} -> {fn}()",
                )
            # Check raw IPv4 argument to socket.connect(("1.2.3.4", 4444))
            for a in node.args:
                if isinstance(a, ast.Tuple) and a.elts:
                    host = self._eval_str(a.elts[0])
                    if host and RAW_IP_LITERAL_RE.match(host) and is_valid_ipv4(host):
                        self._emit(
                            "DS-015",
                            lineno,
                            f"Connects directly to raw IPv4 address {host}.",
                            col=col,
                            evidence=host,
                        )

        # 8. DNS exfiltration
        if fn in _DNS_FUNCS and node.args:
            if (arg_tags & {"ENV_DATA", "CRED_FILE", "HOST_INFO", "DECODED_PAYLOAD"}) or isinstance(
                node.args[0], (ast.JoinedStr, ast.BinOp)
            ):
                self._emit(
                    "DS-016",
                    lineno,
                    f"Dynamic hostname passed to {fn}() (possible DNS exfiltration).",
                    col=col,
                    evidence=fn,
                )

        # 9. Reverse shell detection (socket + os.dup2 + /bin/sh)
        if fn == "os.dup2":
            self.has_dup2 = True


        # 10. File write to persistence / startup / chmod +x
        if fn == "open" and len(node.args) >= 2:
            path_s = self._eval_str(node.args[0]) or ""
            mode_s = self._eval_str(node.args[1]) or ""
            if any(m in mode_s for m in ("w", "a", "+")):
                for pat, label in PERSISTENCE_PATTERNS:
                    if pat.search(path_s):
                        self._emit(
                            "DS-020",
                            lineno,
                            f"Writes to {label} ({path_s}).",
                            col=col,
                            evidence=path_s,
                        )
        if fn == "os.chmod":
            self._emit(
                "DS-020",
                lineno,
                "Modifies file permissions via os.chmod() (possible executable dropper).",
                col=col,
                evidence="os.chmod()",
            )

        self.generic_visit(node)
        if self.has_socket and self.has_dup2 and self.has_shell_bin:
            self._emit(
                "DS-017",
                lineno,
                "Socket + os.dup2 + shell binary pattern (Python reverse shell).",
                col=col,
                evidence="socket + os.dup2 + shell",
            )


def analyze_python_file(path: Path, rel_path: str) -> list[Finding]:
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    is_setup_py = path.name == "setup.py"
    findings: list[Finding] = []

    # Check dense hex/unicode escape obfuscation on raw source lines
    escape_re = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u[0-9a-fA-F]{4}){8,}")
    for idx, line in enumerate(source.splitlines(), start=1):
        if escape_re.search(line) and not line.lstrip().startswith("#"):
            findings.append(
                make_finding(
                    "DS-007",
                    rel_path,
                    idx,
                    "Dense hex/unicode escape sequence obfuscation.",
                    snippet=line.strip()[:160],
                    evidence="8+ consecutive \\x / \\u escapes",
                )
            )

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return findings

    visitor = _PythonAnalyzer(source, rel_path, is_setup_py=is_setup_py)
    visitor.visit(tree)
    findings.extend(visitor.findings)
    return findings
