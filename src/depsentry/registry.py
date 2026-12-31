"""Optional network fetcher for npm and PyPI packages (downloads archive without installing)."""

from __future__ import annotations

import json
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

USER_AGENT = "DepSentry/0.1.0 (+https://github.com/asimisbest/depsentry)"


def parse_registry_spec(spec: str) -> tuple[str, str, str] | None:
    """Parse 'npm:pkg[@ver]' or 'pypi:pkg[==ver]' -> (ecosystem, name, version)."""
    if spec.startswith("npm:"):
        rest = spec[4:].strip()
        if not rest:
            raise ValueError("Empty npm package name")
        # Handle scoped packages like @scope/name@1.0.0
        if rest.startswith("@") and "@" in rest[1:]:
            idx = rest.rfind("@")
            return "npm", rest[:idx], rest[idx + 1 :]
        if "@" in rest and not rest.startswith("@"):
            name, ver = rest.split("@", 1)
            return "npm", name, ver
        return "npm", rest, ""

    if spec.startswith("pypi:"):
        rest = spec[5:].strip()
        if not rest:
            raise ValueError("Empty PyPI package name")
        if "==" in rest:
            name, ver = rest.split("==", 1)
            return "pypi", name, ver
        return "pypi", rest, ""

    return None


def _http_get_json(url: str, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _download_file(url: str, dest: Path, timeout: int = 30) -> Path:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)
    return dest


@contextmanager
def fetch_registry_archive(ecosystem: str, name: str, version: str = "") -> Iterator[tuple[Path, str]]:
    """Download an npm or PyPI package archive into a temp dir without installing it."""
    with tempfile.TemporaryDirectory(prefix="depsentry_reg_") as tmp:
        tmp_dir = Path(tmp)
        if ecosystem == "npm":
            encoded = urllib.parse.quote(name, safe="@/")
            meta = _http_get_json(f"https://registry.npmjs.org/{encoded}")
            resolved_ver = version or meta.get("dist-tags", {}).get("latest", "")
            ver_info = meta.get("versions", {}).get(resolved_ver)
            if not ver_info:
                raise ValueError(f"npm package {name}@{resolved_ver or 'latest'} not found")
            tarball_url = ver_info.get("dist", {}).get("tarball")
            if not tarball_url:
                raise ValueError(f"No tarball URL found for {name}@{resolved_ver}")
            dest = tmp_dir / f"{name.replace('/', '_')}-{resolved_ver}.tgz"
            _download_file(tarball_url, dest)
            yield dest, resolved_ver
            return

        if ecosystem == "pypi":
            encoded = urllib.parse.quote(name)
            url = (
                f"https://pypi.org/pypi/{encoded}/{urllib.parse.quote(version)}/json"
                if version
                else f"https://pypi.org/pypi/{encoded}/json"
            )
            meta = _http_get_json(url)
            resolved_ver = meta.get("info", {}).get("version", version)
            urls = meta.get("urls", [])
            # Prefer sdist (contains setup.py) over wheel when available
            chosen = next((u for u in urls if u.get("packagetype") == "sdist"), None) or (urls[0] if urls else None)
            if not chosen or not chosen.get("url"):
                raise ValueError(f"No downloadable archive found for PyPI package {name}")
            filename = chosen.get("filename") or f"{name}-{resolved_ver}.tar.gz"
            dest = tmp_dir / filename
            _download_file(chosen["url"], dest)
            yield dest, resolved_ver
            return

        raise ValueError(f"Unknown ecosystem: {ecosystem}")
