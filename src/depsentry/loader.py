"""Safe package loader for directories and archives (.tgz, .tar.gz, .whl, .zip)."""

from __future__ import annotations

import os
import tarfile
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from depsentry.models import Finding
from depsentry.rules import make_finding

ARCHIVE_SUFFIXES = (".tgz", ".tar.gz", ".tar", ".whl", ".zip")
MAX_ARCHIVE_FILES = 5000
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024  # 100 MB

# Magic bytes for native executables
_BINARY_MAGICS: list[tuple[bytes, str]] = [
    (b"\x7fELF", "Linux ELF executable"),
    (b"MZ", "Windows PE executable/DLL"),
    (b"\xfe\xed\xfa\xce", "macOS Mach-O 32-bit binary"),
    (b"\xfe\xed\xfa\xcf", "macOS Mach-O 64-bit binary"),
    (b"\xcf\xfa\xed\xfe", "macOS Mach-O 64-bit LE binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal binary / Java class"),
]


def is_archive(path: Path) -> bool:
    name = path.name.lower()
    return any(name.endswith(sfx) for sfx in ARCHIVE_SUFFIXES)


def _is_unsafe_member_path(member_name: str) -> bool:
    norm = member_name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        return True
    parts = [p for p in norm.split("/") if p]
    return ".." in parts


def _safe_extract_tar(archive: Path, dest: Path) -> list[Finding]:
    findings: list[Finding] = []
    total_bytes = 0
    count = 0
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            count += 1
            if count > MAX_ARCHIVE_FILES:
                break
            if _is_unsafe_member_path(member.name):
                findings.append(
                    make_finding(
                        "DS-023",
                        archive.name,
                        1,
                        f"Tar archive member '{member.name}' attempts path traversal (Tar Slip).",
                        evidence=member.name,
                    )
                )
                continue
            if member.issym() or member.islnk():
                if _is_unsafe_member_path(member.linkname):
                    findings.append(
                        make_finding(
                            "DS-023",
                            archive.name,
                            1,
                            f"Tar archive symlink '{member.name}' -> '{member.linkname}' escapes package root.",
                            evidence=f"{member.name} -> {member.linkname}",
                        )
                    )
                continue
            if not member.isfile():
                continue
            total_bytes += member.size
            if total_bytes > MAX_ARCHIVE_BYTES:
                break
            target = (dest / member.name).resolve()
            if not str(target).startswith(str(dest.resolve())):
                findings.append(
                    make_finding(
                        "DS-023",
                        archive.name,
                        1,
                        f"Tar member '{member.name}' resolves outside extraction root.",
                        evidence=member.name,
                    )
                )
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is not None:
                with src, open(target, "wb") as out:
                    out.write(src.read())
    return findings


def _safe_extract_zip(archive: Path, dest: Path) -> list[Finding]:
    findings: list[Finding] = []
    total_bytes = 0
    count = 0
    with zipfile.ZipFile(archive, "r") as zf:
        for info in zf.infolist():
            count += 1
            if count > MAX_ARCHIVE_FILES:
                break
            if _is_unsafe_member_path(info.filename):
                findings.append(
                    make_finding(
                        "DS-023",
                        archive.name,
                        1,
                        f"Zip archive member '{info.filename}' attempts path traversal (Zip Slip).",
                        evidence=info.filename,
                    )
                )
                continue
            if info.is_dir():
                continue
            total_bytes += info.file_size
            if total_bytes > MAX_ARCHIVE_BYTES:
                break
            target = (dest / info.filename).resolve()
            if not str(target).startswith(str(dest.resolve())):
                findings.append(
                    make_finding(
                        "DS-023",
                        archive.name,
                        1,
                        f"Zip member '{info.filename}' resolves outside extraction root.",
                        evidence=info.filename,
                    )
                )
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as out:
                out.write(src.read())
    return findings


def _unwrap_single_root(dest: Path) -> Path:
    """Unwrap standard npm 'package/' or PyPI 'pkg-1.0.0/' single top-level directory."""
    entries = [e for e in dest.iterdir() if e.name != "__MACOSX"]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return dest


@contextmanager
def load_package_root(path: Path) -> Iterator[tuple[Path, list[Finding]]]:
    """Yield (package_root_dir, archive_findings) for a folder or archive."""
    if path.is_dir():
        yield path, []
        return

    if not path.is_file() or not is_archive(path):
        raise ValueError(f"Unsupported target: {path}")

    with tempfile.TemporaryDirectory(prefix="depsentry_") as tmp:
        dest = Path(tmp)
        name = path.name.lower()
        if name.endswith((".zip", ".whl")):
            findings = _safe_extract_zip(path, dest)
        else:
            findings = _safe_extract_tar(path, dest)
        yield _unwrap_single_root(dest), findings


def detect_unexpected_binary(path: Path, rel_path: str) -> Finding | None:
    """Check if a file starts with native executable magic bytes."""
    # Allow compiled Python extensions (.so/.pyd) only when expected, flag raw executables
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return None

    for magic, label in _BINARY_MAGICS:
        if head.startswith(magic):
            # Ignore .class or .so inside legitimate wheels? Still worth flagging raw ELF/PE in npm or hidden files
            if path.suffix.lower() in (".so", ".pyd", ".dylib") and not path.name.startswith("."):
                return None
            return make_finding(
                "DS-022",
                rel_path,
                1,
                f"Package contains unexpected native binary ({label}).",
                evidence=f"{rel_path} ({label})",
            )
    return None
