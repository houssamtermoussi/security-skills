from __future__ import annotations

import os
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".tox",
    ".eggs",
    "reports",
    ".cursor",
}

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".mjs",
    ".cjs",
    ".java",
    ".go",
    ".rb",
    ".php",
    ".rs",
    ".cs",
    ".kt",
    ".swift",
    ".scala",
    ".sh",
    ".bash",
    ".zsh",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".md",
    ".txt",
    ".xml",
    ".html",
    ".htm",
    ".css",
    ".scss",
    ".sql",
    ".dockerfile",
    ".tf",
    ".hcl",
}


def should_skip_dir(name: str) -> bool:
    return name in SKIP_DIRS or name.startswith(".")


def iter_files(root: Path, *, max_bytes: int = 2_000_000) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not should_skip_dir(d)]
        for filename in filenames:
            path = Path(dirpath) / filename
            try:
                if path.is_symlink():
                    continue
                if path.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            files.append(path)
    return files


def is_probably_text(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith(".env") or name in {"dockerfile", "makefile", "procfile", "gemfile"}:
        return True
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    # Extensionless config-like names
    return name in {"dockerfile", "makefile", "jenkinsfile", "vagrantfile"}


def read_text(path: Path, limit: int = 2_000_000) -> str | None:
    try:
        data = path.read_bytes()[:limit]
    except OSError:
        return None
    if b"\x00" in data:
        return None
    for encoding in ("utf-8", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None
