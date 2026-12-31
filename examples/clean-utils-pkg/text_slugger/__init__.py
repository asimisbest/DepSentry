"""Clean Python slugify helper."""

import re


def slugify(text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", text.lower().strip())
    return cleaned.strip("-")
