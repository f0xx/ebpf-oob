"""Message catalogs. English is required. Other languages are contributor files."""

import json
import os
from pathlib import Path


def language():
    """Language tag from LC_ALL, then LC_MESSAGES, then LANG."""
    for name in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(name, "").strip()
        if value in ("", "C", "POSIX"):
            continue
        return value.split(".", 1)[0]
    return "en"


def translate(catalog_dir, key, **values):
    """Look up key. Missing catalogs and keys fall back to English, then the key."""
    tag = language()
    candidates = [tag]
    if "_" in tag:
        candidates.append(tag.split("_", 1)[0])
    if "en" not in candidates:
        candidates.append("en")
    text = None
    for candidate in candidates:
        path = Path(catalog_dir) / f"{candidate}.json"
        if not path.is_file():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        if key in data:
            text = data[key]
            break
    if text is None:
        text = key
    if values:
        text = text.format(**values)
    return text
