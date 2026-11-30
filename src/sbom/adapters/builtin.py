"""Read locations from both generations of built-in CycloneDX properties."""
from __future__ import annotations

import re

from sbom.builtin_generator import PROP

NAME = "builtin"
_LOCATION = re.compile(rf"(?:{re.escape(PROP)}|sc-guardian):location:(\d+):path")


def canonicalize(raw: dict) -> dict:
    return raw


def locations(c: dict) -> list[str]:
    indexed = []
    for prop in c.get("properties") or []:
        if not isinstance(prop, dict):
            continue
        match = _LOCATION.fullmatch(str(prop.get("name", "")))
        if match and isinstance(prop.get("value"), str):
            indexed.append((int(match[1]), prop["value"]))
    return list(dict.fromkeys(value for _, value in sorted(indexed)))


def found_by(c: dict):
    keys = {f"{prefix}:package:foundBy" for prefix in (PROP, "sc-guardian")}
    return next((p.get("value") for p in c.get("properties") or [] if isinstance(p, dict) and p.get("name") in keys), None)
