"""Deterministic IoC extraction with iocsearcher + ioc-fanger (RF-003, MIT stack per ADR-006)."""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable
from urllib.parse import urlsplit

import ioc_fanger
from iocsearcher.searcher import Searcher

from src.persistence.cti import IocRow

# iocsearcher type -> OpenAPI ExtractedIoc.ioc_type
IOCSEARCHER_TYPES: dict[str, str] = {
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "ip4": "ipv4",
    "ip6": "ipv6",
    "fqdn": "domain",
    "url": "url",
    "registry": "registry_key",
}

NETWORK_TYPES: frozenset[str] = frozenset({"ipv4", "ipv6", "domain", "url"})

# Hashes of empty content: checksums in reports, never detection IoCs.
EMPTY_CONTENT_HASHES: frozenset[str] = frozenset(
    {
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
)

# Publisher / reference infrastructure cited by advisories, not adversary-controlled.
BENIGN_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".gov",
    ".mil",
    "microsoft.com",
    "mitre.org",
    "cisecurity.org",
    "first.org",
)

# Script filenames that iocsearcher misreads as FQDNs (e.g. "secretsdump.py").
FILENAME_LIKE_TLDS: frozenset[str] = frozenset({"py"})

EXCERPT_RADIUS = 80
# ioc-fanger defangs ATT&CK sub-technique IDs ("T1547.001" -> "T1547[.]001").
_DEFANGED_SUBTECHNIQUE = re.compile(r"\b(T\d{4})\[\.\](\d{3})\b")

_searcher: Searcher | None = None
_searcher_lock = threading.Lock()


def _get_searcher() -> Searcher:
    global _searcher
    with _searcher_lock:
        if _searcher is None:
            _searcher = Searcher()
        return _searcher


def defang(ioc_type: str, value: str) -> str:
    if ioc_type in NETWORK_TYPES:
        return str(ioc_fanger.defang(value))
    return value


def _host(ioc_type: str, value: str) -> str:
    if ioc_type == "url":
        return (urlsplit(value).hostname or "").lower()
    return value.lower()


def _is_benign_host(host: str) -> bool:
    for suffix in BENIGN_DOMAIN_SUFFIXES:
        if suffix.startswith("."):
            if host.endswith(suffix):
                return True
        elif host == suffix or host.endswith(f".{suffix}"):
            return True
    return False


def is_noise(ioc_type: str, value: str) -> bool:
    if ioc_type in ("md5", "sha1", "sha256"):
        return value.lower() in EMPTY_CONTENT_HASHES
    if ioc_type in ("domain", "url"):
        host = _host(ioc_type, value)
        if not host or _is_benign_host(host):
            return True
        if ioc_type == "domain":
            labels = host.split(".")
            return len(labels) == 2 and labels[-1] in FILENAME_LIKE_TLDS
    if ioc_type == "registry_key":
        parts = [p for p in value.split("\\") if p]
        return len(parts) < 3
    return False


def excerpt(text: str, start: int, end: int, radius: int = EXCERPT_RADIUS) -> str:
    """Defanged, single-line context around ``text[start:end]``."""
    snippet = text[max(0, start - radius) : min(len(text), end + radius)]
    defanged = str(ioc_fanger.defang(" ".join(snippet.split())))
    return _DEFANGED_SUBTECHNIQUE.sub(r"\1.\2", defanged)


def extract_iocs(text: str) -> list[IocRow]:
    """Refang the report, search IoCs, drop noise and deduplicate by (type, value_raw)."""
    fanged = str(ioc_fanger.fang(text))
    found: dict[tuple[str, str], IocRow] = {}
    for name, value, offset, raw in _get_searcher().search_raw(fanged):
        ioc_type = IOCSEARCHER_TYPES.get(name)
        if ioc_type is None:
            continue
        value_raw = value.lower() if ioc_type in ("md5", "sha1", "sha256", "domain") else value
        key = (ioc_type, value_raw)
        if key in found or is_noise(ioc_type, value_raw):
            continue
        found[key] = IocRow(
            ioc_type=ioc_type,
            value_raw=value_raw,
            value_defanged=defang(ioc_type, value_raw),
            source_excerpt=excerpt(fanged, offset, offset + len(raw)),
        )
    return sorted(found.values(), key=lambda row: (row.ioc_type, row.value_raw))


def merge_llm_iocs(
    text: str,
    deterministic: Iterable[IocRow],
    candidates: Iterable[tuple[str, str]],
) -> list[IocRow]:
    """Add LLM-proposed (ioc_type, value) pairs only if they appear literally in the report."""
    fanged = str(ioc_fanger.fang(text))
    merged = {(row.ioc_type, row.value_raw): row for row in deterministic}
    for ioc_type, value in candidates:
        value_raw = str(ioc_fanger.fang(value.strip()))
        if not value_raw:
            continue
        if ioc_type in ("md5", "sha1", "sha256", "domain"):
            value_raw = value_raw.lower()
        key = (ioc_type, value_raw)
        if key in merged or is_noise(ioc_type, value_raw):
            continue
        position = fanged.lower().find(value_raw.lower())
        if position < 0:
            continue
        merged[key] = IocRow(
            ioc_type=ioc_type,
            value_raw=value_raw,
            value_defanged=defang(ioc_type, value_raw),
            source_excerpt=excerpt(fanged, position, position + len(value_raw)),
        )
    return sorted(merged.values(), key=lambda row: (row.ioc_type, row.value_raw))
