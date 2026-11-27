"""Deterministic overlapping chunking (RF-002 / QA-28: CHUNK_MAX_TOKENS / CHUNK_OVERLAP_TOKENS).

Tokens are whitespace-delimited runs, a provider-independent approximation that
keeps chunk boundaries reproducible across LLM backends.
"""

from __future__ import annotations

import re

_TOKEN = re.compile(r"\S+")


def count_tokens(text: str) -> int:
    return sum(1 for _ in _TOKEN.finditer(text))


def chunk_text(text: str, max_tokens: int, overlap_tokens: int) -> list[str]:
    """Split ``text`` into windows of at most ``max_tokens`` sharing ``overlap_tokens``.

    Every token belongs to at least one chunk (no silent truncation); original
    whitespace inside each window is preserved.
    """
    if max_tokens <= 0:
        raise ValueError("max_tokens must be positive")
    if not 0 <= overlap_tokens < max_tokens:
        raise ValueError("overlap_tokens must be in [0, max_tokens)")

    spans = [match.span() for match in _TOKEN.finditer(text)]
    if not spans:
        return []
    if len(spans) <= max_tokens:
        return [text[spans[0][0] : spans[-1][1]]]

    step = max_tokens - overlap_tokens
    chunks: list[str] = []
    start = 0
    while True:
        end = min(start + max_tokens, len(spans))
        chunks.append(text[spans[start][0] : spans[end - 1][1]])
        if end == len(spans):
            return chunks
        start += step
