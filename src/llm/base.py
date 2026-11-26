"""Abstract interface for LLM providers (RF-010 / ADR-004)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from typing import Any


class LLMClientError(RuntimeError):
    """Raised when an LLM provider request fails without exposing secrets."""


class LLMClient(ABC):
    """Provider-agnostic interface for chat completion calls."""

    @abstractmethod
    def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> str:
        """Execute a non-streaming completion and return the assistant text."""

    @abstractmethod
    def stream_complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> Iterator[str]:
        """Execute a streaming completion and yield raw SSE lines."""
