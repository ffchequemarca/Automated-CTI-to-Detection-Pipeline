"""NVIDIA API Catalog (NIM) client for minimaxai/minimax-m3.1-flash."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import httpx

from src.core.config import Settings, get_settings
from src.llm.base import LLMClient, LLMClientError


class NvidiaNimClient(LLMClient):
    """HTTP client targeting https://integrate.api.nvidia.com/v1/chat/completions."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    def _build_headers(self, *, stream: bool) -> dict[str, str]:
        api_key = self._settings.nvidia_api_key.get_secret_value().strip()
        if not api_key or api_key.startswith("nvapi-REEMPLAZA"):
            raise LLMClientError(
                "NVIDIA_API_KEY no está configurada en .env o variables de entorno."
            )
        return {
            "Authorization": f"Bearer {api_key}",
            "Accept": "text/event-stream" if stream else "application/json",
            "Content-Type": "application/json",
        }

    def _build_payload(
        self,
        messages: list[dict[str, Any]],
        *,
        stream: bool,
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        return {
            "model": model or self._settings.nvidia_model,
            "messages": messages,
            "max_tokens": max_tokens or self._settings.llm_max_tokens,
            "seed": self._settings.llm_seed,
            "stream": stream,
            "temperature": (
                self._settings.llm_temperature if temperature is None else temperature
            ),
            "top_p": self._settings.llm_top_p,
            "reasoning_effort": self._settings.llm_reasoning_effort,
        }

    def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> str:
        """Completion assembled from the SSE stream.

        A non-streaming body arrives only after the model finishes, so a long
        generation trips the read timeout. Streaming keeps that timeout as the
        idle gap between tokens.
        """
        parts: list[str] = []
        finish_reason: str | None = None
        try:
            for line in self.stream_complete(
                messages, model=model, temperature=temperature, max_tokens=max_tokens
            ):
                piece, finish = _parse_stream_delta(line)
                if piece:
                    parts.append(piece)
                if finish:
                    finish_reason = finish
        except LLMClientError as exc:
            cause = exc.__cause__
            if isinstance(cause, httpx.HTTPError):
                raise LLMClientError(
                    f"Error de comunicación con NVIDIA API: {type(cause).__name__}"
                ) from cause
            raise
        text = "".join(parts).strip()
        if not text:
            if finish_reason == "length":
                raise LLMClientError(
                    "Respuesta vacía de NVIDIA API: el presupuesto de tokens "
                    "se agotó durante el razonamiento."
                )
            raise LLMClientError("Respuesta vacía del endpoint de NVIDIA API.")
        return text

    def stream_complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> Iterator[str]:
        """Run a streaming completion and yield non-empty SSE lines."""
        headers = self._build_headers(stream=True)
        payload = self._build_payload(
            messages,
            stream=True,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        try:
            with (
                httpx.Client(timeout=self._settings.llm_timeout_sec) as client,
                client.stream(
                    "POST",
                    self._settings.nvidia_invoke_url,
                    headers=headers,
                    json=payload,
                ) as response,
            ):
                response.raise_for_status()
                for line in response.iter_lines():
                    if line:
                        yield line
        except httpx.HTTPError as exc:
            raise LLMClientError(f"Error en streaming con NVIDIA API: {type(exc).__name__}") from exc


def _parse_stream_delta(line: str) -> tuple[str, str | None]:
    """Return ``(content_piece, finish_reason)`` from one SSE line.

    Reasoning tokens arrive on ``reasoning_content`` and are not part of the answer.
    """
    if not line.startswith("data:"):
        return "", None
    data = line[5:].strip()
    if not data or data == "[DONE]":
        return "", None
    try:
        event = json.loads(data)
    except json.JSONDecodeError:
        return "", None
    choices = event.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return "", None
    choice = choices[0]
    finish = choice.get("finish_reason")
    finish_reason = finish if isinstance(finish, str) else None
    delta = choice.get("delta")
    if not isinstance(delta, dict):
        return "", finish_reason
    content = delta.get("content")
    piece = content if isinstance(content, str) else ""
    return piece, finish_reason
