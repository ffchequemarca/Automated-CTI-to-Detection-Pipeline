"""NVIDIA API Catalog (NIM) client for minimaxai/minimax-m3.1-flash."""

from __future__ import annotations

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
        }

    def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> str:
        """Run a non-streaming completion against NVIDIA API Catalog."""
        headers = self._build_headers(stream=False)
        payload = self._build_payload(
            messages,
            stream=False,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        try:
            with httpx.Client(timeout=self._settings.llm_timeout_sec) as client:
                response = client.post(
                    self._settings.nvidia_invoke_url,
                    headers=headers,
                    json=payload,
                )
                response.raise_for_status()
                data = response.json()
        except httpx.HTTPError as exc:
            raise LLMClientError(f"Error de comunicación con NVIDIA API: {type(exc).__name__}") from exc

        try:
            return str(data["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMClientError("Respuesta inesperada del endpoint de NVIDIA API.") from exc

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
