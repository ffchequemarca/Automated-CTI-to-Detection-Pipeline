"""NVIDIA stream assembly: answer text is content, not reasoning."""

from __future__ import annotations

import pytest

from src.core.config import Settings
from src.llm.base import LLMClientError
from src.llm.nvidia_client import NvidiaNimClient


def _client(**overrides: object) -> NvidiaNimClient:
    settings = Settings(nvidia_api_key="nvapi-test", **overrides)  # type: ignore[arg-type]
    return NvidiaNimClient(settings)


def test_payload_limits_reasoning_effort() -> None:
    payload = _client()._build_payload([{"role": "user", "content": "x"}], stream=True)
    assert payload["reasoning_effort"] == "low"
    assert payload["stream"] is True


def test_complete_joins_content_and_ignores_reasoning(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client()
    lines = [
        'data: {"choices":[{"delta":{"reasoning_content":"plan"}}]}',
        'data: {"choices":[{"delta":{"content":"{\\"rules\\":"}}]}',
        'data: {"choices":[{"delta":{"content":"[]}"}}]}',
        "data: [DONE]",
    ]
    monkeypatch.setattr(client, "stream_complete", lambda *args, **kwargs: iter(lines))
    assert client.complete([{"role": "user", "content": "x"}]) == '{"rules":[]}'


def test_complete_reports_empty_when_reasoning_consumes_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _client()
    lines = [
        'data: {"choices":[{"delta":{"reasoning_content":"still thinking"}}]}',
        'data: {"choices":[{"delta":{},"finish_reason":"length"}]}',
    ]
    monkeypatch.setattr(client, "stream_complete", lambda *args, **kwargs: iter(lines))
    with pytest.raises(LLMClientError, match="presupuesto de tokens"):
        client.complete([{"role": "user", "content": "x"}])
