"""Extract the JSON object from chat completions that may include fences or <think> blocks."""

from __future__ import annotations

import json
import re
from typing import Any

_THINK_BLOCK = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


class LLMOutputError(ValueError):
    """Raised when a completion does not contain a parseable JSON object."""


def parse_json_object(content: str) -> dict[str, Any]:
    text = _THINK_BLOCK.sub("", content)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise LLMOutputError("La respuesta del LLM no contiene un objeto JSON.")
    try:
        payload = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        raise LLMOutputError("La respuesta del LLM no es JSON válido.") from exc
    if not isinstance(payload, dict):
        raise LLMOutputError("La respuesta del LLM no es un objeto JSON.")
    return payload
