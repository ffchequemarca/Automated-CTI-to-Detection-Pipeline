"""Hybrid TTP extraction: explicit ATT&CK mentions + LLM per chunk, validated against the catalog."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ValidationError

from src.core.logging import get_logger
from src.llm.base import LLMClient
from src.module1_cti.attack_catalog import ATTACK_ID_PATTERN, AttackCatalog
from src.module1_cti.iocs import excerpt
from src.module1_cti.prompts import build_messages
from src.persistence.cti import TtpRow
from src.web.schemas import IocType

logger = get_logger(__name__)

ATTACK_MENTION = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_THINK_BLOCK = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
MAX_EXCERPT_CHARS = 300


class TtpExtractionError(RuntimeError):
    """Raised when the LLM output cannot be parsed into the expected JSON schema."""


class LlmTtp(BaseModel):
    attack_id: str
    technique_name: str = ""
    tactic: str = ""
    source_excerpt: str = ""


class LlmIoc(BaseModel):
    ioc_type: IocType
    value: str


class LlmExtraction(BaseModel):
    ttps: list[LlmTtp] = []
    iocs: list[LlmIoc] = []


@dataclass
class ExtractionResult:
    ttps: list[TtpRow]
    ioc_candidates: list[tuple[str, str]] = field(default_factory=list)


def parse_llm_json(content: str) -> LlmExtraction:
    """Parse the first JSON object in the model output, tolerating fences and <think> blocks."""
    text = _THINK_BLOCK.sub("", content)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise TtpExtractionError("La respuesta del LLM no contiene un objeto JSON.")
    try:
        payload: Any = json.loads(text[start : end + 1])
        return LlmExtraction.model_validate(payload)
    except (json.JSONDecodeError, ValidationError) as exc:
        raise TtpExtractionError("La respuesta del LLM no cumple el esquema JSON esperado.") from exc


def find_attack_mentions(text: str) -> dict[str, str]:
    """Explicit technique IDs cited in the report -> first defanged excerpt."""
    mentions: dict[str, str] = {}
    for match in ATTACK_MENTION.finditer(text):
        mentions.setdefault(match.group(0), excerpt(text, match.start(), match.end()))
    return mentions


def _clean_excerpt(value: str) -> str:
    return " ".join(value.split())[:MAX_EXCERPT_CHARS]


def extract_ttps(
    text: str,
    chunks: Sequence[str],
    llm: LLMClient,
    catalog: AttackCatalog,
    *,
    model: str | None = None,
    on_chunk_done: Callable[[int, int], None] | None = None,
) -> ExtractionResult:
    """Run the LLM over every chunk, merge with explicit mentions and validate IDs.

    ``on_chunk_done(done, total)`` lets the caller renew its lease between LLM calls.
    """
    proposals: dict[str, LlmTtp] = {}
    ioc_candidates: list[tuple[str, str]] = []
    malformed_ids = 0

    for index, chunk in enumerate(chunks, start=1):
        content = llm.complete(build_messages(chunk, index, len(chunks)), model=model)
        parsed = parse_llm_json(content)
        for ttp in parsed.ttps:
            attack_id = ttp.attack_id.strip().upper()
            if not ATTACK_ID_PATTERN.match(attack_id):
                malformed_ids += 1
                continue
            proposals.setdefault(attack_id, ttp)
        ioc_candidates.extend((ioc.ioc_type, ioc.value) for ioc in parsed.iocs)
        if on_chunk_done is not None:
            on_chunk_done(index, len(chunks))

    mentions = find_attack_mentions(text)
    rows: list[TtpRow] = []
    for attack_id in sorted(set(proposals) | set(mentions)):
        proposal = proposals.get(attack_id)
        technique = catalog.get(attack_id)
        source = mentions.get(attack_id) or _clean_excerpt(
            proposal.source_excerpt if proposal else ""
        )
        rows.append(
            TtpRow(
                attack_id=attack_id,
                tactic=technique.tactic if technique else (proposal.tactic if proposal else ""),
                technique_name=(
                    technique.name if technique else (proposal.technique_name if proposal else "")
                ),
                is_valid_attack_id=technique is not None,
                source_excerpt=source,
            )
        )

    invalid = [row.attack_id for row in rows if not row.is_valid_attack_id]
    if invalid or malformed_ids:
        logger.warning(
            "ATT&CK validation catalog=%s invalid_ids=%s malformed_ids=%d",
            catalog.version,
            invalid,
            malformed_ids,
        )
    return ExtractionResult(ttps=rows, ioc_candidates=ioc_candidates)
