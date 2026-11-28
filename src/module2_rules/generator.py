"""LLM rule generation with deterministic post-processing (RF-006, RF-007).

The LLM proposes rules; this module never trusts its ids, status or ATT&CK tags:
they are recomputed from TTPs validated against the pinned catalog.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Mapping, Sequence

import yaml
from pydantic import BaseModel, ValidationError

from src.core.logging import get_logger
from src.llm.base import LLMClient
from src.llm.json_output import LLMOutputError, parse_json_object
from src.module2_rules.prompts import build_generation_messages
from src.module2_rules.validators import load_sigma_document
from src.persistence.cti import IocRow, TtpRow
from src.persistence.rules import RuleRow

logger = get_logger(__name__)

RULE_TYPES = ("sigma", "yara")
MAX_TITLE_CHARS = 200
_TACTIC_TAG_CHARS = re.compile(r"[^a-z0-9]+")


class RuleGenerationError(RuntimeError):
    """Raised when the LLM generation output cannot be parsed."""


class LlmRule(BaseModel):
    title: str = ""
    source_attack_ids: list[str] = []
    content: str


class LlmRuleSet(BaseModel):
    rules: list[LlmRule] = []


def parse_rule_set(content: str) -> LlmRuleSet:
    try:
        return LlmRuleSet.model_validate(parse_json_object(content))
    except LLMOutputError as exc:
        raise RuleGenerationError(str(exc)) from exc
    except ValidationError as exc:
        raise RuleGenerationError(
            "La respuesta del LLM no cumple el esquema de reglas esperado."
        ) from exc


def attack_tags_for(attack_ids: Sequence[str], valid_ttps: Mapping[str, TtpRow]) -> list[str]:
    """Sigma-style tags: ``attack.<tactic>`` then ``attack.tNNNN[.NNN]`` for linked techniques."""
    tactics: list[str] = []
    techniques: list[str] = []
    for attack_id in attack_ids:
        ttp = valid_ttps[attack_id]
        for tactic in filter(None, (t.strip() for t in ttp.tactic.split(","))):
            tag = "attack." + _TACTIC_TAG_CHARS.sub("-", tactic.lower()).strip("-")
            if tag not in tactics:
                tactics.append(tag)
        techniques.append(f"attack.{attack_id.lower()}")
    return tactics + sorted(set(techniques))


def normalize_sigma(content: str, title: str, attack_tags: list[str]) -> tuple[str, str]:
    """Force a fresh id, experimental status and recomputed attack tags; returns (content, title)."""
    document, _ = load_sigma_document(content)
    if document is None:
        return content.strip() + "\n", title
    document["id"] = str(uuid.uuid4())
    document["status"] = "experimental"
    raw_tags = document.get("tags")
    existing = raw_tags if isinstance(raw_tags, list) else []
    other_tags = [
        tag for tag in existing
        if isinstance(tag, str) and not tag.lower().startswith("attack.")
    ]
    document["tags"] = attack_tags + other_tags
    doc_title = document.get("title")
    if isinstance(doc_title, str) and doc_title.strip():
        title = doc_title.strip()
    normalized = yaml.safe_dump(document, sort_keys=False, allow_unicode=True)
    return normalized, title


def normalize_rule(
    rule_type: str, content: str, title: str, attack_tags: list[str]
) -> tuple[str, str]:
    if rule_type == "sigma":
        return normalize_sigma(content, title, attack_tags)
    return content.strip() + "\n", title


def _linked_ids(proposed: Sequence[str], valid_ttps: Mapping[str, TtpRow]) -> list[str]:
    ids: list[str] = []
    for raw in proposed:
        attack_id = raw.strip().upper()
        if attack_id in valid_ttps and attack_id not in ids:
            ids.append(attack_id)
    return ids


def generate_rules(
    ttps: Sequence[TtpRow],
    iocs: Sequence[IocRow],
    llm: LLMClient,
    *,
    generate_sigma: bool = True,
    generate_yara: bool = True,
    model: str | None = None,
    on_llm_call: Callable[[], None] | None = None,
) -> list[RuleRow]:
    """Ask the LLM for rules per enabled type and keep only those linked to valid TTPs."""
    valid_ttps = {t.attack_id: t for t in ttps if t.is_valid_attack_id}
    if not valid_ttps:
        return []
    llm_ttps = list(valid_ttps.values())
    enabled = {"sigma": generate_sigma, "yara": generate_yara}

    rules: list[RuleRow] = []
    dropped = 0
    for rule_type in RULE_TYPES:
        if not enabled[rule_type]:
            continue
        response = llm.complete(build_generation_messages(rule_type, llm_ttps, iocs), model=model)
        if on_llm_call is not None:
            on_llm_call()
        for proposal in parse_rule_set(response).rules:
            linked = _linked_ids(proposal.source_attack_ids, valid_ttps)
            if not linked or not proposal.content.strip():
                dropped += 1
                continue
            tags = attack_tags_for(linked, valid_ttps)
            content, title = normalize_rule(rule_type, proposal.content, proposal.title, tags)
            rules.append(
                RuleRow(
                    rule_type=rule_type,
                    title=(title or f"{rule_type} {linked[0]}")[:MAX_TITLE_CHARS],
                    content=content,
                    source_attack_ids=linked,
                    attack_tags=tags,
                )
            )

    if dropped:
        logger.warning("Rule generation dropped=%d (no valid ATT&CK link or empty)", dropped)
    return rules
