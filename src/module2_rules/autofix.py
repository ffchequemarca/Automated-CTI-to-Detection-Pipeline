"""Bounded auto-fix loop (RF-009): at most MAX_RULE_RETRIES LLM corrections, hard cap 5."""

from __future__ import annotations

from collections.abc import Callable

from src.core.logging import get_logger
from src.llm.base import LLMClient, LLMClientError
from src.llm.json_output import LLMOutputError, parse_json_object
from src.module1_cti.attack_catalog import AttackCatalog
from src.module2_rules.generator import normalize_rule
from src.module2_rules.lint import lint_rule
from src.module2_rules.prompts import build_fix_messages
from src.module2_rules.validators import validate_rule
from src.persistence.rules import RuleRow

logger = get_logger(__name__)

HARD_RETRY_CAP = 5


def _request_fix(llm: LLMClient, rule: RuleRow, errors: list[str], model: str | None) -> str | None:
    try:
        payload = parse_json_object(
            llm.complete(build_fix_messages(rule.rule_type, rule.content, errors), model=model)
        )
    except LLMOutputError:
        return None
    content = payload.get("content")
    return content if isinstance(content, str) and content.strip() else None


def finalize_rule(
    rule: RuleRow,
    llm: LLMClient,
    catalog: AttackCatalog,
    *,
    max_retries: int,
    model: str | None = None,
    on_llm_call: Callable[[], None] | None = None,
) -> RuleRow:
    """Validate, auto-fix syntax errors within the retry budget, then lint for overbreadth.

    Sets ``status`` to ``valid`` only when there are no validator errors and no
    overbroad findings; otherwise ``invalid`` with every message in ``validation_errors``.
    """
    budget = max(0, min(max_retries, HARD_RETRY_CAP))
    errors = validate_rule(rule.rule_type, rule.content, catalog)

    while errors and rule.retry_count < budget:
        rule.retry_count += 1
        try:
            fixed = _request_fix(llm, rule, errors, model)
        except LLMClientError:
            logger.warning("Auto-fix attempt %d failed: LLM provider error", rule.retry_count)
            fixed = None
        if on_llm_call is not None:
            on_llm_call()
        if fixed is None:
            continue
        rule.content, rule.title = normalize_rule(
            rule.rule_type, fixed, rule.title, rule.attack_tags
        )
        errors = validate_rule(rule.rule_type, rule.content, catalog)

    findings = [] if errors else lint_rule(rule.rule_type, rule.content)
    rule.validation_errors = errors + findings
    rule.status = "invalid" if rule.validation_errors else "valid"
    return rule
