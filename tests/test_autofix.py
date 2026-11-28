"""HU-07 T-304: bounded auto-fix (MAX_RULE_RETRIES, hard cap 5) and blocking overbroad lint."""

from __future__ import annotations

import json

import pytest
from conftest import BROKEN_YARA_RULE, REAL_CATALOG, SIGMA_RULE, YARA_RULE, routing_llm

from src.llm.base import LLMClientError
from src.module1_cti.attack_catalog import AttackCatalog
from src.module2_rules.autofix import finalize_rule
from src.module2_rules.lint import OVERBROAD_PREFIX
from src.persistence.rules import RuleRow


@pytest.fixture(scope="module")
def catalog() -> AttackCatalog:
    return AttackCatalog.from_file(REAL_CATALOG, "enterprise-attack-16.1")


def _yara(content: str = BROKEN_YARA_RULE) -> RuleRow:
    return RuleRow("yara", "adv_broken", content, ["T1105"], ["attack.t1105"])


def _fix(content: str) -> str:
    return json.dumps({"content": content})


def _fix_calls(llm: object) -> int:
    return sum("You fix syntax errors" in c["messages"][0]["content"] for c in llm.calls)  # type: ignore[attr-defined]


def test_retries_are_bounded_by_max_rule_retries(catalog: AttackCatalog) -> None:
    llm = routing_llm(fix=_fix(BROKEN_YARA_RULE))
    rule = finalize_rule(_yara(), llm, catalog, max_retries=2)

    assert _fix_calls(llm) == 2
    assert rule.retry_count == 2
    assert rule.status == "invalid"
    assert rule.validation_errors == ['yara: line 7: undefined string "$b"']


def test_fix_prompt_carries_content_and_exact_errors(catalog: AttackCatalog) -> None:
    llm = routing_llm(fix=_fix(YARA_RULE))
    finalize_rule(_yara(), llm, catalog, max_retries=2)
    user = llm.calls[0]["messages"][1]["content"]
    assert 'undefined string \\"$b\\"' in user
    assert "adv_broken" in user


def test_successful_first_fix_becomes_valid(catalog: AttackCatalog) -> None:
    llm = routing_llm(fix=_fix(YARA_RULE))
    renewals: list[int] = []
    rule = finalize_rule(_yara(), llm, catalog, max_retries=2, on_llm_call=lambda: renewals.append(1))

    assert (rule.status, rule.retry_count, rule.validation_errors) == ("valid", 1, [])
    assert rule.content == YARA_RULE.strip() + "\n"
    assert renewals == [1]


def test_hard_cap_of_five_is_respected(catalog: AttackCatalog) -> None:
    llm = routing_llm(fix="not json")
    rule = finalize_rule(_yara(), llm, catalog, max_retries=9)
    assert _fix_calls(llm) == 5
    assert rule.retry_count == 5
    assert rule.status == "invalid"


def test_zero_retries_never_calls_llm(catalog: AttackCatalog) -> None:
    llm = routing_llm()
    rule = finalize_rule(_yara(), llm, catalog, max_retries=0)
    assert llm.calls == [] and rule.status == "invalid" and rule.retry_count == 0


def test_invalid_json_then_valid_fix_counts_attempts(catalog: AttackCatalog) -> None:
    llm = routing_llm(fix=["garbage", '{"content": ""}', _fix(YARA_RULE)])
    rule = finalize_rule(_yara(), llm, catalog, max_retries=3)
    assert (rule.status, rule.retry_count) == ("valid", 3)


def test_provider_error_counts_as_failed_attempt(catalog: AttackCatalog) -> None:
    llm = routing_llm(error=LLMClientError("timeout"))
    rule = finalize_rule(_yara(), llm, catalog, max_retries=2)
    assert (rule.status, rule.retry_count) == ("invalid", 2)


def test_fixed_sigma_is_renormalized(catalog: AttackCatalog) -> None:
    broken = SIGMA_RULE.replace("CommandLine|contains", "CommandLine|containz")
    rule = RuleRow("sigma", "PS", broken, ["T1059.001"], ["attack.execution", "attack.t1059.001"])
    rule = finalize_rule(rule, routing_llm(fix=_fix(SIGMA_RULE)), catalog, max_retries=1)
    assert rule.status == "valid", rule.validation_errors
    assert "llm-provided-id" not in rule.content
    assert "status: experimental" in rule.content


def test_overbroad_findings_are_not_sent_to_llm(catalog: AttackCatalog) -> None:
    overbroad = 'rule short_string\n{\n    strings:\n        $a = "evil.dl"\n    condition:\n        any of them\n}\n'
    llm = routing_llm(fix=_fix(YARA_RULE))
    rule = finalize_rule(_yara(overbroad), llm, catalog, max_retries=5)

    assert llm.calls == []
    assert rule.status == "invalid"
    assert rule.retry_count == 0
    assert rule.validation_errors and all(
        e.startswith(OVERBROAD_PREFIX) for e in rule.validation_errors
    )
