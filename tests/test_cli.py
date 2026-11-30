"""Unattended CLI (HU-12): JSON, validated rules and Markdown, exit 0, no report text on errors."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FakeLLM, review_llm

from src.cli import main_run
from src.core.config import Settings
from src.llm.base import LLMClientError
from src.persistence.db import Database


def _report(tmp_path: Path, text: str = "Beacon via T1059.001\n") -> Path:
    path = tmp_path / "report.md"
    path.write_text(text, encoding="utf-8")
    return path


def test_run_writes_json_validated_rules_and_markdown(
    settings: Settings, mini_catalog: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    code = main_run(
        ["--input", str(_report(tmp_path, "Beacon to beacon.adv-test.example via T1059.001\n")),
         "--output-dir", str(out)],
        settings=settings,
        llm=review_llm(),
    )

    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["status"] == "ok"
    assert summary["rules"] == 1
    assert (out / "cti.json").is_file()
    assert (out / "report.md").is_file()
    assert (out / ".cti" / "db" / "pipeline.sqlite").is_file()
    rules = list((out / "rules").iterdir())
    assert len(rules) == 1 and rules[0].suffix == ".yml"
    assert "Encoded PowerShell" in rules[0].read_text(encoding="utf-8")
    cti = json.loads((out / "cti.json").read_text(encoding="utf-8"))
    assert cti["iocs"][0]["value_defanged"] == "beacon[.]adv-test[.]example"
    assert "value_raw" not in json.dumps(cti["iocs"])
    report = (out / "report.md").read_text(encoding="utf-8")
    assert "Encoded PowerShell" in report
    assert "beacon[.]adv-test[.]example" in report
    db = Database(out / ".cti" / "db" / "pipeline.sqlite")
    assert db.db_path != settings.data_dir / "db" / "pipeline.sqlite"
    db.close()


def test_failure_exits_1_without_echoing_the_report(
    settings: Settings, mini_catalog: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "UNIQUE-REPORT-SENTENCE-XYZ"
    out = tmp_path / "out"
    code = main_run(
        ["--input", str(_report(tmp_path, secret + "\n")), "--output-dir", str(out),
         "--tlp", "TLP:RED"],
        settings=settings,
        llm=review_llm(),
    )

    captured = capsys.readouterr()
    assert code == 1
    assert secret not in captured.err
    assert secret not in captured.out
    body = json.loads(captured.err)
    assert body["status"] == "error"
    assert "confirm-external-llm" in body["error"]


def test_pipeline_error_exits_1_without_the_report_text(
    settings: Settings, mini_catalog: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "UNIQUE-REPORT-SENTENCE-XYZ"
    code = main_run(
        ["--input", str(_report(tmp_path, secret + "\n")), "--output-dir", str(tmp_path / "out")],
        settings=settings,
        llm=FakeLLM(error=LLMClientError("Error de comunicación con NVIDIA API: ReadTimeout")),
    )

    captured = capsys.readouterr()
    assert code == 1
    assert secret not in captured.err
    assert "ReadTimeout" in captured.err


def test_missing_arguments_exit_2() -> None:
    with pytest.raises(SystemExit) as exc:
        main_run([])
    assert exc.value.code == 2
