"""Module 1 results repository: extracted_iocs / extracted_ttps (Doc D §4.1)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from src.persistence.db import Database
from src.persistence.jobs import LeaseLostError


@dataclass(frozen=True)
class IocRow:
    ioc_type: str
    value_raw: str
    value_defanged: str
    source_excerpt: str | None = None


@dataclass(frozen=True)
class TtpRow:
    attack_id: str
    tactic: str
    technique_name: str
    is_valid_attack_id: bool
    source_excerpt: str


def replace_cti_results(
    db: Database,
    job_id: str,
    worker_id: str,
    iocs: Sequence[IocRow],
    ttps: Sequence[TtpRow],
) -> None:
    """Atomically replace Module 1 rows for a job still leased by ``worker_id``."""
    with db.immediate_transaction() as conn:
        owner = conn.execute(
            "SELECT worker_id FROM jobs WHERE id = ?", (job_id,)
        ).fetchone()
        if owner is None or owner["worker_id"] != worker_id:
            raise LeaseLostError(f"Worker {worker_id} lost lease on job {job_id}")

        conn.execute("DELETE FROM extracted_iocs WHERE job_id = ?", (job_id,))
        conn.execute("DELETE FROM extracted_ttps WHERE job_id = ?", (job_id,))
        conn.executemany(
            """
            INSERT INTO extracted_iocs
                (id, job_id, ioc_type, value_raw, value_defanged, source_excerpt)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    str(uuid.uuid4()),
                    job_id,
                    ioc.ioc_type,
                    ioc.value_raw,
                    ioc.value_defanged,
                    ioc.source_excerpt,
                )
                for ioc in iocs
            ],
        )
        conn.executemany(
            """
            INSERT INTO extracted_ttps
                (id, job_id, attack_id, tactic, technique_name,
                 is_valid_attack_id, source_excerpt)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    str(uuid.uuid4()),
                    job_id,
                    ttp.attack_id,
                    ttp.tactic,
                    ttp.technique_name,
                    int(ttp.is_valid_attack_id),
                    ttp.source_excerpt,
                )
                for ttp in ttps
            ],
        )


def load_cti_rows(db: Database, job_id: str) -> tuple[list[IocRow], list[TtpRow]]:
    """Module 1 output as row objects (input for Module 2 generation)."""
    iocs = [
        IocRow(r["ioc_type"], r["value_raw"], r["value_defanged"] or r["value_raw"],
               r["source_excerpt"])
        for r in db.execute(
            "SELECT * FROM extracted_iocs WHERE job_id = ? ORDER BY ioc_type, value_raw",
            (job_id,),
        )
    ]
    ttps = [
        TtpRow(r["attack_id"], r["tactic"] or "", r["technique_name"] or "",
               bool(r["is_valid_attack_id"]), r["source_excerpt"] or "")
        for r in db.execute(
            "SELECT * FROM extracted_ttps WHERE job_id = ? ORDER BY attack_id", (job_id,)
        )
    ]
    return iocs, ttps


def get_cti_results(db: Database, job_id: str) -> dict[str, Any]:
    """Return CtiExtractionResult-shaped data including linked_rule_ids per TTP."""
    ioc_rows = db.execute(
        """
        SELECT id, ioc_type, value_raw, value_defanged, source_excerpt
        FROM extracted_iocs WHERE job_id = ?
        ORDER BY ioc_type, value_raw
        """,
        (job_id,),
    ).fetchall()
    ttp_rows = db.execute(
        """
        SELECT id, attack_id, tactic, technique_name, is_valid_attack_id, source_excerpt
        FROM extracted_ttps WHERE job_id = ?
        ORDER BY attack_id
        """,
        (job_id,),
    ).fetchall()
    link_rows = db.execute(
        """
        SELECT l.ttp_id, l.rule_id
        FROM rule_ttp_links l
        JOIN extracted_ttps t ON t.id = l.ttp_id
        WHERE t.job_id = ?
        ORDER BY l.rule_id
        """,
        (job_id,),
    ).fetchall()

    links: dict[str, list[str]] = {}
    for link in link_rows:
        links.setdefault(link["ttp_id"], []).append(link["rule_id"])

    return {
        "job_id": job_id,
        "iocs": [
            {
                "id": row["id"],
                "ioc_type": row["ioc_type"],
                "value_raw": row["value_raw"],
                "value_defanged": row["value_defanged"] or row["value_raw"],
                "source_excerpt": row["source_excerpt"],
            }
            for row in ioc_rows
        ],
        "ttps": [
            {
                "id": row["id"],
                "attack_id": row["attack_id"],
                "tactic": row["tactic"] or "",
                "technique_name": row["technique_name"] or "",
                "is_valid_attack_id": bool(row["is_valid_attack_id"]),
                "source_excerpt": row["source_excerpt"] or "",
                "linked_rule_ids": links.get(row["id"], []),
            }
            for row in ttp_rows
        ],
    }
