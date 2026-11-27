"""MITRE ATT&CK STIX 2.1 catalog lookup pinned by ATTACK_CATALOG_VERSION (RF-005 / QA-22)."""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from pathlib import Path

from src.core.config import Settings

ATTACK_ID_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")


class CatalogNotFoundError(FileNotFoundError):
    """Raised when the pinned ATT&CK bundle is missing from the catalogs volume."""


@dataclass(frozen=True)
class Technique:
    attack_id: str
    name: str
    tactic: str


class AttackCatalog:
    """Index of active (non-revoked, non-deprecated) enterprise techniques."""

    def __init__(self, version: str, techniques: dict[str, Technique]) -> None:
        self.version = version
        self._techniques = techniques

    def __len__(self) -> int:
        return len(self._techniques)

    def get(self, attack_id: str) -> Technique | None:
        return self._techniques.get(attack_id.strip().upper())

    def is_valid(self, attack_id: str) -> bool:
        return self.get(attack_id) is not None

    @classmethod
    def from_file(cls, path: Path, version: str) -> AttackCatalog:
        if not path.is_file():
            raise CatalogNotFoundError(f"Catálogo ATT&CK no encontrado: {path.name}")
        bundle = json.loads(path.read_text(encoding="utf-8"))
        objects = bundle.get("objects", [])

        tactic_names = {
            obj["x_mitre_shortname"]: obj["name"]
            for obj in objects
            if obj.get("type") == "x-mitre-tactic" and "x_mitre_shortname" in obj
        }

        techniques: dict[str, Technique] = {}
        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            attack_id = next(
                (
                    ref.get("external_id")
                    for ref in obj.get("external_references", [])
                    if ref.get("source_name") == "mitre-attack"
                ),
                None,
            )
            if not attack_id or not ATTACK_ID_PATTERN.match(attack_id):
                continue
            tactics = [
                tactic_names.get(phase["phase_name"], phase["phase_name"])
                for phase in obj.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            ]
            techniques[attack_id] = Technique(
                attack_id=attack_id,
                name=obj.get("name", ""),
                tactic=", ".join(tactics),
            )
        return cls(version, techniques)


_cache: dict[Path, AttackCatalog] = {}
_cache_lock = threading.Lock()


def catalog_path(settings: Settings) -> Path:
    return settings.data_dir / "catalogs" / f"{settings.attack_catalog_version}.json"


def load_catalog(settings: Settings) -> AttackCatalog:
    """Load (once per path) the catalog configured by ATTACK_CATALOG_VERSION."""
    path = catalog_path(settings)
    with _cache_lock:
        catalog = _cache.get(path)
        if catalog is None:
            catalog = AttackCatalog.from_file(path, settings.attack_catalog_version)
            _cache[path] = catalog
        return catalog


def clear_catalog_cache() -> None:
    with _cache_lock:
        _cache.clear()
