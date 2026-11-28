"""SQLite WAL connection manager with mandatory Doc D §4.1 pragmas."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from pathlib import Path

from src.core.config import Settings, get_settings
from src.core.logging import get_logger
from src.persistence.schema import JOB_COLUMN_MIGRATIONS, SCHEMA_SQL

logger = get_logger(__name__)

_db_lock = threading.Lock()
_database: Database | None = None


class Database:
    """Thread-aware SQLite database with WAL mode and foreign keys."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            isolation_level=None,  # manual transaction control
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    @property
    def connection(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    def _init_schema(self) -> None:
        with self.connection:
            self.connection.executescript(SCHEMA_SQL)
        self._migrate()
        logger.info("SQLite schema initialized at %s (WAL)", self.db_path)

    def _migrate(self) -> None:
        """Idempotently add columns introduced after the baseline schema."""
        existing = {row["name"] for row in self.connection.execute("PRAGMA table_info(jobs);")}
        for name, ddl in JOB_COLUMN_MIGRATIONS:
            if name not in existing:
                # Identifiers come from the closed JOB_COLUMN_MIGRATIONS constant.
                self.connection.execute(f"ALTER TABLE jobs ADD COLUMN {name} {ddl};")
                logger.info("SQLite migration: added jobs.%s", name)

    def is_wal_enabled(self) -> bool:
        row = self.connection.execute("PRAGMA journal_mode;").fetchone()
        return bool(row and str(row[0]).lower() == "wal")

    @contextmanager
    def immediate_transaction(self) -> Generator[sqlite3.Connection, None, None]:
        """Run a short BEGIN IMMEDIATE transaction (Doc D §5.1 claim pattern)."""
        conn = self.connection
        conn.execute("BEGIN IMMEDIATE;")
        try:
            yield conn
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    def execute(self, sql: str, params: tuple | dict = ()) -> sqlite3.Cursor:
        return self.connection.execute(sql, params)

    def executemany(self, sql: str, params_seq: Iterator[tuple] | list[tuple]) -> sqlite3.Cursor:
        return self.connection.executemany(sql, params_seq)

    def close(self) -> None:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None


def init_database(settings: Settings | None = None) -> Database:
    """Create (or return) the process-wide Database singleton."""
    global _database
    settings = settings or get_settings()
    db_path = settings.data_dir / "db" / "pipeline.sqlite"
    with _db_lock:
        if _database is None or _database.db_path != db_path:
            _database = Database(db_path)
        return _database


def get_database() -> Database:
    """Return the initialized Database; raises if not yet bootstrapped."""
    if _database is None:
        return init_database()
    return _database


def reset_database_singleton() -> None:
    """Test helper: drop the process-wide singleton."""
    global _database
    with _db_lock:
        if _database is not None:
            _database.close()
        _database = None
