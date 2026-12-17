"""Safe operator-controlled SQLite backup support."""

from __future__ import annotations

import sqlite3
from pathlib import Path


def backup_sqlite_database(source: str | Path, destination: str | Path) -> None:
    """Create a consistent SQLite backup without modifying the source database."""
    source_path = Path(source).resolve()
    destination_path = Path(destination).resolve()
    if source_path == destination_path:
        raise ValueError("backup destination must differ from the source database")
    if not source_path.is_file() or source_path.is_symlink():
        raise ValueError("source database is unavailable")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(source_path) as source_connection, sqlite3.connect(destination_path) as destination_connection:
        source_connection.backup(destination_connection)
