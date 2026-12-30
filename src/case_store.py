"""Small local SQLite case store. It never sends case data to a service."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("""
        CREATE TABLE IF NOT EXISTS cases (
            case_id INTEGER PRIMARY KEY AUTOINCREMENT,
            capture_sha256 TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'New',
            notes TEXT NOT NULL DEFAULT '',
            finding_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(capture_sha256, finding_id)
        )
    """)
    connection.commit()
    return connection


@contextmanager
def _session(db_path: str | Path):
    connection = _connect(db_path)
    try:
        yield connection
    finally:
        connection.close()


def get_case(db_path: str | Path, capture_sha256: str, finding_id: str) -> dict[str, Any] | None:
    with _session(db_path) as connection:
        row = connection.execute(
            "SELECT * FROM cases WHERE capture_sha256=? AND finding_id=?",
            (capture_sha256, finding_id),
        ).fetchone()
    return dict(row) if row else None


def save_case(
    db_path: str | Path,
    capture_sha256: str,
    finding: dict[str, Any],
    status: str,
    notes: str,
) -> dict[str, Any]:
    if status not in {"New", "Investigating", "Escalated", "Closed"}:
        raise ValueError("Unsupported case status.")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _session(db_path) as connection:
        connection.execute("""
            INSERT INTO cases
              (capture_sha256, finding_id, title, category, severity, status, notes,
               finding_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(capture_sha256, finding_id) DO UPDATE SET
              title=excluded.title,
              category=excluded.category,
              severity=excluded.severity,
              status=excluded.status,
              notes=excluded.notes,
              finding_json=excluded.finding_json,
              updated_at=excluded.updated_at
        """, (capture_sha256, finding["finding_id"], finding["title"], finding["category"],
              finding["severity"], status, notes, json.dumps(finding), now, now))
        connection.commit()
    saved = get_case(db_path, capture_sha256, finding["finding_id"])
    assert saved is not None
    return saved


def list_cases(db_path: str | Path, capture_sha256: str | None = None) -> list[dict[str, Any]]:
    with _session(db_path) as connection:
        if capture_sha256:
            rows = connection.execute(
                "SELECT * FROM cases WHERE capture_sha256=? ORDER BY updated_at DESC",
                (capture_sha256,),
            ).fetchall()
        else:
            rows = connection.execute("SELECT * FROM cases ORDER BY updated_at DESC").fetchall()
    return [dict(row) for row in rows]
