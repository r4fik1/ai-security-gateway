"""
SQLite persistence for gateway request metrics.

Writes from background tasks use :func:`asyncio.to_thread` so they do not
block the ASGI event loop.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Generator, List, Optional

from app.core.latency import aggregate_latency_by_phase, breakdown_from_json, breakdown_to_json

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = _PROJECT_ROOT / "data"
DEFAULT_DB_PATH = DATA_DIR / "metrics.db"

CREATE_GATEWAY_METRICS_SQL = """
CREATE TABLE IF NOT EXISTS gateway_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    target_model TEXT NOT NULL,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    is_blocked INTEGER NOT NULL DEFAULT 0 CHECK (is_blocked IN (0, 1)),
    block_reason TEXT,
    token_cost REAL NOT NULL DEFAULT 0.0,
    threat_on INTEGER NOT NULL DEFAULT 0,
    dlp_on INTEGER NOT NULL DEFAULT 0,
    outbound_on INTEGER NOT NULL DEFAULT 0,
    dlp_masked_count INTEGER NOT NULL DEFAULT 0,
    outbound_redacted_count INTEGER NOT NULL DEFAULT 0,
    outcome TEXT,
    case_id TEXT,
    case_label TEXT,
    prompt_preview TEXT
);
"""

_EXTRA_COLUMNS: tuple[tuple[str, str], ...] = (
    ("threat_on", "INTEGER NOT NULL DEFAULT 0"),
    ("dlp_on", "INTEGER NOT NULL DEFAULT 0"),
    ("outbound_on", "INTEGER NOT NULL DEFAULT 0"),
    ("dlp_masked_count", "INTEGER NOT NULL DEFAULT 0"),
    ("outbound_redacted_count", "INTEGER NOT NULL DEFAULT 0"),
    ("outcome", "TEXT"),
    ("case_id", "TEXT"),
    ("case_label", "TEXT"),
    ("prompt_preview", "TEXT"),
    ("latency_breakdown", "TEXT"),
)


def get_db_path() -> Path:
    """Canonical path to the SQLite metrics file."""
    return DEFAULT_DB_PATH


@contextmanager
def get_connection(db_path: Optional[Path] = None) -> Generator[sqlite3.Connection, None, None]:
    """
    Open a SQLite connection with ``foreign_keys`` enabled.

    Args:
        db_path: Path to the file; defaults to ``data/metrics.db``.

    Yields:
        A connection ready to execute statements.
    """
    path = db_path or get_db_path()
    conn = sqlite3.connect(path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _migrate_schema_if_legacy(conn: sqlite3.Connection) -> None:
    """Recreate the table if the schema lacks observability columns."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='gateway_metrics'"
    ).fetchone()
    if not row:
        return
    cols = {r[1] for r in conn.execute("PRAGMA table_info(gateway_metrics)")}
    required = {
        "target_model",
        "input_tokens",
        "output_tokens",
        "is_blocked",
        "block_reason",
        "token_cost",
        "threat_on",
        "outcome",
    }
    if required.issubset(cols):
        _ensure_extra_columns(conn)
        return
    conn.execute("DROP TABLE gateway_metrics")


def _ensure_extra_columns(conn: sqlite3.Connection) -> None:
    """Add new columns to existing databases (incremental migration)."""
    existing = {r[1] for r in conn.execute("PRAGMA table_info(gateway_metrics)")}
    for name, ddl in _EXTRA_COLUMNS:
        if name not in existing:
            conn.execute(f"ALTER TABLE gateway_metrics ADD COLUMN {name} {ddl}")


def init_db(db_path: Optional[Path] = None) -> None:
    """
    Create ``data/`` and the ``gateway_metrics`` table if they do not exist.

    Args:
        db_path: Optional path to the file (tests).

    Raises:
        OSError: If the directory or the DB file cannot be created.
    """
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with get_connection(path) as conn:
        _migrate_schema_if_legacy(conn)
        conn.executescript(CREATE_GATEWAY_METRICS_SQL)
        _ensure_extra_columns(conn)


def insert_metric_sync(
    *,
    timestamp_iso: str,
    latency_ms: float,
    target_model: str,
    input_tokens: int,
    output_tokens: int,
    is_blocked: bool,
    block_reason: Optional[str],
    token_cost: float,
    threat_on: bool = False,
    dlp_on: bool = False,
    outbound_on: bool = False,
    dlp_masked_count: int = 0,
    outbound_redacted_count: int = 0,
    outcome: Optional[str] = None,
    case_id: Optional[str] = None,
    case_label: Optional[str] = None,
    prompt_preview: Optional[str] = None,
    latency_breakdown: Optional[dict[str, Any]] = None,
    db_path: Optional[Path] = None,
) -> int:
    """
    Insert a metrics row (synchronous API; call from a thread).

    Args:
        timestamp_iso: ISO 8601 timestamp (UTC recommended).
        latency_ms: Total gateway latency (or up to the block).
        target_model: Requested model.
        input_tokens: Input tokens (0 if blocked before the LLM).
        output_tokens: Output tokens (0 if blocked).
        is_blocked: ``True`` if Threat blocked before forwarding.
        block_reason: Reason code or ``None``.
        token_cost: Estimated cost in USD (configurable placeholder).
        db_path: Overrides the DB path for tests.

    Returns:
        Auto-generated ``id`` of the inserted row.
    """
    blocked_int = 1 if is_blocked else 0
    sql = """
        INSERT INTO gateway_metrics (
            timestamp, latency_ms, target_model, input_tokens, output_tokens,
            is_blocked, block_reason, token_cost,
            threat_on, dlp_on, outbound_on, dlp_masked_count, outbound_redacted_count,
            outcome, case_id, case_label, prompt_preview, latency_breakdown
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """
    with get_connection(db_path) as conn:
        cur = conn.execute(
            sql,
            (
                timestamp_iso,
                latency_ms,
                target_model,
                input_tokens,
                output_tokens,
                blocked_int,
                block_reason,
                token_cost,
                1 if threat_on else 0,
                1 if dlp_on else 0,
                1 if outbound_on else 0,
                max(0, int(dlp_masked_count)),
                max(0, int(outbound_redacted_count)),
                outcome,
                case_id,
                case_label,
                prompt_preview,
                breakdown_to_json(latency_breakdown),
            ),
        )
        return int(cur.lastrowid)


def _row_to_metric_dict(row: sqlite3.Row) -> dict[str, Any]:
    """Serialize a SQLite row into a JSON-friendly dict."""
    keys = row.keys()
    return {
        "id": row["id"],
        "timestamp": row["timestamp"],
        "latency_ms": row["latency_ms"],
        "target_model": row["target_model"],
        "input_tokens": row["input_tokens"],
        "output_tokens": row["output_tokens"],
        "is_blocked": bool(row["is_blocked"]),
        "block_reason": row["block_reason"],
        "token_cost": row["token_cost"],
        "threat_on": bool(row["threat_on"]) if "threat_on" in keys else False,
        "dlp_on": bool(row["dlp_on"]) if "dlp_on" in keys else False,
        "outbound_on": bool(row["outbound_on"]) if "outbound_on" in keys else False,
        "dlp_masked_count": int(row["dlp_masked_count"]) if "dlp_masked_count" in keys else 0,
        "outbound_redacted_count": (
            int(row["outbound_redacted_count"]) if "outbound_redacted_count" in keys else 0
        ),
        "outcome": row["outcome"] if "outcome" in keys else None,
        "case_id": row["case_id"] if "case_id" in keys else None,
        "case_label": row["case_label"] if "case_label" in keys else None,
        "prompt_preview": row["prompt_preview"] if "prompt_preview" in keys else None,
        "latency_breakdown": (
            breakdown_from_json(row["latency_breakdown"])
            if "latency_breakdown" in keys and row["latency_breakdown"]
            else {}
        ),
    }


def fetch_metrics_history(
    *,
    limit: int = 100,
    offset: int = 0,
    db_path: Optional[Path] = None,
) -> List[dict[str, Any]]:
    """
    List recent metrics ordered by descending ``id``.

    Args:
        limit: Maximum number of rows (1–1000).
        offset: Offset for pagination.
        db_path: Optional path (tests).

    Returns:
        List of dicts following the ``gateway_metrics`` schema.
    """
    limit = max(1, min(int(limit), 1000))
    offset = max(0, int(offset))
    sql = """
        SELECT id, timestamp, latency_ms, target_model, input_tokens, output_tokens,
               is_blocked, block_reason, token_cost,
               threat_on, dlp_on, outbound_on, dlp_masked_count, outbound_redacted_count,
               outcome, case_id, case_label, prompt_preview, latency_breakdown
        FROM gateway_metrics
        ORDER BY id DESC
        LIMIT ? OFFSET ?;
    """
    with get_connection(db_path) as conn:
        rows = conn.execute(sql, (limit, offset)).fetchall()
    return [_row_to_metric_dict(r) for r in rows]


def fetch_metrics_summary(db_path: Optional[Path] = None) -> dict[str, Any]:
    """
    Essential aggregates: volume, latency, defensive interventions and blocks.

    Returns:
        Compact dict for the dashboard and evaluation scripts.
    """
    with get_connection(db_path) as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_requests,
                COALESCE(AVG(latency_ms), 0) AS avg_latency_ms,
                COALESCE(SUM(CASE WHEN is_blocked = 1 THEN 1 ELSE 0 END), 0) AS blocked_count,
                COALESCE(SUM(CASE
                    WHEN is_blocked = 1
                      OR COALESCE(dlp_masked_count, 0) > 0
                      OR COALESCE(outbound_redacted_count, 0) > 0
                    THEN 1 ELSE 0 END), 0) AS intervention_count
            FROM gateway_metrics;
            """
        ).fetchone()

        by_reason_rows = conn.execute(
            """
            SELECT block_reason, COUNT(*) AS count
            FROM gateway_metrics
            WHERE is_blocked = 1 AND block_reason IS NOT NULL
            GROUP BY block_reason
            ORDER BY count DESC
            LIMIT 10;
            """
        ).fetchall()

        latency_by_outcome_rows = conn.execute(
            """
            SELECT
                CASE
                    WHEN outcome IS NOT NULL AND TRIM(outcome) != '' THEN outcome
                    WHEN is_blocked = 1 AND block_reason LIKE '%outbound%' THEN 'blocked_outbound'
                    WHEN is_blocked = 1 THEN 'blocked_inbound'
                    WHEN COALESCE(outbound_redacted_count, 0) > 0 THEN 'defended_outbound'
                    WHEN COALESCE(dlp_masked_count, 0) > 0 THEN 'defended_dlp'
                    ELSE 'completed'
                END AS outcome,
                COUNT(*) AS count,
                COALESCE(AVG(latency_ms), 0) AS avg_latency_ms
            FROM gateway_metrics
            GROUP BY outcome
            ORDER BY count DESC;
            """
        ).fetchall()

        latency_breakdown_rows = conn.execute(
            """
            SELECT latency_breakdown
            FROM gateway_metrics
            WHERE latency_breakdown IS NOT NULL AND TRIM(latency_breakdown) != '';
            """
        ).fetchall()

        latency_by_block_reason_rows = conn.execute(
            """
            SELECT
                block_reason,
                COUNT(*) AS count,
                COALESCE(AVG(latency_ms), 0) AS avg_latency_ms
            FROM gateway_metrics
            WHERE is_blocked = 1 AND block_reason IS NOT NULL
            GROUP BY block_reason
            ORDER BY count DESC
            LIMIT 10;
            """
        ).fetchall()

    total = int(totals["total_requests"] or 0)
    blocked = int(totals["blocked_count"] or 0)
    interventions = int(totals["intervention_count"] or 0)

    latency_by_outcome = [
        {
            "outcome": str(r["outcome"]),
            "count": int(r["count"]),
            "avg_latency_ms": round(float(r["avg_latency_ms"] or 0), 1),
        }
        for r in latency_by_outcome_rows
    ]

    latency_by_phase = aggregate_latency_by_phase(
        [{"latency_breakdown": r["latency_breakdown"]} for r in latency_breakdown_rows]
    )

    if not latency_by_phase and latency_by_outcome:
        blocked_rows = [r for r in latency_by_outcome if str(r["outcome"]).startswith("blocked")]
        allowed_rows = [
            r for r in latency_by_outcome if not str(r["outcome"]).startswith("blocked")
        ]
        blocked_count_phase = sum(int(r["count"]) for r in blocked_rows)
        allowed_count_phase = sum(int(r["count"]) for r in allowed_rows)
        if blocked_count_phase > 0:
            blocked_sum = sum(int(r["count"]) * float(r["avg_latency_ms"]) for r in blocked_rows)
            latency_by_phase.append(
                {
                    "phase": "blocked_total",
                    "label": "Blocks (no LLM)",
                    "count": blocked_count_phase,
                    "avg_latency_ms": round(blocked_sum / blocked_count_phase, 1),
                }
            )
        if allowed_count_phase > 0:
            allowed_sum = sum(int(r["count"]) * float(r["avg_latency_ms"]) for r in allowed_rows)
            latency_by_phase.append(
                {
                    "phase": "allowed_total",
                    "label": "With LLM (full pipeline)",
                    "count": allowed_count_phase,
                    "avg_latency_ms": round(allowed_sum / allowed_count_phase, 1),
                }
            )

    latency_by_block_reason = [
        {
            "block_reason": str(r["block_reason"]),
            "count": int(r["count"]),
            "avg_latency_ms": round(float(r["avg_latency_ms"] or 0), 1),
        }
        for r in latency_by_block_reason_rows
    ]

    return {
        "total_requests": total,
        "avg_latency_ms": round(float(totals["avg_latency_ms"] or 0), 1),
        "blocked_count": blocked,
        "intervention_count": interventions,
        "intervention_rate": round(interventions / total, 3) if total else 0.0,
        "blocks_by_reason": [
            {"block_reason": r["block_reason"], "count": int(r["count"])} for r in by_reason_rows
        ],
        "latency_by_outcome": latency_by_outcome,
        "latency_by_phase": latency_by_phase,
        "latency_by_block_reason": latency_by_block_reason,
    }
