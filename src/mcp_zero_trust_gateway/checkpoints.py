"""Atomic single-use HITL checkpoint store and pause/resume run snapshot persistence.

Enforces high-entropy random chk_* IDs, tenant isolation, TTL expiry, canonical
args_sha256 tamper locking, and BEGIN IMMEDIATE atomic state transitions to prevent
concurrent approval/execution race conditions.
"""

from __future__ import annotations

import hmac
import json
import secrets
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from mcp_zero_trust_gateway.audit_logger import sanitize_payload
from mcp_zero_trust_gateway.contracts import (
    HITLCheckpointRecord,
    RunCheckpoint,
    compute_canonical_args_hash,
    utc_now,
)


class CheckpointError(Exception):
    """Base error for HITL checkpoint lifecycle violations."""


class CheckpointNotFoundError(CheckpointError):
    """Raised when a checkpoint_id does not exist."""


class CheckpointTenantMismatchError(CheckpointError):
    """Raised when a caller accesses a checkpoint belonging to another tenant."""


class CheckpointConflictError(CheckpointError):
    """Raised on duplicate resolution, replay after consumption, or race conflict."""


class CheckpointExpiredError(CheckpointError):
    """Raised when attempting to resolve or execute an expired checkpoint."""


class CheckpointTamperError(CheckpointError):
    """Raised when resumed tool arguments do not match the locked args_sha256."""


class HITLCheckpointStore:
    """SQLite-backed single-use HITL staging queue with atomic state transitions."""

    def __init__(self, db_path: str | Path, *, default_ttl_seconds: int = 900) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._default_ttl_seconds = default_ttl_seconds
        self._initialize_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _initialize_schema(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hitl_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    requester_sub TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    args_sha256 TEXT NOT NULL,
                    sanitized_args_json TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    expires_at_utc TEXT NOT NULL,
                    reviewer_sub TEXT,
                    reviewed_at_utc TEXT,
                    review_note TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_hitl_tenant_status
                ON hitl_checkpoints (tenant_id, status);
                """
            )
            conn.commit()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> HITLCheckpointRecord:
        return HITLCheckpointRecord.model_validate(
            {
                "checkpoint_id": str(row["checkpoint_id"]),
                "run_id": str(row["run_id"]),
                "tenant_id": str(row["tenant_id"]),
                "requester_sub": str(row["requester_sub"]),
                "agent_id": str(row["agent_id"]),
                "tool_name": str(row["tool_name"]),
                "server_id": str(row["server_id"]),
                "args_sha256": str(row["args_sha256"]),
                "sanitized_args": json.loads(str(row["sanitized_args_json"])),
                "rationale": str(row["rationale"]),
                "status": str(row["status"]),
                "created_at_utc": str(row["created_at_utc"]),
                "expires_at_utc": str(row["expires_at_utc"]),
                "reviewer_sub": (
                    str(row["reviewer_sub"]) if row["reviewer_sub"] is not None else None
                ),
                "reviewed_at_utc": (
                    str(row["reviewed_at_utc"]) if row["reviewed_at_utc"] is not None else None
                ),
                "review_note": (
                    str(row["review_note"]) if row["review_note"] is not None else None
                ),
            }
        )

    def stage(
        self,
        *,
        run_id: str,
        tenant_id: str,
        requester_sub: str,
        agent_id: str,
        tool_name: str,
        server_id: str,
        arguments: dict[str, Any],
        rationale: str,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> HITLCheckpointRecord:
        """Persist a new high-entropy, argument-locked, TTL-bounded checkpoint."""
        current_time = now if now is not None else utc_now()
        ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl_seconds
        checkpoint_id = f"chk_{secrets.token_hex(12)}"
        args_sha256 = compute_canonical_args_hash(arguments)
        sanitized_args = sanitize_payload(arguments)
        sanitized_args_json = json.dumps(
            sanitized_args,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        created_at_utc = current_time.astimezone(UTC).isoformat()
        expires_at_utc = (current_time.astimezone(UTC) + timedelta(seconds=ttl)).isoformat()

        record = HITLCheckpointRecord(
            checkpoint_id=checkpoint_id,
            run_id=run_id,
            tenant_id=tenant_id,
            requester_sub=requester_sub,
            agent_id=agent_id,
            tool_name=tool_name,
            server_id=server_id,
            args_sha256=args_sha256,
            sanitized_args=sanitized_args if isinstance(sanitized_args, dict) else {},
            rationale=rationale,
            status="pending",
            created_at_utc=created_at_utc,
            expires_at_utc=expires_at_utc,
        )

        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO hitl_checkpoints (
                        checkpoint_id, run_id, tenant_id, requester_sub, agent_id,
                        tool_name, server_id, args_sha256, sanitized_args_json,
                        rationale, status, created_at_utc, expires_at_utc
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        record.checkpoint_id,
                        record.run_id,
                        record.tenant_id,
                        record.requester_sub,
                        record.agent_id,
                        record.tool_name,
                        record.server_id,
                        record.args_sha256,
                        sanitized_args_json,
                        record.rationale,
                        record.status,
                        record.created_at_utc,
                        record.expires_at_utc,
                    ),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        return record

    def get(
        self,
        checkpoint_id: str,
        *,
        tenant_id: str | None = None,
    ) -> HITLCheckpointRecord:
        """Fetch a checkpoint by ID with optional strict tenant verification."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?;",
                (checkpoint_id,),
            ).fetchone()
        if row is None:
            raise CheckpointNotFoundError(f"Checkpoint '{checkpoint_id}' not found.")
        record = self._row_to_record(row)
        if tenant_id is not None and record.tenant_id != tenant_id:
            raise CheckpointTenantMismatchError(
                f"Cross-tenant access denied for checkpoint '{checkpoint_id}'."
            )
        return record

    def expire_stale(self, *, now: datetime | None = None) -> int:
        """Transition all past-TTL pending checkpoints to expired."""
        current_iso = (now if now is not None else utc_now()).astimezone(UTC).isoformat()
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cursor = conn.execute(
                    """
                    UPDATE hitl_checkpoints
                    SET status = 'expired'
                    WHERE status = 'pending' AND expires_at_utc <= ?;
                    """,
                    (current_iso,),
                )
                conn.commit()
                return int(cursor.rowcount)
            except Exception:
                conn.rollback()
                raise

    def list_pending(
        self,
        *,
        tenant_id: str,
        now: datetime | None = None,
    ) -> list[HITLCheckpointRecord]:
        """Auto-expire stale items and list active pending checkpoints for one tenant."""
        self.expire_stale(now=now)
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT * FROM hitl_checkpoints
                WHERE tenant_id = ? AND status = 'pending'
                ORDER BY created_at_utc ASC;
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def resolve(
        self,
        checkpoint_id: str,
        *,
        tenant_id: str,
        reviewer_sub: str,
        approve: bool,
        review_note: str = "",
        now: datetime | None = None,
    ) -> HITLCheckpointRecord:
        """Atomically approve or reject a pending checkpoint with tenant and TTL guards."""
        current_time = (now if now is not None else utc_now()).astimezone(UTC)
        current_iso = current_time.isoformat()
        target_status = "approved" if approve else "rejected"
        clean_note = str(sanitize_payload(review_note)) if review_note else None

        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?;",
                    (checkpoint_id,),
                ).fetchone()
                if row is None:
                    raise CheckpointNotFoundError(f"Checkpoint '{checkpoint_id}' not found.")

                record = self._row_to_record(row)
                if record.tenant_id != tenant_id:
                    raise CheckpointTenantMismatchError(
                        f"Cross-tenant resolution denied for checkpoint '{checkpoint_id}'."
                    )
                if record.status != "pending":
                    raise CheckpointConflictError(
                        f"Checkpoint '{checkpoint_id}' cannot transition from '{record.status}'."
                    )

                expires_at = datetime.fromisoformat(record.expires_at_utc).astimezone(UTC)
                if expires_at <= current_time:
                    conn.execute(
                        """
                        UPDATE hitl_checkpoints
                        SET status = 'expired'
                        WHERE checkpoint_id = ? AND status = 'pending';
                        """,
                        (checkpoint_id,),
                    )
                    conn.commit()
                    raise CheckpointExpiredError(
                        f"Checkpoint '{checkpoint_id}' expired at {record.expires_at_utc}."
                    )

                cursor = conn.execute(
                    """
                    UPDATE hitl_checkpoints
                    SET status = ?, reviewer_sub = ?, reviewed_at_utc = ?, review_note = ?
                    WHERE checkpoint_id = ? AND status = 'pending';
                    """,
                    (target_status, reviewer_sub, current_iso, clean_note, checkpoint_id),
                )
                if cursor.rowcount != 1:
                    raise CheckpointConflictError(
                        f"Concurrent state change detected for checkpoint '{checkpoint_id}'."
                    )
                updated_row = conn.execute(
                    "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?;",
                    (checkpoint_id,),
                ).fetchone()
                conn.commit()
                if updated_row is None:
                    raise RuntimeError(f"Checkpoint '{checkpoint_id}' disappeared after update.")
                return self._row_to_record(updated_row)
            except CheckpointExpiredError:
                raise
            except Exception:
                conn.rollback()
                raise

    def consume_for_execution(
        self,
        checkpoint_id: str,
        *,
        tenant_id: str,
        arguments: dict[str, Any],
        now: datetime | None = None,
    ) -> HITLCheckpointRecord:
        """Atomically verify args_sha256 and transition APPROVED -> CONSUMED (single-use)."""
        current_time = (now if now is not None else utc_now()).astimezone(UTC)
        actual_hash = compute_canonical_args_hash(arguments)

        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?;",
                    (checkpoint_id,),
                ).fetchone()
                if row is None:
                    raise CheckpointNotFoundError(f"Checkpoint '{checkpoint_id}' not found.")

                record = self._row_to_record(row)
                if record.tenant_id != tenant_id:
                    raise CheckpointTenantMismatchError(
                        f"Cross-tenant execution denied for checkpoint '{checkpoint_id}'."
                    )
                if record.status != "approved":
                    raise CheckpointConflictError(
                        f"Checkpoint '{checkpoint_id}' is '{record.status}', expected 'approved'."
                    )

                expires_at = datetime.fromisoformat(record.expires_at_utc).astimezone(UTC)
                if expires_at <= current_time:
                    conn.execute(
                        """
                        UPDATE hitl_checkpoints
                        SET status = 'expired'
                        WHERE checkpoint_id = ? AND status = 'approved';
                        """,
                        (checkpoint_id,),
                    )
                    conn.commit()
                    raise CheckpointExpiredError(
                        f"Approved checkpoint '{checkpoint_id}' expired before execution."
                    )

                if not hmac.compare_digest(actual_hash, record.args_sha256):
                    raise CheckpointTamperError(
                        f"PAYLOAD_HASH_MISMATCH for checkpoint '{checkpoint_id}': "
                        "resumed arguments differ from approved payload."
                    )

                cursor = conn.execute(
                    """
                    UPDATE hitl_checkpoints
                    SET status = 'consumed'
                    WHERE checkpoint_id = ? AND status = 'approved';
                    """,
                    (checkpoint_id,),
                )
                if cursor.rowcount != 1:
                    raise CheckpointConflictError(
                        f"Checkpoint '{checkpoint_id}' was already consumed concurrently."
                    )
                consumed_row = conn.execute(
                    "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?;",
                    (checkpoint_id,),
                ).fetchone()
                conn.commit()
                if consumed_row is None:
                    raise RuntimeError(f"Checkpoint '{checkpoint_id}' disappeared after consume.")
                return self._row_to_record(consumed_row)
            except CheckpointExpiredError:
                raise
            except Exception:
                conn.rollback()
                raise


class RunCheckpointStore:
    """SQLite store for redacted pause/resume workflow snapshots."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _initialize_schema(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS run_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    requester_id TEXT NOT NULL,
                    step_index INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    staging_id TEXT,
                    state_json TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );
                """
            )
            conn.commit()

    def save(self, checkpoint: RunCheckpoint) -> RunCheckpoint:
        """Persist a redacted run snapshot."""
        sanitized_state = sanitize_payload(checkpoint.state)
        state_json = json.dumps(
            sanitized_state,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO run_checkpoints (
                    checkpoint_id, run_id, agent_id, requester_id, step_index,
                    status, staging_id, state_json, updated_at_utc
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    checkpoint.checkpoint_id,
                    checkpoint.run_id,
                    checkpoint.agent_id,
                    checkpoint.requester_id,
                    checkpoint.step_index,
                    checkpoint.status,
                    checkpoint.staging_id,
                    state_json,
                    checkpoint.updated_at_utc,
                ),
            )
            conn.commit()
        return checkpoint.model_copy(
            update={"state": sanitized_state if isinstance(sanitized_state, dict) else {}}
        )

    def get_latest(self, run_id: str) -> RunCheckpoint | None:
        """Load the most recent snapshot for a given run_id."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT * FROM run_checkpoints
                WHERE run_id = ?
                ORDER BY step_index DESC, updated_at_utc DESC
                LIMIT 1;
                """,
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        return RunCheckpoint.model_validate(
            {
                "checkpoint_id": str(row["checkpoint_id"]),
                "run_id": str(row["run_id"]),
                "agent_id": str(row["agent_id"]),
                "requester_id": str(row["requester_id"]),
                "step_index": int(row["step_index"]),
                "status": str(row["status"]),
                "staging_id": (
                    str(row["staging_id"]) if row["staging_id"] is not None else None
                ),
                "state": json.loads(str(row["state_json"])),
                "updated_at_utc": str(row["updated_at_utc"]),
            }
        )
