"""Tamper-evident append-only audit logger with SHA-256 / keyed HMAC-SHA256 chaining.

Enforces recursive secret/PII redaction before persistence, SQLite BEFORE UPDATE /
BEFORE DELETE abort triggers, atomic BEGIN IMMEDIATE sequence chaining, and
cryptographic root anchor verification for /audit/anchor.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Any, Literal

from pydantic import SecretStr

from mcp_zero_trust_gateway.contracts import MCPAuditAnchor, utc_now_iso

GENESIS_HASH = "0" * 64
REDACTED_VALUE = "[REDACTED]"
MAX_SANITIZE_DEPTH = 12

SENSITIVE_FIELD_MARKERS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passcode",
        "secret",
        "api_key",
        "apikey",
        "token",
        "authorization",
        "cookie",
        "bearer",
        "private_key",
        "client_secret",
        "hmac_key",
    }
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"Bearer\s+[A-Za-z0-9._~+/-]{12,}=*", re.IGNORECASE),
        "Bearer [REDACTED_SECRET]",
    ),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "[REDACTED_JWT]",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_SECRET]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_SECRET]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"), "[REDACTED_SECRET]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_SECRET]"),
    (
        re.compile(
            r"(?i)\b(?:api[_-]?key|client[_-]?secret|hmac[_-]?key|password|passcode)\s*[:=]\s*[^\s,;\"']+"
        ),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
)


def redact_text(text: str) -> str:
    """Scrub inline bearer tokens, JWTs, API keys, and emails from free text."""
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def sanitize_payload(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys, SecretStr values, and inline tokens."""
    if _depth >= MAX_SANITIZE_DEPTH:
        return "[TRUNCATED_DEPTH]"
    if isinstance(value, SecretStr):
        return REDACTED_VALUE
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for raw_key, raw_val in value.items():
            key = str(raw_key)
            lowered = key.lower()
            if any(marker in lowered for marker in SENSITIVE_FIELD_MARKERS):
                sanitized[key] = REDACTED_VALUE
            else:
                sanitized[key] = sanitize_payload(raw_val, _depth=_depth + 1)
        return sanitized
    if isinstance(value, (list, tuple, set, frozenset)):
        return [sanitize_payload(item, _depth=_depth + 1) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value))


def install_append_only_triggers(conn: sqlite3.Connection) -> None:
    """Install SQLite BEFORE UPDATE and BEFORE DELETE triggers to enforce immutability."""
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
        BEFORE UPDATE ON audit_log
        BEGIN
            SELECT RAISE(ABORT, 'audit_log is append-only: updates are forbidden');
        END;
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
        BEFORE DELETE ON audit_log
        BEGIN
            SELECT RAISE(ABORT, 'audit_log is append-only: deletes are forbidden');
        END;
        """
    )


class HashChainedAuditLogger:
    """Append-only SQLite audit log supporting SHA-256 and keyed HMAC-SHA256 anchoring."""

    def __init__(
        self,
        db_path: str | Path,
        hmac_key: str | SecretStr | None = None,
    ) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        raw_key = hmac_key.get_secret_value() if isinstance(hmac_key, SecretStr) else hmac_key
        stripped_key = raw_key.strip() if isinstance(raw_key, str) else ""
        self._hmac_key_bytes: bytes | None = (
            stripped_key.encode("utf-8") if stripped_key else None
        )
        self.hash_algorithm: Literal["SHA-256", "HMAC-SHA256"] = (
            "HMAC-SHA256" if self._hmac_key_bytes is not None else "SHA-256"
        )
        self._initialize_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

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
                CREATE TABLE IF NOT EXISTS audit_log (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    actor_sub TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    tool_name TEXT,
                    decision TEXT,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )
            install_append_only_triggers(conn)
            conn.commit()

    def _compute_entry_hash(
        self,
        *,
        timestamp_utc: str,
        run_id: str,
        tenant_id: str,
        agent_id: str,
        actor_sub: str,
        event_type: str,
        tool_name: str | None,
        decision: str | None,
        payload_json: str,
        prev_hash: str,
    ) -> str:
        canonical = json.dumps(
            {
                "timestamp_utc": timestamp_utc,
                "run_id": run_id,
                "tenant_id": tenant_id,
                "agent_id": agent_id,
                "actor_sub": actor_sub,
                "event_type": event_type,
                "tool_name": tool_name,
                "decision": decision,
                "payload_json": payload_json,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        if self._hmac_key_bytes is not None:
            return hmac.new(self._hmac_key_bytes, canonical, hashlib.sha256).hexdigest()
        return hashlib.sha256(canonical).hexdigest()

    def append(
        self,
        *,
        run_id: str,
        tenant_id: str,
        agent_id: str,
        actor_sub: str,
        event_type: str,
        payload: dict[str, Any],
        tool_name: str | None = None,
        decision: str | None = None,
    ) -> tuple[int, str]:
        """Sanitize, chain, and atomically persist an audit entry."""
        timestamp_utc = utc_now_iso()
        sanitized_payload = sanitize_payload(payload)
        payload_json = json.dumps(
            sanitized_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )

        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                last_row = conn.execute(
                    "SELECT entry_hash FROM audit_log ORDER BY seq_id DESC LIMIT 1;"
                ).fetchone()
                prev_hash = str(last_row["entry_hash"]) if last_row is not None else GENESIS_HASH
                entry_hash = self._compute_entry_hash(
                    timestamp_utc=timestamp_utc,
                    run_id=run_id,
                    tenant_id=tenant_id,
                    agent_id=agent_id,
                    actor_sub=actor_sub,
                    event_type=event_type,
                    tool_name=tool_name,
                    decision=decision,
                    payload_json=payload_json,
                    prev_hash=prev_hash,
                )
                cursor = conn.execute(
                    """
                    INSERT INTO audit_log (
                        timestamp_utc, run_id, tenant_id, agent_id, actor_sub,
                        event_type, tool_name, decision, payload_json, prev_hash, entry_hash
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        timestamp_utc,
                        run_id,
                        tenant_id,
                        agent_id,
                        actor_sub,
                        event_type,
                        tool_name,
                        decision,
                        payload_json,
                        prev_hash,
                        entry_hash,
                    ),
                )
                conn.commit()
                seq_id = cursor.lastrowid
                if seq_id is None:
                    raise RuntimeError("Failed to obtain seq_id after audit_log insert.")
                return int(seq_id), entry_hash
            except Exception:
                conn.rollback()
                raise

    def verify_chain(self) -> tuple[bool, int, str]:
        """Recompute and verify every link from GENESIS_HASH using constant-time comparison."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT seq_id, timestamp_utc, run_id, tenant_id, agent_id, actor_sub,
                       event_type, tool_name, decision, payload_json, prev_hash, entry_hash
                FROM audit_log
                ORDER BY seq_id ASC;
                """
            ).fetchall()

        expected_prev = GENESIS_HASH
        for row in rows:
            seq_id = int(row["seq_id"])
            stored_prev = str(row["prev_hash"])
            if not hmac.compare_digest(stored_prev, expected_prev):
                return False, len(rows), f"Broken prev_hash link at seq_id={seq_id}."

            recomputed = self._compute_entry_hash(
                timestamp_utc=str(row["timestamp_utc"]),
                run_id=str(row["run_id"]),
                tenant_id=str(row["tenant_id"]),
                agent_id=str(row["agent_id"]),
                actor_sub=str(row["actor_sub"]),
                event_type=str(row["event_type"]),
                tool_name=str(row["tool_name"]) if row["tool_name"] is not None else None,
                decision=str(row["decision"]) if row["decision"] is not None else None,
                payload_json=str(row["payload_json"]),
                prev_hash=stored_prev,
            )
            stored_hash = str(row["entry_hash"])
            if not hmac.compare_digest(stored_hash, recomputed):
                return False, len(rows), f"Entry hash mismatch at seq_id={seq_id}."
            expected_prev = stored_hash

        return True, len(rows), f"Verified {len(rows)} audit entries ({self.hash_algorithm})."

    def get_anchor(self) -> MCPAuditAnchor:
        """Return a verified cryptographic root anchor for /audit/anchor."""
        chain_valid, count, message = self.verify_chain()
        with closing(self._connect()) as conn:
            last_row = conn.execute(
                """
                SELECT seq_id, entry_hash, timestamp_utc
                FROM audit_log
                ORDER BY seq_id DESC
                LIMIT 1;
                """
            ).fetchone()

        if last_row is None:
            return MCPAuditAnchor(
                chain_valid=chain_valid,
                hash_algorithm=self.hash_algorithm,
                latest_seq_id=0,
                root_hash=GENESIS_HASH,
                latest_event_timestamp=None,
                message=f"{message} (empty chain)",
            )

        return MCPAuditAnchor(
            chain_valid=chain_valid,
            hash_algorithm=self.hash_algorithm,
            latest_seq_id=int(last_row["seq_id"]),
            root_hash=str(last_row["entry_hash"]),
            latest_event_timestamp=str(last_row["timestamp_utc"]),
            message=message if count >= 0 else "Invalid chain.",
        )

    def list_events(
        self,
        *,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Return recent sanitized audit entries, optionally scoped by tenant_id."""
        with closing(self._connect()) as conn:
            if tenant_id is not None:
                rows = conn.execute(
                    """
                    SELECT seq_id, timestamp_utc, run_id, tenant_id, agent_id, actor_sub,
                           event_type, tool_name, decision, payload_json, prev_hash, entry_hash
                    FROM audit_log
                    WHERE tenant_id = ?
                    ORDER BY seq_id DESC
                    LIMIT ?;
                    """,
                    (tenant_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT seq_id, timestamp_utc, run_id, tenant_id, agent_id, actor_sub,
                           event_type, tool_name, decision, payload_json, prev_hash, entry_hash
                    FROM audit_log
                    ORDER BY seq_id DESC
                    LIMIT ?;
                    """,
                    (limit,),
                ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "seq_id": int(row["seq_id"]),
                    "timestamp_utc": str(row["timestamp_utc"]),
                    "run_id": str(row["run_id"]),
                    "tenant_id": str(row["tenant_id"]),
                    "agent_id": str(row["agent_id"]),
                    "actor_sub": str(row["actor_sub"]),
                    "event_type": str(row["event_type"]),
                    "tool_name": row["tool_name"],
                    "decision": row["decision"],
                    "payload": json.loads(str(row["payload_json"])),
                    "prev_hash": str(row["prev_hash"]),
                    "entry_hash": str(row["entry_hash"]),
                }
            )
        return results
