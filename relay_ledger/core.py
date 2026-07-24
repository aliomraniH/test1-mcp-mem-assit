"""Relay Ledger core.

Authenticated webhook-style event ingestion into an immutable, append-only
event log with deterministic materialized projections, backed by SQLite.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
from datetime import datetime, timezone

__all__ = [
    "Ledger",
    "LedgerError",
    "AuthenticationError",
    "ValidationError",
    "IdempotencyConflict",
    "MAX_SKEW_SECONDS",
    "canonical_json",
    "event_fingerprint",
    "project",
]

MAX_SKEW_SECONDS = 300

_TIMESTAMP_RE = re.compile(r"^-?[0-9]+$")
_SIGNATURE_RE = re.compile(r"^v1=([0-9a-fA-F]{64})$")
_EVENT_TYPES = frozenset({"upsert", "delete"})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('upsert', 'delete')),
    occurred_at TEXT NOT NULL,
    source_version INTEGER,
    body TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    ingested_at REAL NOT NULL,
    UNIQUE (tenant_id, source, event_id)
);

CREATE TABLE IF NOT EXISTS projections (
    tenant_id TEXT NOT NULL,
    source TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    data TEXT,
    occurred_at TEXT NOT NULL,
    event_id TEXT NOT NULL,
    source_version INTEGER,
    PRIMARY KEY (tenant_id, source, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_events_entity
    ON events (tenant_id, source, entity_id, seq);
"""


class LedgerError(Exception):
    """Base class for all Relay Ledger errors."""


class AuthenticationError(LedgerError):
    """The request could not be authenticated (headers, skew, signature)."""


class ValidationError(LedgerError):
    """The request body failed structural validation."""


class IdempotencyConflict(LedgerError):
    """An event identity was reused with different semantic content."""


def _reject_constant(_value):
    raise ValidationError("non-finite numbers are not allowed")


def canonical_json(obj) -> str:
    """Canonical form: sorted keys, no extra whitespace, Unicode preserved."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def event_fingerprint(body) -> str:
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _parse_occurred_at(value) -> datetime:
    if not isinstance(value, str):
        raise ValidationError("occurred_at must be an RFC3339 string")
    text = value
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValidationError(f"occurred_at is not RFC3339: {value!r}") from None
    if parsed.tzinfo is None:
        raise ValidationError("occurred_at must carry an explicit UTC offset")
    return parsed.astimezone(timezone.utc)


def _validate_event(body) -> dict:
    """Validate a parsed event body and return normalized fields."""
    if not isinstance(body, dict):
        raise ValidationError("event body must be a JSON object")
    event = {}
    for field in ("tenant_id", "source", "event_id", "entity_id"):
        value = body.get(field)
        if not isinstance(value, str) or not value:
            raise ValidationError(f"{field} must be a non-empty string")
        event[field] = value
    event_type = body.get("event_type")
    if event_type not in _EVENT_TYPES:
        raise ValidationError("event_type must be 'upsert' or 'delete'")
    event["event_type"] = event_type
    event["occurred_dt"] = _parse_occurred_at(body.get("occurred_at"))
    version = body.get("source_version")
    if version is not None and (
        isinstance(version, bool) or not isinstance(version, int) or version < 0
    ):
        raise ValidationError("source_version must be a non-negative integer when present")
    event["source_version"] = version
    data = body.get("data")
    if not isinstance(data, dict):
        raise ValidationError("data must be a JSON object")
    event["data"] = data
    return event


def project(current, event):
    """Fold one validated event into a projection state.

    ``current`` is the existing state dict (or None). Returns
    ``(state, applied)`` where ``applied`` says whether the event changed the
    projection. This single function is the only place projection decisions
    are made, for every code path that materializes state.
    """
    candidate = {
        "deleted": event["event_type"] == "delete",
        "data": None if event["event_type"] == "delete" else event["data"],
        "occurred_at": event["occurred_dt"].isoformat(),
        "event_id": event["event_id"],
        "source_version": event["source_version"],
    }
    if current is None:
        return candidate, True
    if current["deleted"] and event["event_type"] == "upsert":
        # Sticky tombstone: only an upsert whose non-null source_version is
        # strictly greater than the tombstone's non-null source_version may
        # resurrect the entity. This comparison replaces timestamp ordering
        # for resurrection; a tombstone without a version is permanent.
        tombstone_version = current["source_version"]
        upsert_version = event["source_version"]
        if (
            tombstone_version is not None
            and upsert_version is not None
            and upsert_version > tombstone_version
        ):
            return candidate, True
        return current, False
    incoming_key = (event["occurred_dt"], event["event_id"])
    stored_key = (datetime.fromisoformat(current["occurred_at"]), current["event_id"])
    if incoming_key > stored_key:
        return candidate, True
    return current, False


class Ledger:
    """Authenticated, idempotent event ledger over SQLite.

    ``secret_provider`` maps ``tenant_id`` to an HMAC secret (bytes or str);
    it may be a mapping or a callable returning ``None`` for unknown tenants.
    ``clock`` returns the current Unix time and exists for testability.
    """

    def __init__(
        self, db_path, secret_provider=None, *, clock=time.time, busy_timeout_ms=5000
    ):
        self._db_path = str(db_path)
        if callable(secret_provider):
            self._secret_provider = secret_provider
        elif secret_provider is None:
            self._secret_provider = lambda tenant_id: None
        else:
            self._secret_provider = dict(secret_provider).get
        self._clock = clock
        timeout_ms = max(0, int(busy_timeout_ms))
        self._con = sqlite3.connect(
            self._db_path, timeout=timeout_ms / 1000.0, isolation_level=None
        )
        self._con.row_factory = sqlite3.Row
        self._con.execute(f"PRAGMA busy_timeout = {timeout_ms}")
        # Best effort: some filesystems cannot host WAL; SQLite then keeps
        # the previous journal mode and concurrency relies on busy_timeout.
        self._con.execute("PRAGMA journal_mode = WAL").fetchone()

    def close(self):
        self._con.close()

    def initialize(self):
        """Create the schema. Safe to call repeatedly; preserves data."""
        self._con.executescript(_SCHEMA)

    # -- authentication -----------------------------------------------------

    def _secret_for(self, tenant_id) -> bytes:
        secret = self._secret_provider(tenant_id)
        if secret is None:
            raise AuthenticationError("unknown tenant")
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        return secret

    def ingest(self, raw_body, headers) -> dict:
        """Authenticate and ingest one event.

        Nothing is written to the database until the request is fully
        authenticated and validated. Returns a dict with ``status`` one of
        ``applied`` (log + projection updated), ``stale`` (logged, projection
        unchanged because the event is not newer), or ``duplicate`` (identity
        already logged with identical semantic content; nothing changed).
        Raises ``IdempotencyConflict`` when the identity is reused with
        different semantic content.
        """
        if isinstance(raw_body, str):
            raw_body = raw_body.encode("utf-8")
        if not isinstance(raw_body, (bytes, bytearray)):
            raise ValidationError("raw_body must be bytes")
        raw_body = bytes(raw_body)

        lowered = {str(k).lower(): str(v) for k, v in dict(headers).items()}

        ts_raw = lowered.get("x-relay-timestamp")
        if ts_raw is None:
            raise AuthenticationError("missing X-Relay-Timestamp header")
        ts_raw = ts_raw.strip()
        if not _TIMESTAMP_RE.match(ts_raw):
            raise AuthenticationError("X-Relay-Timestamp must be integer Unix seconds")
        if abs(self._clock() - int(ts_raw)) > MAX_SKEW_SECONDS:
            raise AuthenticationError("timestamp outside the allowed skew window")

        sig_raw = lowered.get("x-relay-signature")
        if sig_raw is None:
            raise AuthenticationError("missing X-Relay-Signature header")
        match = _SIGNATURE_RE.match(sig_raw.strip())
        if not match:
            raise AuthenticationError("X-Relay-Signature must be 'v1=<hex hmac-sha256>'")
        provided = match.group(1).lower()

        # The body is untrusted until the signature verifies; it is parsed
        # read-only, solely to resolve tenant_id for the secret lookup.
        try:
            text = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValidationError("body is not valid UTF-8") from None
        try:
            body = json.loads(text, parse_constant=_reject_constant)
        except ValidationError:
            raise
        except ValueError:
            raise ValidationError("body is not valid JSON") from None
        if not isinstance(body, dict):
            raise ValidationError("event body must be a JSON object")
        tenant_id = body.get("tenant_id")
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValidationError("tenant_id must be a non-empty string")

        secret = self._secret_for(tenant_id)
        # The signed input is the exact received bytes, never a reserialization.
        signed = ts_raw.encode("ascii") + b"." + raw_body
        expected = hmac.new(secret, signed, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, provided):
            raise AuthenticationError("signature mismatch")

        event = _validate_event(body)
        return self._store(event, body)

    # -- storage ------------------------------------------------------------

    def _store(self, event, body) -> dict:
        """Log the event and update the projection in one transaction.

        ``BEGIN IMMEDIATE`` takes the write lock up front so the
        existence check and insert cannot interleave with another writer.
        If a concurrent writer still wins the unique index race, the loser
        re-reads the winning row and classifies duplicate vs conflict by
        fingerprint. Only that specific uniqueness violation is classified;
        every other SQLite error propagates unchanged.
        """
        con = self._con
        identity = (event["tenant_id"], event["source"], event["event_id"])
        fingerprint = event_fingerprint(body)
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT fingerprint FROM events"
                " WHERE tenant_id = ? AND source = ? AND event_id = ?",
                identity,
            ).fetchone()
            if row is None:
                con.execute(
                    "INSERT INTO events (tenant_id, source, event_id, entity_id,"
                    " event_type, occurred_at, source_version, body, fingerprint,"
                    " ingested_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        *identity,
                        event["entity_id"],
                        event["event_type"],
                        event["occurred_dt"].isoformat(),
                        event["source_version"],
                        canonical_json(body),
                        fingerprint,
                        self._clock(),
                    ),
                )
                applied = self._apply_projection(con, event)
                con.execute("COMMIT")
                return self._result("applied" if applied else "stale", identity)
        except sqlite3.IntegrityError as exc:
            self._rollback()
            if not _is_event_identity_violation(exc):
                raise
            row = con.execute(
                "SELECT fingerprint FROM events"
                " WHERE tenant_id = ? AND source = ? AND event_id = ?",
                identity,
            ).fetchone()
            if row is None:
                raise
        except BaseException:
            self._rollback()
            raise
        else:
            self._rollback()
        return self._classify_existing(row["fingerprint"], fingerprint, identity)

    def _rollback(self):
        try:
            self._con.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    @staticmethod
    def _result(status, identity):
        tenant_id, source, event_id = identity
        return {
            "status": status,
            "tenant_id": tenant_id,
            "source": source,
            "event_id": event_id,
        }

    def _classify_existing(self, stored_fingerprint, fingerprint, identity):
        if stored_fingerprint == fingerprint:
            return self._result("duplicate", identity)
        raise IdempotencyConflict(
            "event identity reused with different content: "
            f"tenant_id={identity[0]!r} source={identity[1]!r} event_id={identity[2]!r}"
        )

    def _apply_projection(self, con, event) -> bool:
        key = (event["tenant_id"], event["source"], event["entity_id"])
        row = con.execute(
            "SELECT deleted, data, occurred_at, event_id, source_version"
            " FROM projections WHERE tenant_id = ? AND source = ? AND entity_id = ?",
            key,
        ).fetchone()
        current = None if row is None else _state_from_row(row)
        state, applied = project(current, event)
        if applied:
            self._write_projection(con, key, state)
        return applied

    @staticmethod
    def _write_projection(con, key, state):
        con.execute(
            "INSERT INTO projections (tenant_id, source, entity_id, deleted,"
            " data, occurred_at, event_id, source_version)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT (tenant_id, source, entity_id) DO UPDATE SET"
            " deleted = excluded.deleted, data = excluded.data,"
            " occurred_at = excluded.occurred_at, event_id = excluded.event_id,"
            " source_version = excluded.source_version",
            (
                *key,
                1 if state["deleted"] else 0,
                None if state["data"] is None else canonical_json(state["data"]),
                state["occurred_at"],
                state["event_id"],
                state["source_version"],
            ),
        )

    # -- reconciliation -----------------------------------------------------

    def reconcile(self, tenant_id=None, repair=False):
        """Replay the immutable log and compare against stored projections.

        Replay folds events in log insertion order through the same
        ``project`` function ingest uses, so expected state cannot drift
        from live behavior. Returns one item per divergent projection,
        sorted by ``(tenant_id, source, entity_id)``, each carrying the
        identity, ``stored``, ``expected``, and ``reason`` (``missing``,
        ``drift``, or ``orphan``). With ``repair=True`` the reported
        projections — and only those — are fixed in a single transaction.
        """
        con = self._con
        if not repair:
            return self._reconcile_report(con, tenant_id)
        try:
            con.execute("BEGIN IMMEDIATE")
            report = self._reconcile_report(con, tenant_id)
            for item in report:
                key = (item["tenant_id"], item["source"], item["entity_id"])
                if item["expected"] is None:
                    con.execute(
                        "DELETE FROM projections"
                        " WHERE tenant_id = ? AND source = ? AND entity_id = ?",
                        key,
                    )
                else:
                    self._write_projection(con, key, item["expected"])
            con.execute("COMMIT")
        except BaseException:
            self._rollback()
            raise
        return report

    def _reconcile_report(self, con, tenant_id):
        where, params = "", ()
        if tenant_id is not None:
            where, params = " WHERE tenant_id = ?", (tenant_id,)
        expected = {}
        for row in con.execute(
            "SELECT body FROM events" + where + " ORDER BY seq", params
        ):
            event = _validate_event(json.loads(row["body"]))
            key = (event["tenant_id"], event["source"], event["entity_id"])
            state, applied = project(expected.get(key), event)
            if applied:
                expected[key] = state
        stored = {}
        for row in con.execute(
            "SELECT tenant_id, source, entity_id, deleted, data, occurred_at,"
            " event_id, source_version FROM projections" + where,
            params,
        ):
            stored[(row["tenant_id"], row["source"], row["entity_id"])] = (
                _state_from_row(row)
            )
        report = []
        for key in sorted(set(expected) | set(stored)):
            expected_state = expected.get(key)
            stored_state = stored.get(key)
            if expected_state == stored_state:
                continue
            if stored_state is None:
                reason = "missing"
            elif expected_state is None:
                reason = "orphan"
            else:
                reason = "drift"
            report.append(
                {
                    "tenant_id": key[0],
                    "source": key[1],
                    "entity_id": key[2],
                    "stored": stored_state,
                    "expected": expected_state,
                    "reason": reason,
                }
            )
        return report

    # -- read helpers -------------------------------------------------------

    def get_projection(self, tenant_id, source, entity_id):
        row = self._con.execute(
            "SELECT deleted, data, occurred_at, event_id, source_version"
            " FROM projections WHERE tenant_id = ? AND source = ? AND entity_id = ?",
            (tenant_id, source, entity_id),
        ).fetchone()
        return None if row is None else _state_from_row(row)

    def get_event(self, tenant_id, source, event_id):
        row = self._con.execute(
            "SELECT body FROM events WHERE tenant_id = ? AND source = ? AND event_id = ?",
            (tenant_id, source, event_id),
        ).fetchone()
        return None if row is None else json.loads(row["body"])

    def event_count(self, tenant_id=None) -> int:
        if tenant_id is None:
            row = self._con.execute("SELECT COUNT(*) AS n FROM events").fetchone()
        else:
            row = self._con.execute(
                "SELECT COUNT(*) AS n FROM events WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
        return row["n"]


def _is_event_identity_violation(exc: sqlite3.IntegrityError) -> bool:
    return "UNIQUE constraint failed: events." in str(exc)


def _state_from_row(row) -> dict:
    return {
        "deleted": bool(row["deleted"]),
        "data": None if row["data"] is None else json.loads(row["data"]),
        "occurred_at": row["occurred_at"],
        "event_id": row["event_id"],
        "source_version": row["source_version"],
    }
