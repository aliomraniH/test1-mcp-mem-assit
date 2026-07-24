"""Baseline behavior tests: authentication, idempotency, projection ordering."""

import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import unittest

from relay_ledger import (
    AuthenticationError,
    IdempotencyConflict,
    Ledger,
    ValidationError,
)

NOW = 1_753_000_000
SECRETS = {"acme": b"acme-secret", "globex": b"globex-secret"}


def sign(raw_body, *, ts=NOW, secret=SECRETS["acme"]):
    digest = hmac.new(
        secret, str(ts).encode("ascii") + b"." + raw_body, hashlib.sha256
    ).hexdigest()
    return {"X-Relay-Timestamp": str(ts), "X-Relay-Signature": "v1=" + digest}


def event_body(**overrides):
    body = {
        "tenant_id": "acme",
        "source": "crm",
        "event_id": "evt-001",
        "entity_id": "cust-1",
        "event_type": "upsert",
        "occurred_at": "2026-07-24T12:00:00Z",
        "source_version": 1,
        "data": {"name": "Ada"},
    }
    body.update(overrides)
    return body


def encode(body):
    return json.dumps(body).encode("utf-8")


class LedgerTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "ledger.db")
        self.ledger = Ledger(self.db_path, SECRETS, clock=lambda: NOW)
        self.addCleanup(self.ledger.close)
        self.ledger.initialize()

    def ingest(self, body, **sign_kwargs):
        raw = encode(body)
        return self.ledger.ingest(raw, sign(raw, **sign_kwargs))


class TestInitialize(LedgerTestCase):
    def test_initialize_is_repeatable_and_preserves_data(self):
        self.ingest(event_body())
        self.ledger.initialize()
        self.assertEqual(self.ledger.event_count(), 1)
        self.assertIsNotNone(self.ledger.get_projection("acme", "crm", "cust-1"))

    def test_isolation_is_enforced_by_database_keys(self):
        schema = sqlite3.connect(self.db_path).execute(
            "SELECT sql FROM sqlite_master WHERE name IN ('events', 'projections')"
        ).fetchall()
        ddl = " ".join(row[0] for row in schema)
        self.assertIn("UNIQUE (tenant_id, source, event_id)", ddl)
        self.assertIn("PRIMARY KEY (tenant_id, source, entity_id)", ddl)


class TestAuthentication(LedgerTestCase):
    def test_missing_headers_rejected(self):
        raw = encode(event_body())
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(raw, {})
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(raw, {"X-Relay-Timestamp": str(NOW)})

    def test_headers_are_case_insensitive(self):
        raw = encode(event_body())
        headers = sign(raw)
        mixed = {
            "x-relay-timestamp": headers["X-Relay-Timestamp"],
            "X-RELAY-SIGNATURE": headers["X-Relay-Signature"],
        }
        self.assertEqual(self.ledger.ingest(raw, mixed)["status"], "applied")

    def test_timestamp_must_be_integer_seconds(self):
        raw = encode(event_body())
        headers = sign(raw)
        for bad in ("12.5", "abc", "", "12 34"):
            with self.assertRaises(AuthenticationError):
                self.ledger.ingest(raw, {**headers, "X-Relay-Timestamp": bad})

    def test_skew_boundary_is_inclusive_and_symmetric(self):
        for offset in (-300, 300):
            body = event_body(event_id=f"evt-skew-{offset}")
            result = self.ingest(body, ts=NOW + offset)
            self.assertEqual(result["status"], "applied")
        for offset in (-301, 301):
            body = event_body(event_id=f"evt-skew-bad-{offset}")
            with self.assertRaises(AuthenticationError):
                self.ingest(body, ts=NOW + offset)

    def test_uppercase_hex_signature_accepted(self):
        raw = encode(event_body())
        headers = sign(raw)
        scheme, _, hexpart = headers["X-Relay-Signature"].partition("=")
        headers["X-Relay-Signature"] = scheme + "=" + hexpart.upper()
        self.assertEqual(self.ledger.ingest(raw, headers)["status"], "applied")

    def test_bad_signature_rejected_before_any_mutation(self):
        raw = encode(event_body())
        headers = sign(raw, secret=b"wrong-secret")
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(raw, headers)
        self.assertEqual(self.ledger.event_count(), 0)
        self.assertIsNone(self.ledger.get_projection("acme", "crm", "cust-1"))

    def test_signature_covers_exact_raw_bytes(self):
        # A signature computed over compact bytes must not verify a
        # whitespace-different serialization of the same object.
        compact = json.dumps(event_body(), separators=(",", ":")).encode()
        spaced = json.dumps(event_body(), indent=2).encode()
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(spaced, sign(compact))
        self.assertEqual(self.ledger.ingest(spaced, sign(spaced))["status"], "applied")

    def test_unknown_tenant_rejected(self):
        body = event_body(tenant_id="nobody")
        raw = encode(body)
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(raw, sign(raw))


class TestValidation(LedgerTestCase):
    def assert_rejected(self, body):
        with self.assertRaises(ValidationError):
            self.ingest(body)

    def test_structural_validation(self):
        self.assert_rejected(event_body(event_type="merge"))
        self.assert_rejected(event_body(entity_id=""))
        self.assert_rejected(event_body(data="not-an-object"))
        self.assert_rejected(event_body(source_version=-1))
        self.assert_rejected(event_body(source_version=True))
        self.assert_rejected(event_body(source_version=1.5))
        self.assert_rejected(event_body(occurred_at="2026-07-24 not a date"))
        self.assert_rejected(event_body(occurred_at="2026-07-24T12:00:00"))

    def test_non_finite_numbers_rejected(self):
        raw = b'{"tenant_id": "acme", "x": Infinity}'
        with self.assertRaises(ValidationError):
            self.ledger.ingest(raw, sign(raw))
        raw = b'{"tenant_id": "acme", "x": NaN}'
        with self.assertRaises(ValidationError):
            self.ledger.ingest(raw, sign(raw))


class TestIdempotency(LedgerTestCase):
    def test_byte_different_same_semantics_is_duplicate(self):
        # Same semantic object: different key order, whitespace, and a
        # unicode escape instead of the literal character.
        body = event_body(data={"name": "Adé"})
        raw_a = json.dumps(body, ensure_ascii=False).encode()
        raw_b = json.dumps(
            dict(reversed(list(body.items()))), indent=3, ensure_ascii=True
        ).encode()
        self.assertNotEqual(raw_a, raw_b)
        self.assertEqual(self.ledger.ingest(raw_a, sign(raw_a))["status"], "applied")
        self.assertEqual(self.ledger.ingest(raw_b, sign(raw_b))["status"], "duplicate")
        self.assertEqual(self.ledger.event_count(), 1)

    def test_identity_reuse_with_different_content_conflicts(self):
        self.ingest(event_body())
        with self.assertRaises(IdempotencyConflict):
            self.ingest(event_body(data={"name": "Mallory"}))
        self.assertEqual(self.ledger.event_count(), 1)
        projection = self.ledger.get_projection("acme", "crm", "cust-1")
        self.assertEqual(projection["data"], {"name": "Ada"})

    def test_duplicate_changes_nothing(self):
        self.ingest(event_body())
        before = self.ledger.get_projection("acme", "crm", "cust-1")
        result = self.ingest(event_body())
        self.assertEqual(result["status"], "duplicate")
        self.assertEqual(self.ledger.event_count(), 1)
        self.assertEqual(self.ledger.get_projection("acme", "crm", "cust-1"), before)


class TestProjection(LedgerTestCase):
    def test_newer_occurred_at_wins(self):
        self.ingest(event_body(event_id="e1", occurred_at="2026-07-24T12:00:00Z"))
        result = self.ingest(
            event_body(
                event_id="e2",
                occurred_at="2026-07-24T13:00:00Z",
                data={"name": "Bea"},
            )
        )
        self.assertEqual(result["status"], "applied")
        projection = self.ledger.get_projection("acme", "crm", "cust-1")
        self.assertEqual(projection["data"], {"name": "Bea"})
        self.assertEqual(projection["event_id"], "e2")

    def test_late_event_is_logged_but_does_not_regress(self):
        self.ingest(event_body(event_id="e2", occurred_at="2026-07-24T13:00:00Z"))
        result = self.ingest(
            event_body(
                event_id="e1",
                occurred_at="2026-07-24T12:00:00Z",
                data={"name": "Old"},
            )
        )
        self.assertEqual(result["status"], "stale")
        self.assertEqual(self.ledger.event_count(), 2)
        projection = self.ledger.get_projection("acme", "crm", "cust-1")
        self.assertEqual(projection["event_id"], "e2")

    def test_occurred_at_tie_broken_by_larger_event_id(self):
        self.ingest(event_body(event_id="b", data={"name": "B"}))
        self.assertEqual(
            self.ingest(event_body(event_id="a", data={"name": "A"}))["status"],
            "stale",
        )
        self.assertEqual(
            self.ingest(event_body(event_id="c", data={"name": "C"}))["status"],
            "applied",
        )
        projection = self.ledger.get_projection("acme", "crm", "cust-1")
        self.assertEqual(projection["event_id"], "c")

    def test_offset_notation_does_not_defeat_ordering(self):
        # +02:00 offset: same instant as 10:00Z, so it must compare equal in
        # time and lose the tie only on event_id.
        self.ingest(event_body(event_id="e9", occurred_at="2026-07-24T10:00:00Z"))
        result = self.ingest(
            event_body(event_id="e1", occurred_at="2026-07-24T12:00:00+02:00")
        )
        self.assertEqual(result["status"], "stale")

    def test_delete_produces_tombstone(self):
        self.ingest(event_body(event_id="e1"))
        self.ingest(
            event_body(
                event_id="e2",
                event_type="delete",
                occurred_at="2026-07-24T13:00:00Z",
                source_version=2,
                data={},
            )
        )
        projection = self.ledger.get_projection("acme", "crm", "cust-1")
        self.assertTrue(projection["deleted"])
        self.assertIsNone(projection["data"])

    def test_tenant_and_source_isolation(self):
        self.ingest(event_body())
        other_tenant = event_body(tenant_id="globex", data={"name": "G"})
        raw = encode(other_tenant)
        self.ledger.ingest(raw, sign(raw, secret=SECRETS["globex"]))
        self.ingest(event_body(source="billing", data={"name": "B"}))
        self.assertEqual(self.ledger.event_count(), 3)
        self.assertEqual(
            self.ledger.get_projection("acme", "crm", "cust-1")["data"],
            {"name": "Ada"},
        )
        self.assertEqual(
            self.ledger.get_projection("globex", "crm", "cust-1")["data"],
            {"name": "G"},
        )
        self.assertEqual(
            self.ledger.get_projection("acme", "billing", "cust-1")["data"],
            {"name": "B"},
        )


if __name__ == "__main__":
    unittest.main()
