"""The Admin gateway's durable replay, attempt and rate-limit store.

Gateway-only by construction: one SQLite file with private permissions and
durable commits (`synchronous=FULL`), created and opened by the gateway process
and nothing else.  Three guarantees live here:

* **One attempt per approval.**  Consuming a `jti` and inserting the attempt —
  initially `unknown` — happen in a single `BEGIN IMMEDIATE` transaction that
  commits before any upstream send.  A competing request that loses the insert
  can never send, and a crash before the commit leaves nothing spent.
* **Uncertain outcomes stay uncertain.**  An attempt is `unknown` until the
  gateway durably records `applied` or a definitive `rejected`.  History is
  independent of replay expiry: spent ids may be pruned, attempts are not.
* **One unresolved attempt blocks the fixture.**  The same transaction that
  consumes rechecks validity, refuses when an earlier attempt is still
  `unknown`, and is serialised with reconciliation so a concurrent fresh
  approval can never race an unresolved write.

The rate limiter is a persisted sliding window per verified actor: every write
request counts, including ones whose proof is later rejected, and a full window
returns 429 without consuming anything.  Retention is bounded — events older
than the window are deleted on every check.

No JWT, bearer, request body or raw exception text is ever stored or returned.
"""

from __future__ import annotations

import fcntl
import os
import sqlite3
import stat
import time
import uuid
from collections.abc import Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 2
STORE_BINDING_FILE = "gateway-store-id"
# Bounded retention for resolved attempts; `unknown` attempts are never pruned.
RESOLVED_RETENTION_SECONDS = 30 * 24 * 3600
RATE_LIMIT = 10
RATE_WINDOW_SECONDS = 60.0
RESERVE = "reserved"
REPLAYED = "replayed"
UNRESOLVED = "unresolved"
EXPIRED = "expired"
OUTCOMES = ("unknown", "applied", "rejected")


class StoreError(RuntimeError):
    """The store is unavailable, inconsistent, or refuses the operation."""


@dataclass(frozen=True)
class Attempt:
    ref: str
    actor: str
    jti: str
    target: str
    locale: str
    created: float
    outcome: str
    updated: float | None = None
    inspected_at: float | None = None
    inspection_reason: str | None = None


@dataclass(frozen=True)
class Reservation:
    status: str
    attempt: Attempt | None = None


def _private_database(path: str, *, create: bool = True) -> None:
    flags = os.O_NOFOLLOW | os.O_RDWR
    handle = os.open(path, flags | os.O_CREAT if create else flags, 0o600)
    try:
        mode = os.fstat(handle).st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            raise StoreError("The gateway store must be a private regular file")
    finally:
        os.close(handle)


class GatewayStore:
    def __init__(
        self, path: str, *, clock: Any = time.time, schema_version: int = SCHEMA_VERSION, initialize: bool = True
    ) -> None:
        self.path = path
        self.clock = clock
        try:
            _private_database(path, create=initialize)
            with closing(self._connect()) as connection, connection:
                if initialize:
                    connection.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                    connection.execute("CREATE TABLE IF NOT EXISTS used (jti TEXT PRIMARY KEY, expires REAL NOT NULL)")
                    connection.execute(
                        "CREATE TABLE IF NOT EXISTS attempts ("
                        "ref TEXT PRIMARY KEY, actor TEXT NOT NULL, jti TEXT NOT NULL, "
                        "target TEXT NOT NULL, locale TEXT NOT NULL, created REAL NOT NULL, updated REAL, "
                        "outcome TEXT NOT NULL CHECK (outcome IN ('unknown', 'applied', 'rejected')), "
                        "inspected_at REAL, inspection_reason TEXT)"
                    )
                    connection.execute("CREATE TABLE IF NOT EXISTS rate_events (actor TEXT NOT NULL, ts REAL NOT NULL)")
                    connection.execute("CREATE INDEX IF NOT EXISTS rate_events_ts ON rate_events (ts)")
                row = connection.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
                if row is None and initialize:
                    connection.execute("INSERT INTO meta (key, value) VALUES ('schema_version', ?)", (str(schema_version),))
                    connection.execute("INSERT INTO meta (key, value) VALUES ('store_id', ?)", (uuid.uuid4().hex,))
                elif row is None or str(row[0]) != str(schema_version):
                    raise StoreError("The gateway store has an incompatible schema version; restore the matched backup or migrate")
        except (OSError, sqlite3.Error) as exc:
            raise StoreError("Could not initialize the gateway store") from exc

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(f"{Path(self.path).absolute().as_uri()}?mode=rw", uri=True, timeout=2.0)
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA busy_timeout=2000")
        return connection

    # -- identity and readiness -------------------------------------------
    def meta_get(self, key: str) -> str | None:
        try:
            with closing(self._connect()) as connection:
                row = connection.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
                return None if row is None else str(row[0])
        except sqlite3.Error as exc:
            raise StoreError("The gateway store is unavailable") from exc

    def meta_set(self, key: str, value: str) -> None:
        try:
            with closing(self._connect()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, value),
                )
        except sqlite3.Error as exc:
            raise StoreError("The gateway store is unavailable") from exc

    def store_id(self) -> str:
        identity = self.meta_get("store_id")
        if identity is None:
            raise StoreError("The gateway store has no identity record")
        return identity

    def matches_installation(self, store_id: str, key_fingerprint: str, config_revision: int) -> bool:
        expected = {
            "store_id": store_id, "key_fingerprint": key_fingerprint,
            "gateway_config_revision": str(config_revision), "schema_version": str(SCHEMA_VERSION),
        }
        try:
            with closing(self._connect()) as connection:
                records = dict(connection.execute("SELECT key, value FROM meta").fetchall())
        except sqlite3.Error as exc:
            raise StoreError("The gateway store is unavailable") from exc
        return bool(store_id) and all(records.get(key) == value for key, value in expected.items())

    @contextmanager
    def dispatch_lock(self, *, reconciliation: bool = False):
        """Let write requests race in SQLite while excluding operator reconciliation."""
        lock_path = self.path + ".dispatch.lock"
        try:
            _private_database(lock_path)
            with open(lock_path, "rb") as lock:
                mode = fcntl.LOCK_EX if reconciliation else fcntl.LOCK_SH
                fcntl.flock(lock, mode | fcntl.LOCK_NB)
                yield
        except BlockingIOError as exc:
            raise StoreError("An in-flight dispatch or reconciliation holds the gateway lock") from exc
        except OSError as exc:
            raise StoreError("The gateway dispatch lock is unavailable") from exc

    # -- consume and record -------------------------------------------------
    def reserve(self, *, jti: str, expires_at: float, actor: str, target: str, locale: str, fixture: str) -> Reservation:
        """Spend `jti` and open an `unknown` attempt atomically, or refuse.

        The insert goes first so a same-jti race is answered `replayed` even
        while the winner's attempt is still open; every other refusal rolls the
        transaction back, so nothing is spent unless the attempt is committed.
        `unresolved` means an earlier attempt on `fixture` is still open: the
        caller must deny, because a fresh approval may not race an unknown write.
        """
        try:
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                now = self.clock()
                connection.execute("DELETE FROM used WHERE expires <= ?", (now,))
                connection.execute(
                    "DELETE FROM attempts WHERE outcome IN ('applied', 'rejected') AND updated <= ?",
                    (now - RESOLVED_RETENTION_SECONDS,),
                )
                try:
                    connection.execute("INSERT INTO used (jti, expires) VALUES (?, ?)", (jti, expires_at))
                except sqlite3.IntegrityError:
                    connection.rollback()
                    return Reservation(REPLAYED)
                if connection.execute(
                    "SELECT 1 FROM attempts WHERE outcome = 'unknown' AND target = ? LIMIT 1", (fixture,)
                ).fetchone():
                    # Refused: roll the insert back so the approval is not spent.
                    connection.rollback()
                    return Reservation(UNRESOLVED)
                if expires_at <= now:
                    connection.rollback()
                    return Reservation(EXPIRED)
                ref = uuid.uuid4().hex
                connection.execute(
                    "INSERT INTO attempts (ref, actor, jti, target, locale, created, outcome) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'unknown')",
                    (ref, actor, jti, target, locale, now),
                )
                connection.commit()
                return Reservation(
                    RESERVE,
                    Attempt(ref=ref, actor=actor, jti=jti, target=target, locale=locale, created=now, outcome="unknown"),
                )
            finally:
                connection.close()
        except sqlite3.Error as exc:
            raise StoreError("The gateway store is unavailable; the write was not dispatched") from exc

    def mark(self, ref: str, outcome: str) -> None:
        if outcome not in ("applied", "rejected"):
            raise StoreError("An attempt outcome must be applied or rejected")
        try:
            with closing(self._connect()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                cursor = connection.execute(
                    "UPDATE attempts SET outcome = ?, updated = ? WHERE ref = ? AND outcome = 'unknown'",
                    (outcome, self.clock(), ref),
                )
                if cursor.rowcount != 1:
                    raise StoreError("The attempt is no longer open for outcome recording")
        except sqlite3.Error as exc:
            raise StoreError("Could not durably record the attempt outcome") from exc

    def import_used(self, rows: Mapping[str, float], *, now: float) -> int:
        """Transactional import of legacy `(jti, expires)` pairs; returns the new row count.

        Every pair lands in one `BEGIN IMMEDIATE` transaction, an existing id
        must carry the exact same expiry, and the destination is verified
        against the source before the transaction commits. This is only used
        before revision advancement, when the destination must match exactly.
        """
        try:
            with closing(self._connect()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                existing = dict(connection.execute("SELECT jti, expires FROM used").fetchall())
                imported = 0
                for jti, expires in rows.items():
                    if jti in existing:
                        if existing[jti] != expires:
                            raise StoreError("The gateway store disagrees with the legacy replay database on an expiry")
                        continue
                    connection.execute("INSERT INTO used (jti, expires) VALUES (?, ?)", (jti, expires))
                    imported += 1
                verified = dict(connection.execute("SELECT jti, expires FROM used").fetchall())
                if verified != dict(rows):
                    raise StoreError("The imported replay set does not match the legacy database")
                return imported
        except sqlite3.Error as exc:
            raise StoreError("The legacy replay import failed") from exc

    def attempt(self, ref: str) -> Attempt | None:
        try:
            with closing(self._connect()) as connection:
                row = connection.execute(
                    "SELECT ref, actor, jti, target, locale, created, outcome, updated, inspected_at, inspection_reason "
                    "FROM attempts WHERE ref = ?",
                    (ref,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise StoreError("The gateway store is unavailable") from exc
        if row is None:
            return None
        return Attempt(*row)

    def unresolved(self) -> list[Attempt]:
        try:
            with closing(self._connect()) as connection:
                rows = connection.execute(
                    "SELECT ref, actor, jti, target, locale, created, outcome, updated, inspected_at, inspection_reason "
                    "FROM attempts WHERE outcome = 'unknown' ORDER BY created"
                ).fetchall()
        except sqlite3.Error as exc:
            raise StoreError("The gateway store is unavailable") from exc
        return [Attempt(*row) for row in rows]

    def reconcile(self, ref: str, *, outcome: str, reason: str) -> Attempt:
        """Record an operator inspection against an open attempt.

        The consumed `jti` is never released: reconciliation resolves the attempt
        so a fresh approval may proceed, and the replay row stays spent forever.
        Runs in the same serialised transaction family as `reserve`, so a
        concurrent fresh approval can never slip between the inspection and the
        block it lifts.
        """
        if outcome not in ("applied", "rejected"):
            raise StoreError("Reconciliation must resolve an attempt as applied or rejected")
        if not reason or len(reason) > 32 or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for character in reason):
            raise StoreError("The inspection reason must be a bounded lowercase token")
        try:
            with self.dispatch_lock(reconciliation=True), closing(self._connect()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT ref, actor, jti, target, locale, created, outcome, updated, inspected_at, inspection_reason "
                    "FROM attempts WHERE ref = ?",
                    (ref,),
                ).fetchone()
                if row is None:
                    raise StoreError("No such attempt reference")
                if row[6] != "unknown":
                    raise StoreError("The attempt is already resolved")
                connection.execute(
                    "UPDATE attempts SET outcome = ?, updated = ?, inspected_at = ?, inspection_reason = ? WHERE ref = ?",
                    (outcome, self.clock(), self.clock(), reason, ref),
                )
                # Report the outcome this call just resolved to, not the stale
                # pre-update row: an operator reading the receipt must see the
                # inspection result, never the open state it replaced.
                return Attempt(row[0], row[1], row[2], row[3], row[4], row[5], outcome,
                               updated=self.clock(), inspected_at=self.clock(), inspection_reason=reason)
        except sqlite3.Error as exc:
            raise StoreError("Could not record the inspection") from exc

    # -- rate limiting -------------------------------------------------------
    def rate_limit(self, actor: str, *, limit: int = RATE_LIMIT, window: float = RATE_WINDOW_SECONDS) -> bool:
        """Record one write request for `actor`; False once the window is full.

        Admit at most `limit` entries per actor and window, including requests
        whose proofs later fail. Workers and restarts share the persisted window.
        """
        now = self.clock()
        try:
            with closing(self._connect()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("DELETE FROM rate_events WHERE ts <= ?", (now - window,))
                count = connection.execute(
                    "SELECT count(*) FROM rate_events WHERE actor = ? AND ts > ?", (actor, now - window)
                ).fetchone()[0]
                if count >= limit:
                    return False
                connection.execute("INSERT INTO rate_events (actor, ts) VALUES (?, ?)", (actor, now))
                return True
        except sqlite3.Error as exc:
            raise StoreError("The gateway rate limiter is unavailable") from exc
