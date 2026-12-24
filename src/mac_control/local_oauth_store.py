"""Opaque local OAuth grants and single-use owner approvals; no raw token at rest."""
from __future__ import annotations

from contextlib import contextmanager, closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time

from .local_oauth_keychain import TOKEN, canonical_uuid, private_dir, private_file

SCOPE = "maccontrol:use"
CODE_TTL = 90
PAIR_TTL = 300
ACCESS_TTL = 3600
REFRESH_IDLE_TTL = 30 * 86400
GRANT_TTL = 365 * 86400
MAX_PENDING = 16
MAX_GRANTS = 64
MAX_CLIENTS = 64
REGISTRATION_TTL = 900
DB_NAME = "local-oauth.sqlite3"


class StateError(Exception):
    """Fixed code only, never raw request data."""
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def canonical(record: dict) -> str:
    return json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def new_token() -> str:
    return secrets.token_urlsafe(32)


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (identity TEXT PRIMARY KEY, issuer TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS clients (
 id TEXT PRIMARY KEY, created INTEGER NOT NULL, approved INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS pending (
 id TEXT PRIMARY KEY, display TEXT UNIQUE NOT NULL, payload TEXT NOT NULL,
 until INTEGER NOT NULL, proof TEXT);
CREATE TABLE IF NOT EXISTS codes (
 digest TEXT PRIMARY KEY, data TEXT NOT NULL, until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS grants (
 id TEXT PRIMARY KEY, client TEXT NOT NULL, subject TEXT NOT NULL,
 resource TEXT NOT NULL, scopes TEXT NOT NULL, created INTEGER NOT NULL,
 absolute_until INTEGER NOT NULL, refreshed INTEGER NOT NULL, last_seen INTEGER,
 revoked INTEGER);
CREATE TABLE IF NOT EXISTS tokens (
 digest TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('access','refresh')),
 grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
 until INTEGER NOT NULL, consumed INTEGER);
CREATE INDEX IF NOT EXISTS token_family ON tokens(grant_id);
"""


class LocalOAuthStore:
    """One owned SQLite database; separate connections and BEGIN IMMEDIATE for CAS."""
    def __init__(self, data: Path, owner_id: str, issuer: str, key, *, create=False, now=time.time):
        self.path = private_dir(data) / DB_NAME
        self.owner_id = canonical_uuid(owner_id)
        self.issuer = issuer.rstrip("/")
        self.resource = self.issuer + "/mcp"
        self.key = key
        self.now = now
        if create:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        private_file(self.path)
        if create:
            with closing(self._connect()) as con:
                con.executescript(SCHEMA)
                with con:
                    existing = con.execute("SELECT identity,issuer FROM meta").fetchall()
                    if not existing:
                        con.execute("INSERT INTO meta VALUES (?,?)", (self.owner_id, self.issuer))
        with closing(self._connect()) as con:
            rows = con.execute("SELECT identity,issuer FROM meta").fetchall()
            if len(rows) != 1 or tuple(rows[0]) != (self.owner_id, self.issuer):
                raise RuntimeError("Local OAuth state identity mismatch")

    def _connect(self):
        private_file(self.path)
        for suffix in ("-journal", "-wal", "-shm"):
            side = self.path.with_name(self.path.name + suffix)
            if side.exists() or side.is_symlink():
                private_file(side)
        con = sqlite3.connect(self.path, timeout=8, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA secure_delete=ON")
        return con

    @contextmanager
    def _write(self):
        with closing(self._connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                yield con
            except BaseException:
                con.rollback()
                raise
            else:
                con.commit()

    def _time(self):
        return int(self.now())

    def _digest(self, kind, token):
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            return None
        return self.key.digest(kind, token)

    def _prune(self, con, now):
        con.execute("DELETE FROM pending WHERE until<=?", (now,))
        con.execute("DELETE FROM codes WHERE until<=?", (now,))
        con.execute("DELETE FROM tokens WHERE kind='access' AND until<=?", (now,))
        # Retain spent refresh fingerprints until the family expires; replay
        # detection cannot be evaded by waiting for an individual token's expiry.
        con.execute("DELETE FROM grants WHERE absolute_until<=? OR refreshed<=? OR (revoked IS NOT NULL AND revoked<?)",
                    (now, now - REFRESH_IDLE_TTL, now - GRANT_TTL))
        con.execute("DELETE FROM clients WHERE approved=0 AND created<=?", (now - REGISTRATION_TTL,))

    def register_client(self, client_id):
        now = self._time()
        with self._write() as con:
            self._prune(con, now)
            if con.execute("SELECT count(*) FROM clients").fetchone()[0] >= MAX_CLIENTS:
                raise StateError("too_many_clients")
            con.execute("INSERT INTO clients VALUES (?,?,0)", (client_id, now))

    def registered_client(self, client_id):
        if not isinstance(client_id, str) or not 1 <= len(client_id) <= 128:
            return None
        with closing(self._connect()) as con:
            row = con.execute("SELECT * FROM clients WHERE id=? AND (approved=1 OR created>?)",
                              (client_id, self._time() - REGISTRATION_TTL)).fetchone()
        return dict(row) if row else None

    def create_pending(self, *, client, redirect, scope, challenge, state, resource, explicit):
        now = self._time()
        request_id = new_token()
        display = secrets.token_hex(5).upper()
        record = {"purpose": "pair", "id": request_id, "display": display,
                  "owner": self.owner_id, "issuer": self.issuer, "resource": resource,
                  "client": client, "redirect": redirect, "scope": scope, "challenge": challenge,
                  "state": state, "explicit": explicit, "created": now, "until": now + PAIR_TTL}
        with self._write() as con:
            self._prune(con, now)
            if con.execute("SELECT count(*) FROM pending").fetchone()[0] >= MAX_PENDING:
                raise StateError("too_many_pending")
            con.execute("INSERT INTO pending VALUES (?,?,?,?,NULL)",
                        (request_id, display, canonical(record), now + PAIR_TTL))
        return request_id

    def _pending_record(self, row):
        record = json.loads(row["payload"])
        if (record.get("id"), record.get("display"), record.get("until"), record.get("issuer"),
                record.get("owner"), record.get("resource"), record.get("purpose")) != (
                row["id"], row["display"], row["until"], self.issuer,
                self.owner_id, self.resource, "pair"):
            raise StateError("pending_integrity_error")
        return record

    def pending(self, request_id):
        if not isinstance(request_id, str) or not TOKEN.fullmatch(request_id):
            return None
        with closing(self._connect()) as con:
            row = con.execute("SELECT * FROM pending WHERE id=? AND until>?", (request_id, self._time())).fetchone()
            return self._pending_record(row) if row else None

    def pending_list(self):
        with closing(self._connect()) as con:
            return [self._pending_record(row) for row in con.execute(
                "SELECT * FROM pending WHERE until>? AND proof IS NULL ORDER BY until", (self._time(),))]

    def approve(self, display, confirm):
        now = self._time()
        with closing(self._connect()) as con:
            row = con.execute("SELECT * FROM pending WHERE display=? AND until>? AND proof IS NULL",
                              (display, now)).fetchone()
        if not row:
            raise StateError("no_pending_request")
        record = self._pending_record(row)
        # Native approval happens outside a write transaction. The exact signed
        # request and its original deadline are then atomically compared.
        proof = confirm(record, row["payload"])
        if not self.key.verify_approval(row["payload"], proof):
            raise StateError("approval_invalid")
        with self._write() as con:
            changed = con.execute(
                "UPDATE pending SET proof=? WHERE id=? AND payload=? AND until>? AND proof IS NULL",
                (proof, row["id"], row["payload"], self._time())).rowcount
            if changed != 1:
                raise StateError("approval_expired_or_consumed")

    def finish_pending(self, request_id):
        # No approval is implied by navigating or polling this endpoint.
        record = self.pending(request_id)
        if record is None:
            return None
        now = self._time()
        with self._write() as con:
            row = con.execute("SELECT * FROM pending WHERE id=? AND until>?", (request_id, now)).fetchone()
            if not row or not row["proof"]:
                return None
            record = self._pending_record(row)
            if not self.key.verify_approval(row["payload"], row["proof"]):
                raise StateError("approval_invalid")
            if row["until"] <= self._time():
                return None
            code = new_token()
            digest = self._digest("code", code)
            if row["until"] <= self._time():
                return None
            until = self._time() + CODE_TTL
            con.execute("INSERT INTO codes VALUES (?,?,?)", (digest, row["payload"], until))
            con.execute("DELETE FROM pending WHERE id=?", (request_id,))
            return record, code, until

    def load_code(self, client, code):
        digest = self._digest("code", code)
        if not digest:
            return None
        with closing(self._connect()) as con:
            row = con.execute("SELECT * FROM codes WHERE digest=? AND until>?", (digest, self._time())).fetchone()
        if not row:
            return None
        value = json.loads(row["data"])
        if (value["client"], value["resource"], value["owner"], value["issuer"]) != (
                client, self.resource, self.owner_id, self.issuer):
            return None
        return value, row["until"]

    def _tokens(self):
        access, refresh = new_token(), new_token()
        return access, refresh, self._digest("access", access), self._digest("refresh", refresh)

    def _issue(self, con, grant_id, absolute, now, values):
        access, refresh, access_digest, refresh_digest = values
        duration = min(ACCESS_TTL, absolute - now)
        con.execute("INSERT INTO tokens VALUES (?,?,?,?,NULL)",
                    (access_digest, "access", grant_id, now + duration))
        con.execute("INSERT INTO tokens VALUES (?,?,?,?,NULL)",
                    (refresh_digest, "refresh", grant_id, min(now + REFRESH_IDLE_TTL, absolute)))
        return {"access_token": access, "refresh_token": refresh,
                "expires_in": duration, "scope": SCOPE}

    def exchange_code(self, client, code, expected):
        digest = self._digest("code", code)
        if not digest:
            raise StateError("invalid_grant")
        values = self._tokens()
        now = self._time()
        with self._write() as con:
            self._prune(con, now)
            row = con.execute("SELECT * FROM codes WHERE digest=? AND until>?", (digest, now)).fetchone()
            if not row:
                raise StateError("invalid_grant")
            data = json.loads(row["data"])
            if (data["client"], data["resource"], data["owner"], data["issuer"],
                    data["challenge"], data["redirect"], data["scope"], row["until"]) != (
                    client, self.resource, self.owner_id, self.issuer,
                    expected["challenge"], expected["redirect"], expected["scope"], expected["until"]):
                raise StateError("invalid_grant")
            if con.execute("SELECT count(*) FROM grants WHERE revoked IS NULL AND absolute_until>?",
                           (now,)).fetchone()[0] >= MAX_GRANTS:
                raise StateError("too_many_grants")
            grant_id = secrets.token_hex(16)
            absolute = now + GRANT_TTL
            con.execute("DELETE FROM codes WHERE digest=?", (digest,))
            con.execute("INSERT INTO grants VALUES (?,?,?,?,?,?,?,?,NULL,NULL)",
                        (grant_id, client, self.owner_id, self.resource, SCOPE, now, absolute, now))
            con.execute("UPDATE clients SET approved=1 WHERE id=?", (client,))
            return self._issue(con, grant_id, absolute, now, values)

    def _row(self, con, digest, kind):
        if not digest:
            return None
        return con.execute(
            "SELECT t.until,t.consumed,g.* FROM tokens t JOIN grants g ON t.grant_id=g.id "
            "WHERE t.digest=? AND t.kind=?", (digest, kind)).fetchone()

    def _valid(self, row, now, client=None):
        return bool(row and row["revoked"] is None and row["absolute_until"] > now
                    and row["refreshed"] + REFRESH_IDLE_TTL > now
                    and row["subject"] == self.owner_id and row["resource"] == self.resource
                    and row["scopes"] == SCOPE and (client is None or row["client"] == client))

    def load_access(self, token):
        digest = self._digest("access", token)
        if not digest:
            return None
        with closing(self._connect()) as con:
            row = self._row(con, digest, "access")
        if not self._valid(row, self._time()) or row["until"] <= self._time() or row["consumed"] is not None:
            return None
        return dict(row)

    def load_refresh(self, client, token):
        digest = self._digest("refresh", token)
        if not digest:
            return None
        now = self._time()
        with self._write() as con:
            row = self._row(con, digest, "refresh")
            if not self._valid(row, now, client):
                return None
            if row["consumed"] is not None:
                # Replay by same registered client revokes the whole token family.
                con.execute("UPDATE grants SET revoked=? WHERE id=? AND revoked IS NULL", (now, row["id"]))
                return None
            if row["until"] <= now:
                return None
            return dict(row)

    def refresh(self, client, token):
        digest = self._digest("refresh", token)
        if not digest:
            raise StateError("invalid_grant")
        values = self._tokens()
        now = self._time()
        replay = False
        result = None
        with self._write() as con:
            row = self._row(con, digest, "refresh")
            if not self._valid(row, now, client):
                raise StateError("invalid_grant")
            if row["consumed"] is not None:
                con.execute("UPDATE grants SET revoked=? WHERE id=? AND revoked IS NULL", (now, row["id"]))
                replay = True
            elif row["until"] > now:
                con.execute("UPDATE tokens SET consumed=? WHERE digest=? AND consumed IS NULL", (now, digest))
                con.execute("UPDATE grants SET refreshed=? WHERE id=?", (now, row["id"]))
                result = self._issue(con, row["id"], row["absolute_until"], now, values)
        # Commit replay revocation before signaling failure to the OAuth layer.
        if replay or result is None:
            raise StateError("invalid_grant")
        return result

    def revoke_token(self, kind, token, client):
        digest = self._digest(kind, token)
        if not digest:
            return
        with self._write() as con:
            row = self._row(con, digest, kind)
            if row and row["client"] == client:
                con.execute("UPDATE grants SET revoked=? WHERE id=? AND revoked IS NULL",
                            (self._time(), row["id"]))

    def active_grants(self):
        with closing(self._connect()) as con:
            return [dict(row) for row in con.execute(
                "SELECT id,client,created,absolute_until,refreshed,last_seen,resource,scopes FROM grants "
                "WHERE revoked IS NULL AND absolute_until>? AND refreshed>? ORDER BY created",
                (self._time(), self._time() - REFRESH_IDLE_TTL))]

    def owner_revoke(self, grant_id, confirm):
        payload = canonical({"purpose": "revoke", "owner": self.owner_id, "issuer": self.issuer,
                             "grant": grant_id, "nonce": new_token(), "until": self._time() + PAIR_TTL})
        proof = confirm(payload)
        if not self.key.verify_approval(payload, proof) or json.loads(payload)["until"] <= self._time():
            raise StateError("approval_invalid_or_expired")
        with self._write() as con:
            if grant_id == "all":
                n = con.execute("UPDATE grants SET revoked=? WHERE revoked IS NULL", (self._time(),)).rowcount
                con.execute("DELETE FROM pending")
                con.execute("DELETE FROM codes")
                con.execute("DELETE FROM clients")
            else:
                n = con.execute("UPDATE grants SET revoked=? WHERE id=? AND revoked IS NULL",
                                (self._time(), grant_id)).rowcount
        return n

    def record_use(self, grant_id):
        now = self._time()
        with self._write() as con:
            return con.execute("UPDATE grants SET last_seen=? WHERE id=? AND revoked IS NULL AND absolute_until>?",
                               (now, grant_id, now)).rowcount == 1
