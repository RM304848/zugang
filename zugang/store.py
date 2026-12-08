"""Users, roles, sessions and the chosen mode, in four small SQLite tables (`zugang_*`).

Sessions: only the SHA-256 of the cookie token is stored, never the token.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS zugang_user (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT,
    external_id   TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS zugang_role (
    user_id TEXT NOT NULL REFERENCES zugang_user (id) ON DELETE CASCADE,
    role    TEXT NOT NULL,
    PRIMARY KEY (user_id, role)
);
CREATE TABLE IF NOT EXISTS zugang_session (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES zugang_user (id) ON DELETE CASCADE,
    groups     TEXT,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS zugang_setting (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class User:
    id: str
    name: str
    external_id: str | None
    roles: frozenset[str]
    has_password: bool


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        with self.tx() as con:
            con.executescript(SCHEMA)
            # Databases from before 0.3.3 have no id_token column yet.
            if "id_token" not in {r["name"] for r in con.execute("PRAGMA table_info(zugang_session)")}:
                con.execute("ALTER TABLE zugang_session ADD COLUMN id_token TEXT")

    @contextmanager
    def tx(self):
        # One short connection per operation: safe with FastAPI's thread pool.
        con = sqlite3.connect(self.path, timeout=10)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        try:
            with con:
                yield con
        finally:
            con.close()

    # ---- settings
    def get_setting(self, key: str) -> str | None:
        with self.tx() as con:
            row = con.execute("SELECT value FROM zugang_setting WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set_setting(self, key: str, value: str) -> None:
        with self.tx() as con:
            con.execute("INSERT INTO zugang_setting (key, value) VALUES (?, ?) "
                        "ON CONFLICT (key) DO UPDATE SET value = excluded.value", (key, value))

    def set_setting_once(self, key: str, value: str) -> bool:
        """Only if not set yet (atomic). False when somebody was first."""
        with self.tx() as con:
            cur = con.execute("INSERT OR IGNORE INTO zugang_setting (key, value) VALUES (?, ?)",
                              (key, value))
            return cur.rowcount == 1

    def secret(self, key: str) -> str:
        self.set_setting_once(key, secrets.token_urlsafe(48))
        return self.get_setting(key)

    # ---- users
    @staticmethod
    def _user(con, row) -> User:
        roles = frozenset(r["role"] for r in con.execute(
            "SELECT role FROM zugang_role WHERE user_id = ?", (row["id"],)))
        return User(row["id"], row["name"], row["external_id"], roles,
                    bool(row["password_hash"]))

    def list_users(self) -> list[User]:
        with self.tx() as con:
            return [self._user(con, r) for r in
                    con.execute("SELECT * FROM zugang_user ORDER BY name").fetchall()]

    def get_user(self, user_id: str) -> User | None:
        with self.tx() as con:
            row = con.execute("SELECT * FROM zugang_user WHERE id = ?", (user_id,)).fetchone()
            return self._user(con, row) if row else None

    def find_by_name(self, name: str) -> tuple[User, str | None] | None:
        with self.tx() as con:
            row = con.execute("SELECT * FROM zugang_user WHERE name = ?",
                              (name.strip(),)).fetchone()
            return (self._user(con, row), row["password_hash"]) if row else None

    def find_by_external_id(self, sub: str) -> User | None:
        with self.tx() as con:
            row = con.execute("SELECT * FROM zugang_user WHERE external_id = ?",
                              (sub,)).fetchone()
            return self._user(con, row) if row else None

    def add_user(self, name: str, password_hash: str | None, roles, external_id=None) -> str:
        user_id = str(uuid.uuid4())
        with self.tx() as con:
            con.execute("INSERT INTO zugang_user (id, name, password_hash, external_id) "
                        "VALUES (?, ?, ?, ?)", (user_id, name, password_hash, external_id))
            con.executemany("INSERT INTO zugang_role (user_id, role) VALUES (?, ?)",
                            [(user_id, r) for r in roles])
        return user_id

    def set_password_hash(self, user_id: str, password_hash: str,
                          keep_token: str | None = None) -> None:
        """Sets the hash; all sessions of the user end, except the one of `keep_token`."""
        with self.tx() as con:
            con.execute("UPDATE zugang_user SET password_hash = ? WHERE id = ?",
                        (password_hash, user_id))
            con.execute("DELETE FROM zugang_session WHERE user_id = ? AND token_hash != ?",
                        (user_id, token_hash(keep_token) if keep_token else ""))

    def delete_user(self, user_id: str) -> None:
        with self.tx() as con:
            con.execute("DELETE FROM zugang_user WHERE id = ?", (user_id,))

    def set_roles(self, user_id: str, roles) -> None:
        with self.tx() as con:
            con.execute("DELETE FROM zugang_role WHERE user_id = ?", (user_id,))
            con.executemany("INSERT INTO zugang_role (user_id, role) VALUES (?, ?)",
                            [(user_id, r) for r in roles])

    def set_external_id(self, user_id: str, sub: str | None) -> None:
        with self.tx() as con:
            con.execute("UPDATE zugang_user SET external_id = ? WHERE id = ?", (sub, user_id))

    # ---- sessions
    def create_session(self, user_id: str, groups: list[str] | None, expires_at: float,
                       now: float, id_token: str | None = None) -> str:
        token = secrets.token_urlsafe(32)
        with self.tx() as con:
            con.execute("DELETE FROM zugang_session WHERE expires_at < ?", (now,))
            con.execute("INSERT INTO zugang_session (token_hash, user_id, groups, expires_at, id_token) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (token_hash(token), user_id,
                         None if groups is None else json.dumps(groups), expires_at, id_token))
        return token

    def session_id_token(self, token: str) -> str | None:
        """The Pocket ID id_token this session was started with, if any (for the logout hint)."""
        with self.tx() as con:
            row = con.execute("SELECT id_token FROM zugang_session WHERE token_hash = ?",
                              (token_hash(token),)).fetchone()
        return row["id_token"] if row else None

    def get_session(self, token: str, now: float):
        """(user, groups-or-None) for a live session, else None."""
        with self.tx() as con:
            row = con.execute("SELECT * FROM zugang_session WHERE token_hash = ?",
                              (token_hash(token),)).fetchone()
            if row is None:
                return None
            if row["expires_at"] < now:
                con.execute("DELETE FROM zugang_session WHERE token_hash = ?",
                            (row["token_hash"],))
                return None
            urow = con.execute("SELECT * FROM zugang_user WHERE id = ?",
                               (row["user_id"],)).fetchone()
            if urow is None:
                return None
            groups = None if row["groups"] is None else json.loads(row["groups"])
            return self._user(con, urow), groups

    def delete_session(self, token: str) -> None:
        with self.tx() as con:
            con.execute("DELETE FROM zugang_session WHERE token_hash = ?", (token_hash(token),))
