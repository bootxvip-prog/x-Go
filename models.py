from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from flask import current_app, g
from flask_login import UserMixin
from werkzeug.security import generate_password_hash


class User(UserMixin):
    def __init__(self, row: sqlite3.Row):
        self.id = int(row["id"])
        self.username = row["username"]
        self.display_name = row["display_name"]
        self.password_hash = row["password_hash"]
        self.about = row["about"]
        self.status_text = row["status_text"]
        self.avatar_path = row["avatar_path"]
        self.session_version = int(row["session_version"])
        self.last_seen_at = row["last_seen_at"]


SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    about TEXT NOT NULL DEFAULT '',
    status_text TEXT NOT NULL DEFAULT '',
    avatar_path TEXT,
    session_version INTEGER NOT NULL DEFAULT 1,
    last_seen_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS user_settings (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    profile_visibility TEXT NOT NULL DEFAULT 'everyone'
        CHECK(profile_visibility IN ('everyone', 'friends', 'nobody')),
    last_seen_visibility TEXT NOT NULL DEFAULT 'everyone'
        CHECK(last_seen_visibility IN ('everyone', 'friends', 'nobody')),
    status_audience TEXT NOT NULL DEFAULT 'friends'
        CHECK(status_audience IN ('everyone', 'friends', 'nobody')),
    message_policy TEXT NOT NULL DEFAULT 'friends'
        CHECK(message_policy IN ('everyone', 'friends')),
    notifications_enabled INTEGER NOT NULL DEFAULT 1 CHECK(notifications_enabled IN (0, 1)),
    notification_sound INTEGER NOT NULL DEFAULT 1 CHECK(notification_sound IN (0, 1)),
    notification_vibration INTEGER NOT NULL DEFAULT 0 CHECK(notification_vibration IN (0, 1)),
    desktop_notifications INTEGER NOT NULL DEFAULT 0 CHECK(desktop_notifications IN (0, 1)),
    notification_preview INTEGER NOT NULL DEFAULT 1 CHECK(notification_preview IN (0, 1)),
    wallpaper TEXT NOT NULL DEFAULT 'default'
        CHECK(wallpaper IN ('default', 'plain', 'nature', 'dark')),
    font_size INTEGER NOT NULL DEFAULT 16 CHECK(font_size BETWEEN 13 AND 22),
    theme TEXT NOT NULL DEFAULT 'light' CHECK(theme IN ('light', 'dark', 'system')),
    language TEXT NOT NULL DEFAULT 'ar' CHECK(language IN ('ar', 'en')),
    auto_download TEXT NOT NULL DEFAULT 'wifi'
        CHECK(auto_download IN ('always', 'wifi', 'never')),
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS friend_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    receiver_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('pending', 'accepted', 'rejected')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(sender_id, receiver_id),
    CHECK(sender_id != receiver_id)
);
CREATE TABLE IF NOT EXISTS friendships (
    user_low INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_high INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(user_low, user_high),
    CHECK(user_low < user_high)
);
CREATE TABLE IF NOT EXISTS blocks (
    blocker_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blocked_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(blocker_id, blocked_id),
    CHECK(blocker_id != blocked_id)
);
CREATE TABLE IF NOT EXISTS conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_low INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_high INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_low, user_high),
    CHECK(user_low < user_high)
);
CREATE TABLE IF NOT EXISTS chat_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    invite_token TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS group_members (
    group_id INTEGER NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'member')),
    is_muted INTEGER NOT NULL DEFAULT 0 CHECK(is_muted IN (0, 1)),
    joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(group_id, user_id)
);
CREATE TABLE IF NOT EXISTS media_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    conversation_id INTEGER REFERENCES conversations(id) ON DELETE CASCADE,
    group_id INTEGER REFERENCES chat_groups(id) ON DELETE CASCADE,
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL UNIQUE,
    mime_type TEXT NOT NULL,
    byte_size INTEGER NOT NULL CHECK(byte_size > 0),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK((conversation_id IS NOT NULL) != (group_id IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    media_file_id INTEGER REFERENCES media_files(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    delivered_at TEXT,
    read_at TEXT
);
CREATE TABLE IF NOT EXISTS statuses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS status_views (
    status_id INTEGER NOT NULL REFERENCES statuses(id) ON DELETE CASCADE,
    viewer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    viewed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(status_id, viewer_id)
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    read_at TEXT
);
CREATE TABLE IF NOT EXISTS group_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body TEXT NOT NULL DEFAULT '',
    media_file_id INTEGER REFERENCES media_files(id) ON DELETE SET NULL,
    reply_to_id INTEGER REFERENCES group_messages(id) ON DELETE SET NULL,
    is_pinned INTEGER NOT NULL DEFAULT 0 CHECK(is_pinned IN (0, 1)),
    deleted_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK(length(body) <= 5000)
);
CREATE TABLE IF NOT EXISTS calls (
    id TEXT PRIMARY KEY,
    conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    caller_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('audio', 'video')),
    status TEXT NOT NULL CHECK(status IN ('ringing', 'active', 'missed', 'declined', 'cancelled', 'completed')),
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    answered_at TEXT,
    ended_at TEXT,
    duration_seconds INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS socket_connections (
    sid TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    connected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_friend_requests_receiver
    ON friend_requests(receiver_id, status);
CREATE INDEX IF NOT EXISTS idx_messages_conversation
    ON messages(conversation_id, id);
CREATE INDEX IF NOT EXISTS idx_statuses_expiry ON statuses(expires_at);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, read_at, id);
CREATE INDEX IF NOT EXISTS idx_group_messages ON group_messages(group_id, id);
CREATE INDEX IF NOT EXISTS idx_group_members_user ON group_members(user_id, group_id);
CREATE INDEX IF NOT EXISTS idx_calls_people ON calls(caller_id, recipient_id, started_at);
CREATE INDEX IF NOT EXISTS idx_calls_active_caller
    ON calls(caller_id, recipient_id) WHERE status IN ('ringing', 'active');
CREATE INDEX IF NOT EXISTS idx_calls_active_recipient
    ON calls(recipient_id, caller_id) WHERE status IN ('ringing', 'active');
CREATE INDEX IF NOT EXISTS idx_socket_connections_user
    ON socket_connections(user_id);
"""

def connect_db(database: str) -> sqlite3.Connection:
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    return connection


def init_db(app: Any) -> None:
    database = app.config["DATABASE"]
    Path(database).parent.mkdir(parents=True, exist_ok=True)
    connection = connect_db(database)
    try:
        connection.executescript(SCHEMA)
        user_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(users)")
        }
        for column, definition in (
            ("status_text", "TEXT NOT NULL DEFAULT ''"),
            ("avatar_path", "TEXT"),
            ("session_version", "INTEGER NOT NULL DEFAULT 1"),
            ("last_seen_at", "TEXT"),
        ):
            if column not in user_columns:
                connection.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")
        message_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(messages)")
        }
        if "media_file_id" not in message_columns:
            connection.execute(
                "ALTER TABLE messages ADD COLUMN media_file_id INTEGER REFERENCES media_files(id) ON DELETE SET NULL"
            )
        connection.execute(
            """INSERT OR IGNORE INTO user_settings (user_id)
               SELECT id FROM users"""
        )
        connection.commit()
    finally:
        connection.close()


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect_db(current_app.config["DATABASE"])
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def create_user(username: str, display_name: str, password: str) -> User:
    db = get_db()
    cursor = db.execute(
        "INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, ?)",
        (
            username,
            display_name,
            generate_password_hash(password, method="pbkdf2:sha256:600000"),
        ),
    )
    db.execute("INSERT INTO user_settings (user_id) VALUES (?)", (cursor.lastrowid,))
    db.commit()
    return get_user(cursor.lastrowid)


def get_user(user_id: int | None) -> User | None:
    if user_id is None:
        return None
    row = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return User(row) if row else None


def get_user_by_username(username: str) -> User | None:
    row = get_db().execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    return User(row) if row else None


def get_user_settings(user_id: int) -> sqlite3.Row:
    db = get_db()
    db.execute(
        "INSERT OR IGNORE INTO user_settings (user_id) VALUES (?)", (user_id,)
    )
    db.commit()
    return db.execute(
        "SELECT * FROM user_settings WHERE user_id = ?", (user_id,)
    ).fetchone()


def create_notification(
    db: sqlite3.Connection, user_id: int, actor_id: int | None, kind: str, message: str
) -> int:
    cursor = db.execute(
        """INSERT INTO notifications (user_id, actor_id, kind, message)
           VALUES (?, ?, ?, ?)""",
        (user_id, actor_id, kind, message),
    )
    db.commit()
    return int(cursor.lastrowid)


def user_is_friend(db: sqlite3.Connection, first_id: int, second_id: int) -> bool:
    low, high = sorted((first_id, second_id))
    return (
        db.execute(
            "SELECT 1 FROM friendships WHERE user_low = ? AND user_high = ?",
            (low, high),
        ).fetchone()
        is not None
    )


def user_is_blocked(db: sqlite3.Connection, blocker_id: int, blocked_id: int) -> bool:
    return (
        db.execute(
            "SELECT 1 FROM blocks WHERE blocker_id = ? AND blocked_id = ?",
            (blocker_id, blocked_id),
        ).fetchone()
        is not None
    )


def set_friend_request(sender_id: int, receiver_id: int, status: str) -> None:
    db = get_db()
    if status == "accepted":
        low, high = sorted((sender_id, receiver_id))
        db.execute(
            "INSERT OR IGNORE INTO friendships (user_low, user_high) VALUES (?, ?)",
            (low, high),
        )
    db.execute(
        """INSERT INTO friend_requests (sender_id, receiver_id, status)
           VALUES (?, ?, ?)
           ON CONFLICT(sender_id, receiver_id) DO UPDATE SET
               status = excluded.status, created_at = CURRENT_TIMESTAMP""",
        (sender_id, receiver_id, status),
    )
    db.commit()


def list_friends(user_id: int) -> list[sqlite3.Row]:
    return get_db().execute(
        """SELECT u.id, u.username, u.display_name, u.about, u.avatar_path,
                  EXISTS(SELECT 1 FROM socket_connections c WHERE c.user_id = u.id)
                      AS is_online
           FROM friendships f
           JOIN users u ON u.id = CASE
               WHEN f.user_low = ? THEN f.user_high ELSE f.user_low END
           WHERE f.user_low = ? OR f.user_high = ?
           ORDER BY u.display_name COLLATE NOCASE""",
        (user_id, user_id, user_id),
    ).fetchall()


def list_pending_requests(user_id: int) -> list[sqlite3.Row]:
    return get_db().execute(
        """SELECT r.sender_id AS id, u.username, u.display_name, u.about,
                  r.created_at
           FROM friend_requests r JOIN users u ON u.id = r.sender_id
           WHERE r.receiver_id = ? AND r.status = 'pending'
           ORDER BY r.created_at DESC""",
        (user_id,),
    ).fetchall()


def create_conversation(
    db: sqlite3.Connection, first_id: int, second_id: int
) -> int:
    low, high = sorted((first_id, second_id))
    db.execute(
        "INSERT OR IGNORE INTO conversations (user_low, user_high) VALUES (?, ?)",
        (low, high),
    )
    row = db.execute(
        "SELECT id FROM conversations WHERE user_low = ? AND user_high = ?",
        (low, high),
    ).fetchone()
    db.commit()
    return int(row["id"])


def get_conversation(
    db: sqlite3.Connection, conversation_id: int
) -> sqlite3.Row | None:
    return db.execute(
        "SELECT * FROM conversations WHERE id = ?", (conversation_id,)
    ).fetchone()


def record_message(
    db: sqlite3.Connection,
    conversation_id: int,
    sender_id: int,
    body: str,
    media_file_id: int | None = None,
) -> sqlite3.Row:
    cursor = db.execute(
        """INSERT INTO messages (conversation_id, sender_id, body, media_file_id)
           VALUES (?, ?, ?, ?)""",
        (conversation_id, sender_id, body, media_file_id),
    )
    db.commit()
    return db.execute(
        """SELECT id, conversation_id, sender_id, body, media_file_id, created_at
           FROM messages WHERE id = ?""",
        (cursor.lastrowid,),
    ).fetchone()


def register_close_db(app: Any) -> None:
    app.teardown_appcontext(close_db)
