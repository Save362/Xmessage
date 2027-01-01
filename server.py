
import os
import sqlite3
import secrets
import hashlib
import hmac
import threading

from datetime import datetime, timezone
from functools import wraps

from flask import Flask, request, jsonify, g
from flask_socketio import SocketIO, join_room, emit

DATABASE_URL = os.getenv("DATABASE_URL")
SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    if DATABASE_URL:
        raise RuntimeError("SECRET_KEY ortam değişkeni ayarlanmamış.")
    SECRET_KEY = "xmessage-local-development-key"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "xmessage.db")

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY

socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode="threading"
)

socket_users = {}
socket_lock = threading.Lock()


# ---------- DATABASE ----------

def get_db():
    if DATABASE_URL:
        import psycopg2
        from psycopg2.extras import RealDictCursor

        url = DATABASE_URL.replace(
            "postgres://", "postgresql://", 1
        )

        return psycopg2.connect(
            url,
            sslmode="require",
            cursor_factory=RealDictCursor
        )

    db = sqlite3.connect(DB_PATH, timeout=20)
    db.row_factory = sqlite3.Row
    return db


def execute(db, sql, params=(), returning=False):
    if DATABASE_URL:
        from psycopg2.extras import RealDictCursor

        cursor = db.cursor(cursor_factory=RealDictCursor)
        sql = sql.replace("?", "%s")

        if returning:
            sql += " RETURNING id"

        cursor.execute(sql, params)

        if returning:
            return cursor.fetchone()["id"]

        return None

    cursor = db.execute(sql, params)

    if returning:
        return cursor.lastrowid

    return None


def one(db, sql, params=()):
    if DATABASE_URL:
        cursor = db.cursor()
        cursor.execute(sql.replace("?", "%s"), params)
        return cursor.fetchone()

    return db.execute(sql, params).fetchone()


def all_rows(db, sql, params=()):
    if DATABASE_URL:
        cursor = db.cursor()
        cursor.execute(sql.replace("?", "%s"), params)
        return cursor.fetchall()

    return db.execute(sql, params).fetchall()


def init_db():
    db = get_db()

    if DATABASE_URL:
        statements = [
            """
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username VARCHAR(24) UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS messages (
                id SERIAL PRIMARY KEY,
                sender_id INTEGER NOT NULL REFERENCES users(id),
                receiver_id INTEGER NOT NULL REFERENCES users(id),
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        ]

        for statement in statements:
            db.cursor().execute(statement)

    else:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

    db.commit()
    db.close()


# ---------- PASSWORDS ----------

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        310000
    ).hex()


def create_token():
    return secrets.token_urlsafe(32)


# ---------- AUTHENTICATION ----------

def get_user_from_token(token):
    if not token:
        return None

    db = get_db()

    try:
        user = one(db, """
            SELECT users.id, users.username
            FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.token = ?
        """, (token,))

        return user
    finally:
        db.close()


def auth_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "")

        if token.startswith("Bearer "):
            token = token[7:]

        user = get_user_from_token(token)

        if not user:
            return jsonify({"error": "Oturum geçersiz."}), 401

        g.user = user
        return func(*args, **kwargs)

    return wrapper


# ---------- HEALTH ----------

@app.route("/")
@app.route("/health")
def health():
    return jsonify({
        "name": "XMessage Server",
        "status": "online"
    })


# ---------- REGISTER ----------

@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    if not 3 <= len(username) <= 24:
        return jsonify({"error": "Kullanıcı adı 3-24 karakter olmalı."}), 400

    if len(password) < 8:
        return jsonify({"error": "Şifre en az 8 karakter olmalı."}), 400

    salt = secrets.token_hex(16)
    password_hash = hash_password(password, salt)
    token = create_token()

    db = get_db()

    try:
        user_id = execute(db, """
            INSERT INTO users
            (username, password_hash, salt, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            password_hash,
            salt,
            datetime.now(timezone.utc).isoformat()
        ), returning=True)

        execute(db, """
            INSERT INTO sessions (token, user_id)
            VALUES (?, ?)
        """, (token, user_id))

        db.commit()

        return jsonify({
            "success": True,
            "token": token,
            "user": {"id": user_id, "username": username}
        })

    except Exception as error:
        db.rollback()
        print("Kayıt hatası:", error)

        return jsonify({
            "error": "Kullanıcı oluşturulamadı. Kullanıcı adı kullanılıyor olabilir."
        }), 400

    finally:
        db.close()


# ---------- LOGIN ----------

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    db = get_db()

    try:
        user = one(db, """
            SELECT * FROM users WHERE username = ?
        """, (username,))

        if not user:
            return jsonify({"error": "Kullanıcı adı veya şifre hatalı."}), 401

        calculated = hash_password(password, user["salt"])

        if not hmac.compare_digest(calculated, user["password_hash"]):
            return jsonify({"error": "Kullanıcı adı veya şifre hatalı."}), 401

        token = create_token()

        execute(db, """
            INSERT INTO sessions (token, user_id)
            VALUES (?, ?)
        """, (token, user["id"]))

        db.commit()

        return jsonify({
            "success": True,
            "token": token,
            "user": {
                "id": user["id"],
                "username": user["username"]
            }
        })

    finally:
        db.close()


# ---------- LOGOUT ----------

@app.route("/api/logout", methods=["POST"])
@auth_required
def logout():
    token = request.headers.get("Authorization", "")

    if token.startswith("Bearer "):
        token = token[7:]

    db = get_db()

    try:
        execute(db, "DELETE FROM sessions WHERE token = ?", (token,))
        db.commit()
        return jsonify({"success": True})
    finally:
        db.close()


# ---------- USERS ----------

@app.route("/api/users")
@auth_required
def users():
    db = get_db()

    try:
        rows = all_rows(db, """
            SELECT id, username
            FROM users
            WHERE id != ?
            ORDER BY username
        """, (g.user["id"],))

        return jsonify([
            {"id": row["id"], "username": row["username"]}
            for row in rows
        ])
    finally:
        db.close()


# ---------- MESSAGE HISTORY ----------

@app.route("/api/messages/<int:other_id>")
@auth_required
def messages(other_id):
    db = get_db()

    try:
        rows = all_rows(db, """
            SELECT id, sender_id, receiver_id, message, created_at
            FROM messages
            WHERE
                (sender_id = ? AND receiver_id = ?)
                OR
                (sender_id = ? AND receiver_id = ?)
            ORDER BY id ASC
            LIMIT 500
        """, (
            g.user["id"], other_id,
            other_id, g.user["id"]
        ))

        return jsonify([dict(row) for row in rows])
    finally:
        db.close()


# ---------- SOCKET CONNECTION ----------

@socketio.on("connect")
def socket_connect(auth=None):
    auth = auth or {}
    user = get_user_from_token(auth.get("token", ""))

    if not user:
        return False

    with socket_lock:
        socket_users[request.sid] = user["id"]

    join_room(f"user_{user['id']}")
    print(f"[XMessage] {user['username']} bağlandı.")


@socketio.on("disconnect")
def socket_disconnect(reason=None):
    with socket_lock:
        user_id = socket_users.pop(request.sid, None)

    if user_id:
        print("[XMessage] Bağlantı kesildi:", user_id)


# ---------- SEND MESSAGE ----------

@socketio.on("send_message")
def send_message(data):
    if not isinstance(data, dict):
        return

    with socket_lock:
        sender_id = socket_users.get(request.sid)

    if not sender_id:
        return

    try:
        receiver_id = int(data.get("receiver_id"))
    except (TypeError, ValueError):
        return

    message = str(data.get("message", "")).strip()

    if not message or len(message) > 4000:
        return

    db = get_db()

    try:
        receiver = one(
            db,
            "SELECT id FROM users WHERE id = ?",
            (receiver_id,)
        )

        if not receiver or receiver_id == sender_id:
            return

        created_at = datetime.now(timezone.utc).isoformat()

        message_id = execute(db, """
            INSERT INTO messages
            (sender_id, receiver_id, message, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            sender_id,
            receiver_id,
            message,
            created_at
        ), returning=True)

        db.commit()

        payload = {
            "id": message_id,
            "sender_id": sender_id,
            "receiver_id": receiver_id,
            "message": message,
            "created_at": created_at
        }

        emit("new_message", payload, room=f"user_{sender_id}")
        emit("new_message", payload, room=f"user_{receiver_id}")

    finally:
        db.close()


# ---------- STARTUP ----------

if __name__ == "__main__":
    init_db()

    port = int(os.environ.get("PORT", 5000))

    socketio.run(
        app,
        host="0.0.0.0",
        port=port,
        debug=False,
        allow_unsafe_werkzeug=True
    )
