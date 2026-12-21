import os
import re
import sqlite3
import datetime
import hashlib
import hmac
import secrets
from functools import wraps
from flask import Flask, request, jsonify, g
from flask_cors import CORS
import jwt

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "dev-secret-key-change-in-production-9f8e7d")
DB_PATH = os.environ.get("AUTH_DB_PATH", os.path.join(os.path.dirname(__file__), "auth.db"))
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 30
ACCESS_TOKEN_MINUTES = 60
REMEMBER_TOKEN_DAYS = 7

EMAIL_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def hash_password(password: str, salt: str = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected_hex = stored_hash.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return hmac.compare_digest(dk.hex(), expected_hex)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            password_hash TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT DEFAULT NULL,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            event TEXT NOT NULL,
            ip_address TEXT,
            timestamp TEXT NOT NULL
        )
    """)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    seed_users = [
        ("admin@example.com", "Admin User", "admin", hash_password("Admin@123"), now),
        ("user@example.com", "Standard User", "user", hash_password("User@123"), now),
    ]
    for email, name, role, pw_hash, ts in seed_users:
        cur.execute(
            "INSERT OR IGNORE INTO users (email, name, role, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            (email, name, role, pw_hash, ts),
        )
    conn.commit()
    conn.close()


def log_audit(email: str, event: str):
    db = get_db()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    ip = request.remote_addr or "unknown"
    db.execute(
        "INSERT INTO audit_logs (email, event, ip_address, timestamp) VALUES (?, ?, ?, ?)",
        (email, event, ip, now),
    )
    db.commit()


def create_token(user_row, remember_me: bool = False) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    exp = now + (datetime.timedelta(days=REMEMBER_TOKEN_DAYS) if remember_me else datetime.timedelta(minutes=ACCESS_TOKEN_MINUTES))
    payload = {
        "sub": str(user_row["id"]),
        "email": user_row["email"],
        "name": user_row["name"],
        "role": user_row["role"],
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401
        token = auth_header.split(" ", 1)[1].strip()
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Session expired. Please sign in again."}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid authentication token."}), 401
        g.current_user = payload
        return f(*args, **kwargs)
    return decorated


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "auth-backend"}), 200


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    remember_me = bool(data.get("rememberMe", False))

    if not email:
        return jsonify({"error": "Email address is required."}), 400
    if not EMAIL_REGEX.match(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    if not password:
        return jsonify({"error": "Password is required."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    now = datetime.datetime.now(datetime.timezone.utc)

    if not user:
        log_audit(email, "LOGIN_FAILED_UNKNOWN_USER")
        return jsonify({"error": "Invalid email or password."}), 401

    if user["locked_until"]:
        locked_dt = datetime.datetime.fromisoformat(user["locked_until"])
        if now < locked_dt:
            remaining = int((locked_dt - now).total_seconds()) + 1
            return jsonify({
                "error": f"Account temporarily locked. Try again in {remaining}s.",
                "locked": True,
                "remainingSeconds": remaining
            }), 429
        else:
            db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (user["id"],))
            db.commit()
            user = db.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()

    if not verify_password(password, user["password_hash"]):
        new_attempts = user["failed_attempts"] + 1
        if new_attempts >= MAX_FAILED_ATTEMPTS:
            locked_until = (now + datetime.timedelta(seconds=LOCKOUT_SECONDS)).isoformat()
            db.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                (new_attempts, locked_until, user["id"]),
            )
            db.commit()
            log_audit(email, "ACCOUNT_LOCKED")
            return jsonify({
                "error": f"Too many failed attempts. Account locked for {LOCKOUT_SECONDS}s.",
                "locked": True,
                "remainingSeconds": LOCKOUT_SECONDS
            }), 429
        else:
            db.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (new_attempts, user["id"]))
            db.commit()
            attempts_left = MAX_FAILED_ATTEMPTS - new_attempts
            log_audit(email, f"LOGIN_FAILED_ATTEMPT_{new_attempts}")
            return jsonify({
                "error": f"Invalid email or password. {attempts_left} attempt(s) remaining.",
                "attemptsRemaining": attempts_left
            }), 401

    db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (user["id"],))
    db.commit()
    token = create_token(user, remember_me=remember_me)
    log_audit(email, "LOGIN_SUCCESS")
    return jsonify({
        "token": token,
        "rememberMe": remember_me,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "name": user["name"],
            "role": user["role"],
        }
    }), 200


@app.route("/api/auth/me", methods=["GET"])
@token_required
def get_me():
    return jsonify({"user": g.current_user}), 200


@app.route("/api/auth/logout", methods=["POST"])
@token_required
def logout():
    log_audit(g.current_user["email"], "LOGOUT_SUCCESS")
    return jsonify({"message": "Logged out successfully."}), 200


@app.route("/api/auth/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    if not email or not EMAIL_REGEX.match(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    log_audit(email, "PASSWORD_RESET_REQUESTED")
    return jsonify({
        "message": f"If an account exists for {email}, a password reset link has been sent."
    }), 200


@app.route("/api/dashboard/summary", methods=["GET"])
@token_required
def dashboard_summary():
    db = get_db()
    role = g.current_user["role"]
    recent_logs = db.execute(
        "SELECT email, event, ip_address, timestamp FROM audit_logs ORDER BY id DESC LIMIT 10"
    ).fetchall()
    logs_list = [dict(row) for row in recent_logs]
    if role == "admin":
        total_users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        return jsonify({
            "role": "admin",
            "metrics": {
                "totalUsers": total_users,
                "activeSessions": 42,
                "securityScore": "98%",
                "failedLogins24h": 3,
            },
            "auditLogs": logs_list,
        }), 200
    else:
        return jsonify({
            "role": "user",
            "metrics": {
                "activeSessions": 1,
                "securityScore": "95%",
                "lastLogin": logs_list[0]["timestamp"] if logs_list else None,
            },
            "auditLogs": [l for l in logs_list if l["email"] == g.current_user["email"]][:5],
        }), 200


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
