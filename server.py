import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import smtplib
import ssl
import time
from contextlib import contextmanager
from email.message import EmailMessage
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from http.cookies import CookieError, SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import quote, urlsplit

try:
    import psycopg
    from psycopg.rows import dict_row
except ModuleNotFoundError:
    psycopg = None
    dict_row = None

ROOT = Path(__file__).resolve().parent
DATABASE = Path(os.environ.get(
    "GOLD_FX_DB",
    str(Path.home() / ".gold-fx-demo" / "gold_fx_demo.sqlite3"),
))
SUPABASE_DATABASE_URL = os.environ.get("GOLD_FX_DATABASE_URL", "").strip()
SESSION_COOKIE = "gold_fx_demo_session"
ADMIN_SESSION_COOKIE = "gold_fx_admin_session"
SESSION_SECONDS = 7 * 24 * 60 * 60
ADMIN_SESSION_SECONDS = 8 * 60 * 60
MAX_REQUEST_BYTES = 16 * 1024
MIN_DEMO_TOPUP_CENTS = 300
MAX_AMOUNT_CENTS = 30_000_000
INITIAL_DEMO_BALANCE_CENTS = 1_000_000
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
POSTGRES_ID_TABLES = {
    "admin_audit",
    "admin_users",
    "demo_ledger",
    "demo_withdrawal_requests",
    "support_messages",
    "users",
}
INTEGRITY_ERRORS = (sqlite3.IntegrityError,) + (
    (psycopg.IntegrityError,) if psycopg is not None else ()
)


class PostgresCursor:
    def __init__(self, cursor, lastrowid=None):
        self._cursor = cursor
        self.lastrowid = lastrowid

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class PostgresConnection:
    def __init__(self, connection):
        self._connection = connection

    def execute(self, query, parameters=()):
        if query.strip().upper() == "BEGIN IMMEDIATE":
            cursor = self._connection.execute(
                "SELECT pg_advisory_xact_lock(%s)",
                (7_340_021,),
            )
            cursor.fetchone()
            return PostgresCursor(cursor)

        statement = query.replace("?", "%s")
        insert = re.match(
            r"\s*INSERT\s+INTO\s+(?:public\.)?([a-z_]+)",
            statement,
            re.IGNORECASE,
        )
        returns_id = insert is not None and insert.group(1).lower() in POSTGRES_ID_TABLES
        if returns_id:
            statement = statement.rstrip().rstrip(";") + " RETURNING id"

        cursor = self._connection.execute(statement, parameters)
        lastrowid = cursor.fetchone()["id"] if returns_id else None
        return PostgresCursor(cursor, lastrowid)

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()


def uses_supabase_database(path):
    return bool(SUPABASE_DATABASE_URL) and Path(path) == DATABASE


@contextmanager
def connect_database(path):
    if uses_supabase_database(path):
        if psycopg is None:
            raise RuntimeError(
                "Supabase storage requires psycopg. Install the project requirements."
            )
        connection = psycopg.connect(SUPABASE_DATABASE_URL, row_factory=dict_row)
        try:
            with connection:
                yield PostgresConnection(connection)
        finally:
            if not connection.closed:
                connection.close()
        return

    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_database(path):
    if uses_supabase_database(path):
        with connect_database(path) as connection:
            table = connection.execute(
                "SELECT to_regclass('public.users') AS table_name"
            ).fetchone()
        if table is None or table["table_name"] is None:
            raise RuntimeError(
                "Supabase is reachable but its schema is missing. "
                "Apply supabase_migration.sql before starting Gold FX."
            )
        return

    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with connect_database(path) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                demo_balance_cents INTEGER NOT NULL DEFAULT 1000000,
                created_at INTEGER NOT NULL,
                is_suspended INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS demo_ledger (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                event_type TEXT NOT NULL,
                amount_cents INTEGER NOT NULL,
                balance_after_cents INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS demo_ledger_user_time
                ON demo_ledger(user_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS password_resets (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admin_sessions (
                token_hash TEXT PRIMARY KEY,
                admin_id INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS demo_withdrawal_requests (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                amount_cents INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'rejected')),
                created_at INTEGER NOT NULL,
                reviewed_at INTEGER,
                reviewed_by INTEGER REFERENCES admin_users(id),
                review_note TEXT
            );
            CREATE INDEX IF NOT EXISTS demo_withdrawals_status_time
                ON demo_withdrawal_requests(status, created_at DESC);
            CREATE TABLE IF NOT EXISTS support_messages (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                sender TEXT NOT NULL CHECK(sender IN ('user', 'admin')),
                message TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS support_messages_user_time
                ON support_messages(user_id, id DESC);
            CREATE TABLE IF NOT EXISTS admin_audit (
                id INTEGER PRIMARY KEY,
                admin_id INTEGER NOT NULL REFERENCES admin_users(id),
                action TEXT NOT NULL,
                target_user_id INTEGER REFERENCES users(id),
                detail TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            """
        )
        user_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(users)")
        }
        if "is_suspended" not in user_columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN is_suspended INTEGER NOT NULL DEFAULT 0"
            )


def money_to_cents(value, minimum_cents, maximum_cents):
    if isinstance(value, bool):
        raise ValueError("Enter a valid amount.")
    try:
        amount = Decimal(str(value))
        rounded = amount.quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError):
        raise ValueError("Enter a valid amount.") from None
    if not amount.is_finite() or amount != rounded:
        raise ValueError("Amount must use no more than two decimal places.")
    cents = int(rounded * 100)
    if cents < minimum_cents or cents > maximum_cents:
        raise ValueError("Amount is outside the allowed range.")
    return cents


def signed_money_to_cents(value):
    if isinstance(value, bool):
        raise ValueError("Enter a valid adjustment amount.")
    try:
        amount = Decimal(str(value))
        rounded = amount.quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError):
        raise ValueError("Enter a valid adjustment amount.") from None
    if not amount.is_finite() or amount == 0 or amount != rounded:
        raise ValueError("Adjustment must be non-zero and use no more than two decimals.")
    cents = int(rounded * 100)
    if abs(cents) > MAX_AMOUNT_CENTS:
        raise ValueError("Adjustment is outside the allowed range.")
    return cents


def hash_password(password, salt):
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )


def account_payload(user):
    return {
        "authenticated": True,
        "email": user["email"],
        "demoOnly": True,
        "demoBalance": user["demo_balance_cents"] / 100,
        "realBalance": 0,
    }


class DemoHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, database_path):
        self.database_path = Path(database_path)
        self.auth_attempts = {}
        self.auth_attempts_lock = Lock()
        initialize_database(self.database_path)
        super().__init__(address, DemoRequestHandler)


class DemoRequestHandler(SimpleHTTPRequestHandler):
    server_version = "GoldFXDemo/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
            "img-src 'self' data: https://*.tradingview.com; "
            "frame-src https://s.tradingview.com https://*.tradingview.com; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        )
        super().end_headers()

    def send_json(self, status, payload, cookie=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def send_error_json(self, status, message):
        self.send_json(status, {"error": message})

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid request length.") from None
        if length < 1 or length > MAX_REQUEST_BYTES:
            raise ValueError("Request body is empty or too large.")
        if "application/json" not in self.headers.get("Content-Type", ""):
            raise ValueError("Content-Type must be application/json.")
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError("Request body must be valid JSON.") from None
        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object.")
        return payload

    def session_token(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def auth_rate_limited(self):
        now = time.monotonic()
        client = self.client_address[0]
        with self.server.auth_attempts_lock:
            attempts = [
                attempt
                for attempt in self.server.auth_attempts.get(client, [])
                if now - attempt < 60
            ]
            if len(attempts) >= 10:
                self.server.auth_attempts[client] = attempts
                return True
            attempts.append(now)
            self.server.auth_attempts[client] = attempts
        return False

    def current_user(self, connection):
        token = self.session_token()
        if not token:
            return None
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        row = connection.execute(
            """
            SELECT users.id, users.email, users.demo_balance_cents
            FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.token_hash = ? AND sessions.expires_at > ?
              AND users.is_suspended = 0
            """,
            (token_hash, int(time.time())),
        ).fetchone()
        return row

    def admin_session_token(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        morsel = cookie.get(ADMIN_SESSION_COOKIE)
        return morsel.value if morsel else None

    def current_admin(self, connection):
        token = self.admin_session_token()
        if not token:
            return None
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        return connection.execute(
            """
            SELECT admins.id, admins.email
            FROM admin_sessions
            JOIN admin_users AS admins ON admins.id = admin_sessions.admin_id
            WHERE admin_sessions.token_hash = ? AND admin_sessions.expires_at > ?
            """,
            (token_hash, int(time.time())),
        ).fetchone()

    def make_session(self, connection, user_id):
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires_at = int(time.time()) + SESSION_SECONDS
        connection.execute(
            "INSERT INTO sessions(token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (token_hash, user_id, expires_at),
        )
        cookie = (
            f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; "
            f"Max-Age={SESSION_SECONDS}"
        )
        if os.environ.get("GOLD_FX_COOKIE_SECURE") == "1":
            cookie += "; Secure"
        return cookie

    def clear_session_cookie(self):
        cookie = f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
        if os.environ.get("GOLD_FX_COOKIE_SECURE") == "1":
            cookie += "; Secure"
        return cookie

    def make_admin_session(self, connection, admin_id):
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires_at = int(time.time()) + ADMIN_SESSION_SECONDS
        connection.execute(
            "INSERT INTO admin_sessions(token_hash, admin_id, expires_at) VALUES (?, ?, ?)",
            (token_hash, admin_id, expires_at),
        )
        cookie = (
            f"{ADMIN_SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; "
            f"Max-Age={ADMIN_SESSION_SECONDS}"
        )
        if os.environ.get("GOLD_FX_COOKIE_SECURE") == "1":
            cookie += "; Secure"
        return cookie

    def clear_admin_session_cookie(self):
        cookie = (
            f"{ADMIN_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
        )
        if os.environ.get("GOLD_FX_COOKIE_SECURE") == "1":
            cookie += "; Secure"
        return cookie

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/gold-fx.html")
            self.end_headers()
            return
        if path == "/admin":
            self.send_response(302)
            self.send_header("Location", "/admin.html")
            self.end_headers()
            return
        if path == "/api/admin/me":
            with connect_database(self.server.database_path) as connection:
                admin = self.current_admin(connection)
            self.send_json(
                200,
                {"authenticated": admin is not None, "email": admin["email"] if admin else None},
            )
            return
        if path == "/api/admin/overview":
            self.admin_overview()
            return
        if path == "/api/support/messages":
            self.support_messages()
            return
        if path == "/api/health":
            with connect_database(self.server.database_path) as connection:
                connection.execute("SELECT 1").fetchone()
            self.send_json(
                200,
                {
                    "ok": True,
                    "mode": "demo-only",
                    "storage": (
                        "supabase" if uses_supabase_database(self.server.database_path)
                        else "sqlite"
                    ),
                },
            )
            return
        if path == "/api/me":
            with connect_database(self.server.database_path) as connection:
                user = self.current_user(connection)
                if user is None:
                    self.send_json(
                        200,
                        {
                            "authenticated": False,
                            "demoOnly": True,
                            "demoBalance": INITIAL_DEMO_BALANCE_CENTS / 100,
                            "realBalance": 0,
                        },
                    )
                else:
                    self.send_json(200, account_payload(user))
            return
        if path == "/api/ledger":
            with connect_database(self.server.database_path) as connection:
                user = self.current_user(connection)
                if user is None:
                    self.send_error_json(401, "Sign in to view demo account activity.")
                    return
                rows = connection.execute(
                    """
                    SELECT event_type, amount_cents, balance_after_cents, created_at
                    FROM demo_ledger
                    WHERE user_id = ?
                    ORDER BY id DESC
                    LIMIT 25
                    """,
                    (user["id"],),
                ).fetchall()
                self.send_json(
                    200,
                    {
                        "entries": [
                            {
                                "type": row["event_type"],
                                "amount": row["amount_cents"] / 100,
                                "balanceAfter": row["balance_after_cents"] / 100,
                                "createdAt": row["created_at"],
                            }
                            for row in rows
                        ]
                    },
                )
            return
        if path in {
            "/admin.html",
            "/gold-fx.html",
            "/index.html",
            "/assets/usdt-deposit.jpeg",
            "/assets/btc-deposit.jpeg",
        }:
            super().do_GET()
            return
        self.send_error(404, "Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            payload = self.read_json()
        except ValueError as error:
            self.send_error_json(400, str(error))
            return

        if path == "/api/register":
            self.register(payload)
        elif path == "/api/login":
            self.login(payload)
        elif path == "/api/admin/login":
            self.admin_login(payload)
        elif path == "/api/admin/logout":
            self.admin_logout()
        elif path == "/api/admin/users/adjust-demo-balance":
            self.admin_adjust_demo_balance(payload)
        elif path == "/api/admin/users/suspension":
            self.admin_set_user_suspension(payload)
        elif path == "/api/admin/withdrawals/review":
            self.admin_review_withdrawal(payload)
        elif path == "/api/admin/support/reply":
            self.admin_support_reply(payload)
        elif path == "/api/support/messages":
            self.send_support_message(payload)
        elif path == "/api/password-reset":
            self.request_password_reset(payload)
        elif path == "/api/password-reset/confirm":
            self.confirm_password_reset(payload)
        elif path == "/api/logout":
            self.logout()
        elif path == "/api/demo-topups":
            self.demo_topup(payload)
        elif path == "/api/demo-withdrawals":
            self.demo_withdraw(payload)
        elif path == "/api/demo-trades":
            self.demo_trade(payload)
        else:
            self.send_error_json(404, "Not found")

    def admin_login(self, payload):
        if self.auth_rate_limited():
            self.send_error_json(429, "Too many sign-in attempts. Wait a minute and try again.")
            return
        email = str(payload.get("email", "")).strip().lower()
        password = payload.get("password")
        if not isinstance(password, str) or len(password) > 128:
            self.send_error_json(401, "Email or password is incorrect.")
            return

        with connect_database(self.server.database_path) as connection:
            admin = connection.execute(
                """
                SELECT id, email, password_salt, password_hash
                FROM admin_users WHERE email = ?
                """,
                (email,),
            ).fetchone()
            if admin is None:
                self.send_error_json(401, "Email or password is incorrect.")
                return
            try:
                salt = bytes.fromhex(admin["password_salt"])
                expected_hash = bytes.fromhex(admin["password_hash"])
                submitted_hash = hash_password(password, salt)
            except (ValueError, TypeError):
                self.send_error_json(500, "Admin credentials could not be verified.")
                return
            if not hmac.compare_digest(expected_hash, submitted_hash):
                self.send_error_json(401, "Email or password is incorrect.")
                return

            cookie = self.make_admin_session(connection, admin["id"])
            connection.commit()
        self.send_json(
            200,
            {"authenticated": True, "email": admin["email"]},
            cookie,
        )

    def admin_logout(self):
        token = self.admin_session_token()
        if token:
            token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
            with connect_database(self.server.database_path) as connection:
                connection.execute(
                    "DELETE FROM admin_sessions WHERE token_hash = ?",
                    (token_hash,),
                )
        self.send_json(200, {"ok": True}, self.clear_admin_session_cookie())

    def current_admin_for_post(self):
        with connect_database(self.server.database_path) as connection:
            admin = self.current_admin(connection)
            return dict(admin) if admin is not None else None

    def admin_overview(self):
        with connect_database(self.server.database_path) as connection:
            admin = self.current_admin(connection)
            if admin is None:
                self.send_error_json(401, "Admin sign-in is required.")
                return
            users = connection.execute(
                """
                SELECT id, email, demo_balance_cents, created_at, is_suspended
                FROM users
                ORDER BY id DESC
                LIMIT 250
                """
            ).fetchall()
            withdrawals = connection.execute(
                """
                SELECT requests.id, requests.user_id, users.email,
                       requests.amount_cents, requests.created_at
                FROM demo_withdrawal_requests AS requests
                JOIN users ON users.id = requests.user_id
                WHERE requests.status = 'pending'
                ORDER BY requests.created_at ASC
                LIMIT 100
                """
            ).fetchall()
            messages = connection.execute(
                """
                SELECT messages.id, messages.user_id, users.email,
                       messages.sender, messages.message, messages.created_at
                FROM support_messages AS messages
                JOIN users ON users.id = messages.user_id
                ORDER BY messages.id DESC
                LIMIT 250
                """
            ).fetchall()

        self.send_json(
            200,
            {
                "demoOnly": True,
                "adminEmail": admin["email"],
                "users": [
                    {
                        "id": row["id"],
                        "email": row["email"],
                        "demoBalance": row["demo_balance_cents"] / 100,
                        "createdAt": row["created_at"],
                        "suspended": bool(row["is_suspended"]),
                    }
                    for row in users
                ],
                "pendingWithdrawals": [
                    {
                        "id": row["id"],
                        "userId": row["user_id"],
                        "email": row["email"],
                        "amount": row["amount_cents"] / 100,
                        "createdAt": row["created_at"],
                    }
                    for row in withdrawals
                ],
                "messages": [
                    {
                        "id": row["id"],
                        "userId": row["user_id"],
                        "email": row["email"],
                        "sender": row["sender"],
                        "message": row["message"],
                        "createdAt": row["created_at"],
                    }
                    for row in reversed(messages)
                ],
            },
        )

    def admin_adjust_demo_balance(self, payload):
        admin = self.current_admin_for_post()
        if admin is None:
            self.send_error_json(401, "Admin sign-in is required.")
            return
        try:
            user_id = int(payload.get("userId"))
            adjustment_cents = signed_money_to_cents(payload.get("amount"))
        except (TypeError, ValueError) as error:
            self.send_error_json(400, str(error) or "Enter a valid user and adjustment.")
            return
        reason = str(payload.get("reason", "")).strip()
        if len(reason) < 3 or len(reason) > 240:
            self.send_error_json(400, "Provide a reason between 3 and 240 characters.")
            return

        with connect_database(self.server.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            user = connection.execute(
                "SELECT demo_balance_cents FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if user is None:
                connection.rollback()
                self.send_error_json(404, "User not found.")
                return
            balance_cents = user["demo_balance_cents"] + adjustment_cents
            if balance_cents < 0 or balance_cents > MAX_AMOUNT_CENTS:
                connection.rollback()
                self.send_error_json(400, "Adjustment would put the demo balance outside its allowed range.")
                return
            now = int(time.time())
            connection.execute(
                "UPDATE users SET demo_balance_cents = ? WHERE id = ?",
                (balance_cents, user_id),
            )
            connection.execute(
                """
                INSERT INTO demo_ledger(user_id, event_type, amount_cents,
                                        balance_after_cents, created_at)
                VALUES (?, 'admin_demo_adjustment', ?, ?, ?)
                """,
                (user_id, adjustment_cents, balance_cents, now),
            )
            connection.execute(
                """
                INSERT INTO admin_audit(admin_id, action, target_user_id, detail, created_at)
                VALUES (?, 'demo_balance_adjusted', ?, ?, ?)
                """,
                (
                    admin["id"],
                    user_id,
                    json.dumps(
                        {"amountCents": adjustment_cents, "reason": reason},
                        separators=(",", ":"),
                    ),
                    now,
                ),
            )
            connection.commit()
        self.send_json(
            200,
            {"demoOnly": True, "userId": user_id, "demoBalance": balance_cents / 100},
        )

    def admin_set_user_suspension(self, payload):
        admin = self.current_admin_for_post()
        if admin is None:
            self.send_error_json(401, "Admin sign-in is required.")
            return
        try:
            user_id = int(payload.get("userId"))
        except (TypeError, ValueError):
            self.send_error_json(400, "Enter a valid user.")
            return
        suspended = payload.get("suspended")
        reason = str(payload.get("reason", "")).strip()
        if not isinstance(suspended, bool):
            self.send_error_json(400, "Suspension status must be true or false.")
            return
        if len(reason) < 3 or len(reason) > 240:
            self.send_error_json(400, "Provide a reason between 3 and 240 characters.")
            return

        with connect_database(self.server.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            updated = connection.execute(
                "UPDATE users SET is_suspended = ? WHERE id = ?",
                (int(suspended), user_id),
            )
            if updated.rowcount != 1:
                connection.rollback()
                self.send_error_json(404, "User not found.")
                return
            if suspended:
                connection.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            now = int(time.time())
            connection.execute(
                """
                INSERT INTO admin_audit(admin_id, action, target_user_id, detail, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    admin["id"],
                    "user_suspended" if suspended else "user_reinstated",
                    user_id,
                    reason,
                    now,
                ),
            )
            connection.commit()
        self.send_json(
            200,
            {"userId": user_id, "suspended": suspended},
        )

    def admin_review_withdrawal(self, payload):
        admin = self.current_admin_for_post()
        if admin is None:
            self.send_error_json(401, "Admin sign-in is required.")
            return
        try:
            request_id = int(payload.get("requestId"))
        except (TypeError, ValueError):
            self.send_error_json(400, "Enter a valid withdrawal request.")
            return
        decision = payload.get("decision")
        if decision not in {"approve", "reject"}:
            self.send_error_json(400, "Decision must be approve or reject.")
            return
        note = str(payload.get("note", "")).strip()
        if len(note) > 240:
            self.send_error_json(400, "Review notes must be 240 characters or fewer.")
            return

        with connect_database(self.server.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            request = connection.execute(
                """
                SELECT id, user_id, amount_cents
                FROM demo_withdrawal_requests
                WHERE id = ? AND status = 'pending'
                """,
                (request_id,),
            ).fetchone()
            if request is None:
                connection.rollback()
                self.send_error_json(409, "This request is not pending or no longer exists.")
                return

            now = int(time.time())
            status = "approved" if decision == "approve" else "rejected"
            balance_cents = connection.execute(
                "SELECT demo_balance_cents FROM users WHERE id = ?",
                (request["user_id"],),
            ).fetchone()["demo_balance_cents"]
            if status == "rejected":
                balance_cents += request["amount_cents"]
                connection.execute(
                    "UPDATE users SET demo_balance_cents = ? WHERE id = ?",
                    (balance_cents, request["user_id"]),
                )
                connection.execute(
                    """
                    INSERT INTO demo_ledger(user_id, event_type, amount_cents,
                                            balance_after_cents, created_at)
                    VALUES (?, 'demo_withdrawal_refund', ?, ?, ?)
                    """,
                    (request["user_id"], request["amount_cents"], balance_cents, now),
                )
            connection.execute(
                """
                UPDATE demo_withdrawal_requests
                SET status = ?, reviewed_at = ?, reviewed_by = ?, review_note = ?
                WHERE id = ?
                """,
                (status, now, admin["id"], note, request_id),
            )
            connection.execute(
                """
                INSERT INTO admin_audit(admin_id, action, target_user_id, detail, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    admin["id"],
                    f"demo_withdrawal_{status}",
                    request["user_id"],
                    json.dumps(
                        {"requestId": request_id, "note": note},
                        separators=(",", ":"),
                    ),
                    now,
                ),
            )
            connection.commit()
        self.send_json(
            200,
            {
                "demoOnly": True,
                "requestId": request_id,
                "status": status,
                "demoBalance": balance_cents / 100,
                "message": "Demo request reviewed. No real funds were moved.",
            },
        )

    def support_messages(self):
        with connect_database(self.server.database_path) as connection:
            user = self.current_user(connection)
            if user is None:
                self.send_error_json(401, "Sign in to view support messages.")
                return
            rows = connection.execute(
                """
                SELECT id, sender, message, created_at
                FROM support_messages
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT 100
                """,
                (user["id"],),
            ).fetchall()
        self.send_json(
            200,
            {
                "messages": [
                    {
                        "id": row["id"],
                        "sender": row["sender"],
                        "message": row["message"],
                        "createdAt": row["created_at"],
                    }
                    for row in reversed(rows)
                ]
            },
        )

    def send_support_message(self, payload):
        user = self.current_user_for_post()
        if user is None:
            self.send_error_json(401, "Sign in to contact support.")
            return
        message = payload.get("message")
        if not isinstance(message, str):
            self.send_error_json(400, "Message must be text.")
            return
        message = message.strip()
        if not message or len(message) > 500:
            self.send_error_json(400, "Message must contain 1 to 500 characters.")
            return
        created_at = int(time.time())
        with connect_database(self.server.database_path) as connection:
            cursor = connection.execute(
                """
                INSERT INTO support_messages(user_id, sender, message, created_at)
                VALUES (?, 'user', ?, ?)
                """,
                (user["id"], message, created_at),
            )
        self.send_json(
            201,
            {
                "message": {
                    "id": cursor.lastrowid,
                    "sender": "user",
                    "message": message,
                    "createdAt": created_at,
                }
            },
        )

    def admin_support_reply(self, payload):
        admin = self.current_admin_for_post()
        if admin is None:
            self.send_error_json(401, "Admin sign-in is required.")
            return
        try:
            user_id = int(payload.get("userId"))
        except (TypeError, ValueError):
            self.send_error_json(400, "Enter a valid user.")
            return
        message = payload.get("message")
        if not isinstance(message, str):
            self.send_error_json(400, "Message must be text.")
            return
        message = message.strip()
        if not message or len(message) > 500:
            self.send_error_json(400, "Message must contain 1 to 500 characters.")
            return
        created_at = int(time.time())
        with connect_database(self.server.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute(
                "SELECT 1 FROM users WHERE id = ?",
                (user_id,),
            ).fetchone() is None:
                connection.rollback()
                self.send_error_json(404, "User not found.")
                return
            cursor = connection.execute(
                """
                INSERT INTO support_messages(user_id, sender, message, created_at)
                VALUES (?, 'admin', ?, ?)
                """,
                (user_id, message, created_at),
            )
            connection.execute(
                """
                INSERT INTO admin_audit(admin_id, action, target_user_id, detail, created_at)
                VALUES (?, 'support_reply_sent', ?, ?, ?)
                """,
                (admin["id"], user_id, f"message_id={cursor.lastrowid}", created_at),
            )
            connection.commit()
        self.send_json(
            201,
            {
                "message": {
                    "id": cursor.lastrowid,
                    "sender": "admin",
                    "message": message,
                    "createdAt": created_at,
                }
            },
        )

    def register(self, payload):
        if self.auth_rate_limited():
            self.send_error_json(429, "Too many account attempts. Wait a minute and try again.")
            return
        email = str(payload.get("email", "")).strip().lower()
        password = payload.get("password")
        if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
            self.send_error_json(400, "Enter a valid email address.")
            return
        if not isinstance(password, str) or not 8 <= len(password) <= 128:
            self.send_error_json(400, "Password must be 8–128 characters.")
            return

        salt = secrets.token_bytes(16)
        password_hash = hash_password(password, salt)
        with connect_database(self.server.database_path) as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                cursor = connection.execute(
                    """
                    INSERT INTO users(email, password_salt, password_hash,
                                      demo_balance_cents, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        email,
                        salt.hex(),
                        password_hash.hex(),
                        INITIAL_DEMO_BALANCE_CENTS,
                        int(time.time()),
                    ),
                )
                user_id = cursor.lastrowid
                connection.execute(
                    """
                    INSERT INTO demo_ledger(user_id, event_type, amount_cents,
                                            balance_after_cents, created_at)
                    VALUES (?, 'welcome_demo_credit', ?, ?, ?)
                    """,
                    (
                        user_id,
                        INITIAL_DEMO_BALANCE_CENTS,
                        INITIAL_DEMO_BALANCE_CENTS,
                        int(time.time()),
                    ),
                )
                cookie = self.make_session(connection, user_id)
                connection.commit()
            except INTEGRITY_ERRORS:
                connection.rollback()
                self.send_error_json(409, "An account already exists for this email.")
                return
            user = connection.execute(
                "SELECT id, email, demo_balance_cents FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        self.send_json(201, account_payload(user), cookie)

    def login(self, payload):
        if self.auth_rate_limited():
            self.send_error_json(429, "Too many account attempts. Wait a minute and try again.")
            return
        email = str(payload.get("email", "")).strip().lower()
        password = payload.get("password")
        if not isinstance(password, str) or len(password) > 128:
            self.send_error_json(401, "Email or password is incorrect.")
            return
        with connect_database(self.server.database_path) as connection:
            user = connection.execute(
                """
                SELECT id, email, password_salt, password_hash, demo_balance_cents,
                       is_suspended
                FROM users WHERE email = ?
                """,
                (email,),
            ).fetchone()
            if user is None:
                self.send_error_json(401, "Email or password is incorrect.")
                return
            try:
                salt = bytes.fromhex(user["password_salt"])
                expected_hash = bytes.fromhex(user["password_hash"])
                submitted_hash = hash_password(password, salt)
            except (ValueError, TypeError):
                self.send_error_json(500, "Account credentials could not be verified.")
                return
            if not hmac.compare_digest(expected_hash, submitted_hash):
                self.send_error_json(401, "Email or password is incorrect.")
                return
            if user["is_suspended"]:
                self.send_error_json(403, "This account is suspended. Contact support.")
                return

            connection.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))
            cookie = self.make_session(connection, user["id"])
            connection.commit()
        self.send_json(200, account_payload(user), cookie)

    def request_password_reset(self, payload):
        if self.auth_rate_limited():
            self.send_error_json(429, "Too many account attempts. Wait a minute and try again.")
            return

        email = str(payload.get("email", "")).strip().lower()
        if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
            self.send_error_json(400, "Enter a valid email address.")
            return

        smtp_host = os.environ.get("GOLD_FX_SMTP_HOST")
        smtp_from = os.environ.get("GOLD_FX_SMTP_FROM")
        public_url = (
            os.environ.get("GOLD_FX_PUBLIC_URL")
            or os.environ.get("RENDER_EXTERNAL_URL")
        )
        smtp_user = os.environ.get("GOLD_FX_SMTP_USER")
        smtp_password = os.environ.get("GOLD_FX_SMTP_PASSWORD")
        if (
            not smtp_host
            or not smtp_from
            or not public_url
            or bool(smtp_user) != bool(smtp_password)
        ):
            self.send_error_json(
                503,
                "Password recovery is not configured. Contact the site administrator.",
            )
            return
        try:
            smtp_port = int(os.environ.get("GOLD_FX_SMTP_PORT", "587"))
        except ValueError:
            self.send_error_json(503, "Password recovery email settings are invalid.")
            return

        with connect_database(self.server.database_path) as connection:
            user = connection.execute(
                "SELECT id FROM users WHERE email = ?",
                (email,),
            ).fetchone()
            if user is None:
                self.send_json(
                    200,
                    {"message": "If that email has an account, a reset link will be sent."},
                )
                return

            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
            now = int(time.time())
            connection.execute(
                "DELETE FROM password_resets WHERE user_id = ? OR expires_at <= ?",
                (user["id"], now),
            )
            connection.execute(
                """
                INSERT INTO password_resets(token_hash, user_id, expires_at)
                VALUES (?, ?, ?)
                """,
                (token_hash, user["id"], now + 30 * 60),
            )
            connection.commit()

        reset_url = (
            f"{public_url.rstrip('/')}/gold-fx.html?reset_token={quote(token, safe='')}"
        )
        message = EmailMessage()
        message["Subject"] = "Reset your Gold FX password"
        message["From"] = smtp_from
        message["To"] = email
        message.set_content(
            "Use this link within 30 minutes to set a new password:\n\n"
            f"{reset_url}\n\n"
            "If you did not request this, you can ignore this email."
        )
        try:
            if smtp_port == 465:
                with smtplib.SMTP_SSL(
                    smtp_host,
                    smtp_port,
                    timeout=10,
                    context=ssl.create_default_context(),
                ) as smtp:
                    if smtp_user:
                        smtp.login(smtp_user, smtp_password)
                    smtp.send_message(message)
            else:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as smtp:
                    smtp.starttls(context=ssl.create_default_context())
                    if smtp_user:
                        smtp.login(smtp_user, smtp_password)
                    smtp.send_message(message)
        except (OSError, smtplib.SMTPException) as error:
            print(f"Password reset email could not be sent: {error}")
            with connect_database(self.server.database_path) as connection:
                connection.execute(
                    "DELETE FROM password_resets WHERE token_hash = ?",
                    (token_hash,),
                )
            self.send_error_json(502, "Password reset email could not be sent. Try again later.")
            return

        self.send_json(
            200,
            {"message": "If that email has an account, a reset link will be sent."},
        )

    def confirm_password_reset(self, payload):
        token = payload.get("token")
        password = payload.get("password")
        if not isinstance(token, str) or not 20 <= len(token) <= 128:
            self.send_error_json(400, "This password reset link is invalid or expired.")
            return
        if not isinstance(password, str) or not 8 <= len(password) <= 128:
            self.send_error_json(400, "Password must be 8–128 characters.")
            return

        token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
        now = int(time.time())
        salt = secrets.token_bytes(16)
        password_hash = hash_password(password, salt)
        with connect_database(self.server.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            reset = connection.execute(
                """
                SELECT user_id FROM password_resets
                WHERE token_hash = ? AND expires_at > ?
                """,
                (token_hash, now),
            ).fetchone()
            if reset is None:
                connection.rollback()
                self.send_error_json(400, "This password reset link is invalid or expired.")
                return
            connection.execute(
                """
                UPDATE users
                SET password_salt = ?, password_hash = ?
                WHERE id = ?
                """,
                (salt.hex(), password_hash.hex(), reset["user_id"]),
            )
            connection.execute("DELETE FROM sessions WHERE user_id = ?", (reset["user_id"],))
            connection.execute("DELETE FROM password_resets WHERE user_id = ?", (reset["user_id"],))
            connection.commit()
        self.send_json(200, {"message": "Password updated. You can now sign in."})

    def logout(self):
        token = self.session_token()
        if token:
            token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
            with connect_database(self.server.database_path) as connection:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        self.send_json(200, {"ok": True}, self.clear_session_cookie())

    def demo_topup(self, payload):
        user = self.current_user_for_post()
        if user is None:
            self.send_error_json(401, "Sign in to add demo funds to your account.")
            return
        try:
            amount_cents = money_to_cents(
                payload.get("amount"),
                MIN_DEMO_TOPUP_CENTS,
                MAX_AMOUNT_CENTS,
            )
        except ValueError as error:
            self.send_error_json(400, str(error))
            return

        with connect_database(self.server.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            updated = connection.execute(
                """
                UPDATE users
                SET demo_balance_cents = demo_balance_cents + ?
                WHERE id = ?
                """,
                (amount_cents, user["id"]),
            )
            if updated.rowcount != 1:
                connection.rollback()
                self.send_error_json(401, "Demo account was not found.")
                return
            balance_cents = connection.execute(
                "SELECT demo_balance_cents FROM users WHERE id = ?",
                (user["id"],),
            ).fetchone()["demo_balance_cents"]
            connection.execute(
                """
                INSERT INTO demo_ledger(user_id, event_type, amount_cents,
                                        balance_after_cents, created_at)
                VALUES (?, 'demo_topup', ?, ?, ?)
                """,
                (user["id"], amount_cents, balance_cents, int(time.time())),
            )
            connection.commit()
        self.send_json(
            200,
            {
                "demoOnly": True,
                "credited": amount_cents / 100,
                "demoBalance": balance_cents / 100,
            },
        )

    def demo_withdraw(self, payload):
        user = self.current_user_for_post()
        if user is None:
            self.send_error_json(401, "Sign in to withdraw demo funds.")
            return
        try:
            amount_cents = money_to_cents(payload.get("amount"), 100, MAX_AMOUNT_CENTS)
        except ValueError as error:
            self.send_error_json(400, str(error))
            return

        with connect_database(self.server.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT demo_balance_cents FROM users WHERE id = ?",
                (user["id"],),
            ).fetchone()
            if current is None or amount_cents > current["demo_balance_cents"]:
                connection.rollback()
                self.send_error_json(400, "Insufficient demo balance.")
                return

            balance_cents = current["demo_balance_cents"] - amount_cents
            connection.execute(
                "UPDATE users SET demo_balance_cents = ? WHERE id = ?",
                (balance_cents, user["id"]),
            )
            now = int(time.time())
            request = connection.execute(
                """
                INSERT INTO demo_withdrawal_requests(
                    user_id, amount_cents, status, created_at
                ) VALUES (?, ?, 'pending', ?)
                """,
                (user["id"], amount_cents, now),
            )
            connection.execute(
                """
                INSERT INTO demo_ledger(user_id, event_type, amount_cents,
                                        balance_after_cents, created_at)
                VALUES (?, 'demo_withdrawal_pending', ?, ?, ?)
                """,
                (user["id"], -amount_cents, balance_cents, now),
            )
            connection.commit()

        self.send_json(
            201,
            {
                "demoOnly": True,
                "status": "pending",
                "requestId": request.lastrowid,
                "requested": amount_cents / 100,
                "demoBalance": balance_cents / 100,
                "message": "Demo withdrawal request sent for admin review. No funds are transferred.",
            },
        )

    def demo_trade(self, payload):
        user = self.current_user_for_post()
        if user is None:
            self.send_error_json(401, "Sign in to save demo trades to your account.")
            return
        direction = payload.get("direction")
        if direction not in {"buy", "sell"}:
            self.send_error_json(400, "Trade direction must be buy or sell.")
            return
        try:
            amount_cents = money_to_cents(payload.get("amount"), 100, MAX_AMOUNT_CENTS)
            entry_price = Decimal(str(payload.get("entryPrice")))
            exit_price = Decimal(str(payload.get("exitPrice")))
            if (
                not entry_price.is_finite()
                or not exit_price.is_finite()
                or entry_price <= 0
                or exit_price <= 0
            ):
                raise ValueError("Trade prices must be valid positive numbers.")
        except (ValueError, InvalidOperation):
            self.send_error_json(400, "Enter a valid demo trade.")
            return

        won = (direction == "buy" and exit_price > entry_price) or (
            direction == "sell" and exit_price <= entry_price
        )
        amount_change = (
            int((Decimal(amount_cents) * Decimal("0.8")).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
            if won
            else -amount_cents
        )
        with connect_database(self.server.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT demo_balance_cents FROM users WHERE id = ?",
                (user["id"],),
            ).fetchone()
            if current is None or amount_cents > current["demo_balance_cents"]:
                connection.rollback()
                self.send_error_json(400, "Insufficient demo balance.")
                return
            balance_cents = current["demo_balance_cents"] + amount_change
            connection.execute(
                "UPDATE users SET demo_balance_cents = ? WHERE id = ?",
                (balance_cents, user["id"]),
            )
            connection.execute(
                """
                INSERT INTO demo_ledger(user_id, event_type, amount_cents,
                                        balance_after_cents, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    user["id"],
                    "demo_trade_win" if won else "demo_trade_loss",
                    amount_change,
                    balance_cents,
                    int(time.time()),
                ),
            )
            connection.commit()
        self.send_json(
            200,
            {
                "demoOnly": True,
                "won": won,
                "balanceChange": amount_change / 100,
                "demoBalance": balance_cents / 100,
            },
        )

    def current_user_for_post(self):
        with connect_database(self.server.database_path) as connection:
            user = self.current_user(connection)
            if user is None:
                return None
            return dict(user)

    def log_message(self, format_string, *args):
        super().log_message(format_string, *args)


def create_server(host="127.0.0.1", port=8000, database_path=DATABASE):
    return DemoHTTPServer((host, port), database_path)


def main():
    if (
        os.environ.get("GOLD_FX_REQUIRE_SUPABASE") == "1"
        and not SUPABASE_DATABASE_URL
    ):
        raise SystemExit(
            "GOLD_FX_DATABASE_URL is required when GOLD_FX_REQUIRE_SUPABASE=1."
        )
    default_host = "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1"
    host = os.environ.get("GOLD_FX_HOST", default_host)
    port = int(os.environ.get("GOLD_FX_PORT", os.environ.get("PORT", "8000")))
    server = create_server(host, port, DATABASE)
    print(f"Gold FX demo backend listening at http://{host}:{port}/gold-fx.html")
    storage = (
        "Supabase PostgreSQL"
        if uses_supabase_database(server.database_path)
        else f"SQLite database: {server.database_path}"
    )
    print(f"Demo data storage: {storage}")
    print("Demo credits only; no real deposits or trades are processed.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Gold FX demo backend.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
