import os
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

import server
from reset_admin_password import reset_admin_password
from server import create_server


class DemoBackendTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database_path = Path(self.temp_dir.name) / "test.sqlite3"
        self.server = create_server("127.0.0.1", 0, database_path)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp_dir.cleanup()

    def request(self, path, method="GET", payload=None, cookie=None):
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        request = Request(
            self.base_url + path,
            data=body,
            headers=headers,
            method=method,
        )
        try:
            response = urlopen(request, timeout=3)
        except HTTPError as error:
            response = error
        with response:
            return (
                response.status,
                json.loads(response.read().decode("utf-8")),
                response.headers.get("Set-Cookie"),
            )

    def register(self):
        status, result, set_cookie = self.request(
            "/api/register",
            "POST",
            {"email": "demo@example.com", "password": "valid-password"},
        )
        self.assertEqual(status, 201)
        return result, set_cookie.split(";", 1)[0]

    def create_admin(self):
        email = "admin@example.com"
        salt = b"admin-test-salt"
        password = "valid-admin-password"
        with server.connect_database(self.server.database_path) as connection:
            connection.execute(
                """
                INSERT INTO admin_users(email, password_salt, password_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    email,
                    salt.hex(),
                    server.hash_password(password, salt).hex(),
                    int(server.time.time()),
                ),
            )
        status, result, set_cookie = self.request(
            "/api/admin/login",
            "POST",
            {"email": email, "password": password},
        )
        self.assertEqual(status, 200)
        return result, set_cookie.split(";", 1)[0]

    def test_registration_creates_persistent_demo_account(self):
        account, cookie = self.register()
        self.assertTrue(account["demoOnly"])
        self.assertEqual(account["demoBalance"], 10000)

        status, signed_in, _ = self.request("/api/me", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(signed_in["email"], "demo@example.com")
        self.assertEqual(signed_in["demoBalance"], 10000)

    def test_demo_topup_requires_login_and_three_dollar_minimum(self):
        status, _, _ = self.request(
            "/api/demo-topups",
            "POST",
            {"amount": 3},
        )
        self.assertEqual(status, 401)

        _, cookie = self.register()
        status, _, _ = self.request(
            "/api/demo-topups",
            "POST",
            {"amount": 2.99},
            cookie,
        )
        self.assertEqual(status, 400)

        status, result, _ = self.request(
            "/api/demo-topups",
            "POST",
            {"amount": 3},
            cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["credited"], 3)
        self.assertEqual(result["demoBalance"], 10003)

        status, ledger, _ = self.request("/api/ledger", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(ledger["entries"][0]["type"], "demo_topup")

    def test_demo_trade_settlement_updates_server_balance(self):
        _, cookie = self.register()
        status, result, _ = self.request(
            "/api/demo-trades",
            "POST",
            {
                "direction": "buy",
                "amount": 1,
                "entryPrice": 3769.806,
                "exitPrice": 3770.0,
            },
            cookie,
        )
        self.assertEqual(status, 200)
        self.assertTrue(result["won"])
        self.assertEqual(result["demoBalance"], 10000.8)

    def test_admin_can_adjust_demo_balance_with_audit_ledger_entry(self):
        _, user_cookie = self.register()
        status, _, _ = self.request("/api/admin/overview")
        self.assertEqual(status, 401)

        _, admin_cookie = self.create_admin()
        status, overview, _ = self.request("/api/admin/overview", cookie=admin_cookie)
        self.assertEqual(status, 200)
        self.assertEqual(len(overview["users"]), 1)

        status, adjusted, _ = self.request(
            "/api/admin/users/adjust-demo-balance",
            "POST",
            {"userId": overview["users"][0]["id"], "amount": "25.50", "reason": "Test adjustment"},
            admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(adjusted["demoBalance"], 10025.5)

        status, ledger, _ = self.request("/api/ledger", cookie=user_cookie)
        self.assertEqual(status, 200)
        self.assertEqual(ledger["entries"][0]["type"], "admin_demo_adjustment")
        self.assertEqual(ledger["entries"][0]["amount"], 25.5)

    def test_reset_admin_password_revokes_existing_admin_sessions(self):
        _, old_cookie = self.create_admin()
        self.assertTrue(
            reset_admin_password(
                "admin@example.com",
                "new-valid-admin-password",
                self.server.database_path,
            )
        )

        status, _, _ = self.request("/api/admin/overview", cookie=old_cookie)
        self.assertEqual(status, 401)
        status, _, new_cookie = self.request(
            "/api/admin/login",
            "POST",
            {
                "email": "admin@example.com",
                "password": "new-valid-admin-password",
            },
        )
        self.assertEqual(status, 200)
        self.assertIsNotNone(new_cookie)

    def test_admin_suspension_revokes_user_sessions(self):
        _, user_cookie = self.register()
        _, admin_cookie = self.create_admin()
        status, overview, _ = self.request("/api/admin/overview", cookie=admin_cookie)
        self.assertEqual(status, 200)
        user_id = overview["users"][0]["id"]

        status, result, _ = self.request(
            "/api/admin/users/suspension",
            "POST",
            {"userId": user_id, "suspended": True, "reason": "Test suspension"},
            admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertTrue(result["suspended"])
        status, account, _ = self.request("/api/me", cookie=user_cookie)
        self.assertFalse(account["authenticated"])

        status, _, _ = self.request(
            "/api/login",
            "POST",
            {"email": "demo@example.com", "password": "valid-password"},
        )
        self.assertEqual(status, 403)

    def test_demo_withdrawal_requires_admin_review_and_rejection_refunds_balance(self):
        account, user_cookie = self.register()
        self.register_cookie = user_cookie
        _, admin_cookie = self.create_admin()

        status, request, _ = self.request(
            "/api/demo-withdrawals",
            "POST",
            {"amount": 25},
            user_cookie,
        )
        self.assertEqual(status, 201)
        self.assertEqual(request["status"], "pending")
        self.assertEqual(request["demoBalance"], 9975)

        status, overview, _ = self.request("/api/admin/overview", cookie=admin_cookie)
        self.assertEqual(status, 200)
        pending = overview["pendingWithdrawals"][0]
        self.assertEqual(pending["amount"], 25)

        status, reviewed, _ = self.request(
            "/api/admin/withdrawals/review",
            "POST",
            {"requestId": pending["id"], "decision": "reject", "note": "Demo review"},
            admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(reviewed["status"], "rejected")
        self.assertEqual(reviewed["demoBalance"], account["demoBalance"])

        status, _, _ = self.request(
            "/api/admin/withdrawals/review",
            "POST",
            {"requestId": pending["id"], "decision": "approve"},
            admin_cookie,
        )
        self.assertEqual(status, 409)

    def test_support_chat_persists_user_message_and_admin_reply(self):
        _, user_cookie = self.register()
        _, admin_cookie = self.create_admin()
        status, sent, _ = self.request(
            "/api/support/messages",
            "POST",
            {"message": "I need help with my demo account."},
            user_cookie,
        )
        self.assertEqual(status, 201)
        self.assertEqual(sent["message"]["sender"], "user")

        status, overview, _ = self.request("/api/admin/overview", cookie=admin_cookie)
        self.assertEqual(status, 200)
        self.assertEqual(overview["messages"][0]["message"], "I need help with my demo account.")
        user_id = overview["messages"][0]["userId"]
        status, reply, _ = self.request(
            "/api/admin/support/reply",
            "POST",
            {"userId": user_id, "message": "We can help with that."},
            admin_cookie,
        )
        self.assertEqual(status, 201)
        self.assertEqual(reply["message"]["sender"], "admin")
        status, conversation, _ = self.request("/api/support/messages", cookie=user_cookie)
        self.assertEqual(status, 200)
        self.assertEqual([item["sender"] for item in conversation["messages"]], ["user", "admin"])

    def test_duplicate_accounts_are_rejected(self):
        self.register()
        status, result, _ = self.request(
            "/api/register",
            "POST",
            {"email": "demo@example.com", "password": "valid-password"},
        )
        self.assertEqual(status, 409)
        self.assertIn("already exists", result["error"])

    def test_password_reset_invalidates_old_password_and_session(self):
        _, old_cookie = self.register()
        mail = []
        smtp_context = unittest.mock.MagicMock()
        smtp_context.__enter__.return_value = smtp_context
        smtp_context.send_message.side_effect = lambda message: mail.append(message)

        with patch.dict(
            os.environ,
            {
                "GOLD_FX_SMTP_HOST": "smtp.example.test",
                "GOLD_FX_SMTP_PORT": "587",
                "GOLD_FX_SMTP_FROM": "support@example.test",
                "GOLD_FX_SMTP_USER": "mailer",
                "GOLD_FX_SMTP_PASSWORD": "test-password",
                "GOLD_FX_PUBLIC_URL": "https://gold.example.test",
            },
        ), patch.object(server.smtplib, "SMTP", return_value=smtp_context):
            status, result, _ = self.request(
                "/api/password-reset",
                "POST",
                {"email": "demo@example.com"},
            )
        self.assertEqual(status, 200)
        self.assertIn("reset link", result["message"])
        self.assertEqual(len(mail), 1)

        match = re.search(r"reset_token=([A-Za-z0-9_-]+)", mail[0].get_content())
        self.assertIsNotNone(match)
        status, result, _ = self.request(
            "/api/password-reset/confirm",
            "POST",
            {"token": match.group(1), "password": "new-valid-password"},
        )
        self.assertEqual(status, 200)

        status, _, _ = self.request(
            "/api/login",
            "POST",
            {"email": "demo@example.com", "password": "valid-password"},
        )
        self.assertEqual(status, 401)
        status, _, _ = self.request(
            "/api/login",
            "POST",
            {"email": "demo@example.com", "password": "new-valid-password"},
        )
        self.assertEqual(status, 200)
        status, account, _ = self.request("/api/me", cookie=old_cookie)
        self.assertFalse(account["authenticated"])


if __name__ == "__main__":
    unittest.main()
