import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from app import create_app
from app.database.connection import get_db
from app.extensions import oauth


class GoogleAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        root = Path(self.temp_dir.name)
        self.app = create_app({
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-google-auth",
            "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
            "DATABASE": str(root / "test.db"),
            "DEVICE_STORAGE": str(root / "device_storage"),
            "SESSION_COOKIE_SECURE": False,
            "MOCK_LOCK_ALLOWED_IP": "127.0.0.1",
            "WTF_CSRF_ENABLED": False,
            "GOOGLE_CLIENT_ID": "test-client-id",
            "GOOGLE_CLIENT_SECRET": "test-client-secret",
            "GOOGLE_REDIRECT_URI": (
                "https://example.test/google/callback"
            ),
        })
        self.client = self.app.test_client()

    def callback_with_profile(self, profile):
        with self.app.app_context():
            google = oauth.create_client("google")
            with patch.object(
                google,
                "authorize_access_token",
                return_value={"userinfo": profile},
            ):
                return self.client.get("/google/callback")

    def test_verified_google_account_is_created_once_and_can_sign_in(self):
        profile = {
            "sub": "google-subject-123",
            "email": "phone.user@example.com",
            "email_verified": True,
        }

        first_response = self.callback_with_profile(profile)
        second_response = self.callback_with_profile(profile)

        self.assertEqual(first_response.status_code, 302)
        self.assertEqual(second_response.status_code, 302)
        with self.app.app_context():
            with get_db() as db:
                users = db.execute(
                    "SELECT username, google_sub FROM users"
                ).fetchall()
                events = db.execute(
                    "SELECT action FROM audit_logs ORDER BY id"
                ).fetchall()

        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["google_sub"], profile["sub"])
        self.assertLessEqual(len(users[0]["username"]), 64)
        with self.client.session_transaction() as session:
            self.assertEqual(session["username"], users[0]["username"])
            self.assertTrue(session.permanent)
        self.assertEqual(
            [event["action"] for event in events],
            ["REGISTER_GOOGLE", "LOGIN_GOOGLE"],
        )

    def test_unverified_google_email_cannot_create_an_account(self):
        response = self.callback_with_profile({
            "sub": "google-subject-unverified",
            "email": "unverified@example.com",
            "email_verified": False,
        })

        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            with get_db() as db:
                user_count = db.execute(
                    "SELECT COUNT(*) AS count FROM users"
                ).fetchone()["count"]

        self.assertEqual(user_count, 0)

    def test_google_oauth_requires_all_credentials(self):
        root = Path(self.temp_dir.name) / "incomplete"
        root.mkdir()
        with self.assertRaisesRegex(
            RuntimeError,
            "GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, dan "
            "GOOGLE_REDIRECT_URI harus dikonfigurasi bersama",
        ):
            create_app({
                "SECRET_KEY": "test-secret-key-for-google-auth",
                "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
                "DATABASE": str(root / "test.db"),
                "DEVICE_STORAGE": str(root / "device_storage"),
                "SESSION_COOKIE_SECURE": False,
                "MOCK_LOCK_ALLOWED_IP": "127.0.0.1",
                "GOOGLE_CLIENT_ID": "test-client-id",
                "GOOGLE_CLIENT_SECRET": "",
                "GOOGLE_REDIRECT_URI": "",
            })

    def test_existing_database_is_migrated_for_google_identity(self):
        root = Path(self.temp_dir.name) / "legacy"
        root.mkdir()
        database = root / "legacy.db"
        with sqlite3.connect(database) as connection:
            connection.execute("""
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            connection.execute(
                """
                INSERT INTO users (username, password_hash, created_at)
                VALUES (?, ?, ?)
                """,
                ("existing-user", "existing-hash", "2026-01-01 00:00:00"),
            )
        connection.close()

        migrated_app = create_app({
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-google-auth",
            "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
            "DATABASE": str(database),
            "DEVICE_STORAGE": str(root / "device_storage"),
            "SESSION_COOKIE_SECURE": False,
            "MOCK_LOCK_ALLOWED_IP": "127.0.0.1",
        })
        with migrated_app.app_context():
            with get_db() as db:
                columns = {
                    row["name"]
                    for row in db.execute("PRAGMA table_info(users)").fetchall()
                }
                user = db.execute(
                    "SELECT username, google_sub FROM users"
                ).fetchone()

        self.assertIn("google_sub", columns)
        self.assertEqual(user["username"], "existing-user")
        self.assertIsNone(user["google_sub"])

    def test_google_button_is_hidden_when_oauth_is_not_configured(self):
        root = Path(self.temp_dir.name) / "without-google"
        root.mkdir()
        app = create_app({
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-google-auth",
            "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
            "DATABASE": str(root / "test.db"),
            "DEVICE_STORAGE": str(root / "device_storage"),
            "SESSION_COOKIE_SECURE": False,
            "MOCK_LOCK_ALLOWED_IP": "127.0.0.1",
        })

        response = app.test_client().get("/register")
        callback_response = app.test_client().get("/google/callback")

        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"Daftar dengan Google", response.data)
        self.assertEqual(callback_response.status_code, 302)

    def test_malformed_google_email_cannot_create_an_account(self):
        response = self.callback_with_profile({
            "sub": "google-subject-invalid-email",
            "email": "invalid email@example.com",
            "email_verified": True,
        })

        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            with get_db() as db:
                user_count = db.execute(
                    "SELECT COUNT(*) AS count FROM users"
                ).fetchone()["count"]

        self.assertEqual(user_count, 0)


if __name__ == "__main__":
    unittest.main()
