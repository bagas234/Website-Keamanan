import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from app import create_app
from app.services.file_protection import _resolve_within
from config import _get_instance_dir


class SecurityConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.app = self.create_test_app(csrf_enabled=False)
        self.client = self.app.test_client()

    def create_test_app(self, csrf_enabled, extra_config=None):
        root = Path(self.temp_dir.name)
        config = {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-security-checks",
            "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
            "DATABASE": str(root / "test.db"),
            "DEVICE_STORAGE": str(root / "device_storage"),
            "SESSION_COOKIE_SECURE": False,
            "WTF_CSRF_ENABLED": csrf_enabled,
        }
        if extra_config:
            config.update(extra_config)
        return create_app(config)

    def test_vercel_instance_directory_uses_temporary_storage(self):
        with patch.dict(os.environ, {"VERCEL": "1"}):
            with patch("config.tempfile.gettempdir", return_value=self.temp_dir.name):
                instance_dir = _get_instance_dir()

        self.assertEqual(
            instance_dir,
            str(Path(self.temp_dir.name) / "mock-lock-system"),
        )

    def test_security_headers_are_set(self):
        response = self.client.get("/login")

        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "same-origin")

    def test_application_accepts_requests_from_any_client_ip(self):
        for client_ip in ("192.168.0.154", "203.0.113.45", "invalid-ip"):
            with self.subTest(client_ip=client_ip):
                response = self.client.get(
                    "/login",
                    environ_base={"REMOTE_ADDR": client_ip},
                )

                self.assertEqual(response.status_code, 200)

    def test_firewall_rejects_non_form_post_content_types(self):
        response = self.client.post(
            "/login",
            data='{"username":"test","password":"password"}',
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 415)

    def test_authentication_attempts_are_rate_limited(self):
        app = self.create_test_app(
            csrf_enabled=False,
            extra_config={"AUTH_RATE_LIMIT": 2},
        )
        client = app.test_client()

        for _ in range(2):
            response = client.post(
                "/login",
                data={"username": "missing-user", "password": "LongEnoughPassword1!"},
            )
            self.assertNotEqual(response.status_code, 429)

        response = client.post(
            "/login",
            data={"username": "missing-user", "password": "LongEnoughPassword1!"},
        )

        self.assertEqual(response.status_code, 429)
        self.assertGreater(int(response.headers["Retry-After"]), 0)

    def test_registration_rejects_short_or_oversized_passwords(self):
        for password in ("Short123!", "A" * 129):
            self.client.post(
                "/register",
                data={"username": "test-user", "password": password},
            )

        with self.app.app_context():
            from app.database.connection import get_db

            with get_db() as db:
                count = db.execute(
                    "SELECT COUNT(*) AS count FROM users"
                ).fetchone()["count"]

        self.assertEqual(count, 0)

    def test_production_requires_secure_session_cookie(self):
        with self.assertRaisesRegex(
            RuntimeError,
            "SESSION_COOKIE_SECURE harus aktif di production",
        ):
            root = Path(self.temp_dir.name) / "production"
            root.mkdir()
            create_app({
                "APP_ENV": "production",
                "SECRET_KEY": "test-secret-key-for-security-checks",
                "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
                "DATABASE": str(root / "test.db"),
                "DEVICE_STORAGE": str(root / "device_storage"),
                "SESSION_COOKIE_SECURE": False,
            })

    def test_production_sets_secure_cookie_and_hsts(self):
        root = Path(self.temp_dir.name) / "production"
        root.mkdir()
        app = create_app({
            "APP_ENV": "production",
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "SECRET_KEY": "test-secret-key-for-security-checks",
            "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
            "DATABASE": str(root / "test.db"),
            "DEVICE_STORAGE": str(root / "device_storage"),
            "SESSION_COOKIE_SECURE": True,
        })

        response = app.test_client().post(
            "/login",
            data={"username": "missing-user", "password": "LongEnoughPassword1!"},
        )

        self.assertIn("Secure", response.headers["Set-Cookie"])
        self.assertEqual(
            response.headers["Strict-Transport-Security"],
            "max-age=31536000",
        )

    def test_file_paths_outside_storage_root_are_rejected(self):
        root = Path(self.temp_dir.name).resolve()
        allowed = root / "allowed"
        outside = root / "outside"
        allowed.mkdir()
        outside.mkdir()

        with self.assertRaisesRegex(ValueError, "Lokasi tidak valid"):
            _resolve_within(
                outside,
                allowed,
                "Lokasi tidak valid"
            )


class CsrfProtectionTests(unittest.TestCase):
    def test_https_registration_with_same_origin_referer_passes_csrf(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            app = create_app({
                "APP_ENV": "development",
                "TESTING": True,
                "SECRET_KEY": "test-secret-key-for-security-checks",
                "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
                "DATABASE": str(root / "test.db"),
                "DEVICE_STORAGE": str(root / "device_storage"),
                "SESSION_COOKIE_SECURE": False,
            })
            client = app.test_client()
            page = client.get(
                "/register",
                base_url="https://mock-lock.test",
            )
            token = re.search(
                r'name="csrf_token" value="([^"]+)"',
                page.get_data(as_text=True),
            )
            self.assertIsNotNone(token)

            response = client.post(
                "/register",
                base_url="https://mock-lock.test",
                headers={"Referer": "https://mock-lock.test/register"},
                data={
                    "username": "new-user",
                    "password": "LongEnoughPassword1!",
                    "csrf_token": token.group(1),
                },
            )

            self.assertEqual(response.status_code, 302)

    def test_post_without_csrf_token_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            app = create_app({
                "TESTING": True,
                "SECRET_KEY": "test-secret-key-for-security-checks",
                "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
                "DATABASE": str(root / "test.db"),
                "DEVICE_STORAGE": str(root / "device_storage"),
            })

            response = app.test_client().post(
                "/register",
                data={"username": "test-user", "password": "LongEnoughPassword1!"},
            )

            self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
