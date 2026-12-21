import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from cryptography.fernet import Fernet

from app import create_app
from app.database.connection import get_db
from app.services.file_protection import (
    decrypt_device_files,
    generate_device_key
)


class EncryptedZipUploadTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        root = Path(self.temp_dir.name)
        self.device_storage = root / "device_storage"
        self.app = create_app({
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-security-checks",
            "FILE_MASTER_KEY": Fernet.generate_key().decode("ascii"),
            "DATABASE": str(root / "test.db"),
            "DEVICE_STORAGE": str(self.device_storage),
            "SESSION_COOKIE_SECURE": False,
            "MOCK_LOCK_ALLOWED_IP": "127.0.0.1",
            "WTF_CSRF_ENABLED": False,
        })
        self.client = self.app.test_client()

        with self.app.app_context():
            with get_db() as db:
                db.execute(
                    """
                    INSERT INTO users (username, password_hash, created_at)
                    VALUES (?, ?, ?)
                    """,
                    ("zip-test", "unused", "2026-01-01 00:00:00")
                )
                self.user_id = db.execute(
                    "SELECT id FROM users WHERE username = ?",
                    ("zip-test",)
                ).fetchone()["id"]
                cursor = db.execute(
                    """
                    INSERT INTO devices
                    (user_id, device_name, device_type, operating_system,
                     location, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self.user_id,
                        "Test device",
                        "Laptop",
                        "Windows",
                        "Test",
                        "2026-01-01 00:00:00"
                    )
                )
                self.device_id = cursor.lastrowid

            self.device_dir = (
                self.device_storage / f"device_{self.device_id}"
            )
            (self.device_dir / "encrypted").mkdir(parents=True)
            self.device_key = generate_device_key(self.device_id)

        with self.client.session_transaction() as session:
            session["user_id"] = self.user_id
            session["username"] = "zip-test"

    def test_uploaded_files_are_zipped_encrypted_and_recovered(self):
        response = self.client.post(
            f"/devices/{self.device_id}/files/zip",
            data={
                "files": [
                    (BytesIO(b"first file"), "../notes.txt"),
                    (BytesIO(b"second file"), "../images/photo.jpg"),
                ]
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 302)
        encrypted_archives = list(
            (self.device_dir / "encrypted" / "uploads").glob("*.zip.enc")
        )
        self.assertEqual(len(encrypted_archives), 1)

        encrypted_data = encrypted_archives[0].read_bytes()
        zip_data = Fernet(self.device_key).decrypt(encrypted_data)
        with ZipFile(BytesIO(zip_data)) as archive:
            self.assertEqual(archive.namelist(), ["notes.txt", "photo.jpg"])
            self.assertEqual(archive.read("notes.txt"), b"first file")
            self.assertEqual(archive.read("photo.jpg"), b"second file")

        with self.app.app_context():
            self.assertEqual(decrypt_device_files(self.device_id), 1)

        recovered_zip = next((self.device_dir / "uploads").glob("*.zip"))
        with ZipFile(recovered_zip) as archive:
            self.assertEqual(archive.read("notes.txt"), b"first file")

    def test_duplicate_archive_names_are_rejected(self):
        response = self.client.post(
            f"/devices/{self.device_id}/files/zip",
            data={
                "files": [
                    (BytesIO(b"first"), "report.txt"),
                    (BytesIO(b"second"), "REPORT.TXT"),
                ]
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertIn(
            b"Nama file harus berbeda",
            response.data
        )
        uploads_dir = self.device_dir / "encrypted" / "uploads"
        self.assertFalse(uploads_dir.exists())


if __name__ == "__main__":
    unittest.main()
