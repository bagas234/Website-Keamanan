import os
import uuid
import zipfile

from datetime import datetime
from io import BytesIO
from pathlib import Path

from flask import current_app
from cryptography.fernet import Fernet, InvalidToken
from werkzeug.datastructures import FileStorage

from app.database.connection import get_db

MAX_ZIP_UPLOAD_BYTES = 30 * 1024 * 1024
MAX_ZIP_UPLOAD_FILES = 20


def _resolve_within(path, root, error_message):
    resolved = Path(path).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(error_message)
    return resolved


def encrypt_uploaded_files(
    device_id: int,
    uploads: list[FileStorage]
) -> tuple[str, int]:
    if not uploads:
        raise ValueError("Pilih setidaknya satu file.")
    if len(uploads) > MAX_ZIP_UPLOAD_FILES:
        raise ValueError(
            f"Maksimal {MAX_ZIP_UPLOAD_FILES} file dapat ditambahkan."
        )

    archive = BytesIO()
    filenames = set()
    total_size = 0

    with zipfile.ZipFile(
        archive,
        mode="w",
        compression=zipfile.ZIP_DEFLATED
    ) as zip_file:
        for upload in uploads:
            filename = (upload.filename or "").replace("\\", "/").rsplit(
                "/", 1
            )[-1].strip()

            if (
                not filename
                or filename in {".", ".."}
                or any(ord(character) < 32 for character in filename)
            ):
                raise ValueError("Nama file tidak valid.")

            if filename.casefold() in filenames:
                raise ValueError(
                    "Nama file harus berbeda agar isi ZIP tidak tertimpa."
                )
            filenames.add(filename.casefold())

            file_data = upload.stream.read(
                MAX_ZIP_UPLOAD_BYTES - total_size + 1
            )
            total_size += len(file_data)

            if total_size > MAX_ZIP_UPLOAD_BYTES:
                raise ValueError(
                    "Ukuran total file melebihi batas 30 MB."
                )

            zip_file.writestr(filename, file_data)

    zip_data = archive.getvalue()
    device_key = get_device_key(device_id)
    cipher = Fernet(device_key)
    encrypted_data = cipher.encrypt(zip_data)

    storage_root = Path(current_app.config["DEVICE_STORAGE"]).resolve()
    device_path = storage_root / f"device_{device_id}"

    if device_path.is_symlink():
        raise ValueError("Folder device tidak boleh berupa symbolic link.")

    device_dir = _resolve_within(
        device_path,
        storage_root,
        "Lokasi penyimpanan device tidak valid."
    )
    if not device_dir.is_dir():
        raise FileNotFoundError("Folder device tidak ditemukan.")

    encrypted_path = device_dir / "encrypted"
    if encrypted_path.is_symlink():
        raise ValueError("Folder encrypted tidak boleh berupa symbolic link.")

    encrypted_dir = _resolve_within(
        encrypted_path,
        device_dir,
        "Lokasi folder encrypted tidak valid."
    )
    encrypted_dir.mkdir(parents=True, exist_ok=True)

    uploads_path = encrypted_dir / "uploads"
    if uploads_path.is_symlink():
        raise ValueError("Folder uploads tidak boleh berupa symbolic link.")

    uploads_dir = _resolve_within(
        uploads_path,
        encrypted_dir,
        "Lokasi folder uploads tidak valid."
    )
    uploads_dir.mkdir(parents=True, exist_ok=True)

    archive_id = uuid.uuid4().hex
    destination = uploads_dir / f"{archive_id}.zip.enc"
    temp_path = uploads_dir / f".{archive_id}.tmp"

    try:
        temp_path.write_bytes(encrypted_data)
        if cipher.decrypt(temp_path.read_bytes()) != zip_data:
            raise RuntimeError("Verifikasi enkripsi ZIP gagal.")
        os.replace(temp_path, destination)
    finally:
        if temp_path.exists():
            temp_path.unlink()

    return archive_id, len(uploads)


# ==========================
# MASTER KEY
# ==========================

def get_master_cipher():

    master_key = current_app.config.get("FILE_MASTER_KEY")

    if not master_key:
        raise RuntimeError(
            "FILE_MASTER_KEY belum dikonfigurasi."
        )

    try:
        return Fernet(master_key.encode("ascii"))

    except (ValueError, UnicodeEncodeError) as error:
        raise RuntimeError(
            "FILE_MASTER_KEY tidak valid."
        ) from error


# ==========================
# GENERATE DEVICE KEY
# ==========================

def generate_device_key(device_id):

    master_cipher = get_master_cipher()

    with get_db() as db:

        # Memastikan device tersedia
        device = db.execute(
            """
            SELECT id
            FROM devices
            WHERE id = ?
            """,
            (device_id,)
        ).fetchone()

        if not device:
            raise ValueError("Device tidak ditemukan.")

        # Periksa apakah device sudah memiliki kunci
        existing_key = db.execute(
            """
            SELECT encrypted_key
            FROM device_encryption_keys
            WHERE device_id = ?
            """,
            (device_id,)
        ).fetchone()

        if existing_key:
            # Jangan membuat kunci baru jika sudah ada
            return master_cipher.decrypt(
                existing_key["encrypted_key"].encode("ascii")
            )

        # Membuat kunci Fernet unik
        device_key = Fernet.generate_key()

        # Melindungi kunci dengan master key
        protected_key = master_cipher.encrypt(device_key)

        db.execute(
            """
            INSERT INTO device_encryption_keys
            (device_id, encrypted_key, created_at)
            VALUES (?, ?, ?)
            """,
            (
                device_id,
                protected_key.decode("ascii"),
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            )
        )

    return device_key


# ==========================
# GET DEVICE KEY
# ==========================

def get_device_key(device_id):

    master_cipher = get_master_cipher()

    with get_db() as db:

        record = db.execute(
            """
            SELECT encrypted_key
            FROM device_encryption_keys
            WHERE device_id = ?
            """,
            (device_id,)
        ).fetchone()

    if not record:
        raise ValueError(
            "Kunci enkripsi untuk device ini tidak ditemukan."
        )

    try:
        device_key = master_cipher.decrypt(
            record["encrypted_key"].encode("ascii")
        )

        # Memastikan hasilnya merupakan kunci Fernet valid
        Fernet(device_key)

        return device_key

    except (InvalidToken, ValueError) as error:
        raise RuntimeError(
            "Kunci device gagal dibuka. Periksa FILE_MASTER_KEY."
        ) from error


# ==========================
# FILE ENCRYPTION
# ==========================

def encrypt_file(source_path, destination_path, device_key):

    from pathlib import Path

    source = Path(source_path)
    destination = Path(destination_path)

    cipher = Fernet(device_key)

    file_data = source.read_bytes()
    encrypted_data = cipher.encrypt(file_data)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    destination.write_bytes(encrypted_data)


# ==========================
# FILE DECRYPTION
# ==========================

def decrypt_file(source_path, destination_path, device_key):

    from pathlib import Path

    source = Path(source_path)
    destination = Path(destination_path)

    cipher = Fernet(device_key)

    encrypted_data = source.read_bytes()
    decrypted_data = cipher.decrypt(encrypted_data)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    destination.write_bytes(decrypted_data)

    # ==========================
# ENCRYPT DEVICE FILES
# ==========================

def encrypt_device_files(device_id):

    device_key = get_device_key(device_id)

    storage_root = Path(current_app.config["DEVICE_STORAGE"]).resolve()
    device_path = storage_root / f"device_{device_id}"

    if device_path.is_symlink():
        raise ValueError("Folder device tidak boleh berupa symbolic link.")

    device_dir = _resolve_within(
        device_path,
        storage_root,
        "Lokasi penyimpanan device tidak valid."
    )

    encrypted_path = device_dir / "encrypted"
    if encrypted_path.is_symlink():
        raise ValueError("Folder encrypted tidak boleh berupa symbolic link.")

    encrypted_dir = _resolve_within(
        encrypted_path,
        device_dir,
        "Lokasi folder encrypted tidak valid."
    )

    if not device_dir.is_dir():
        raise FileNotFoundError("Folder device tidak ditemukan.")

    encrypted_dir.mkdir(parents=True, exist_ok=True)

    if not encrypted_dir.is_relative_to(device_dir):
        raise ValueError("Lokasi penyimpanan device tidak valid.")

    encrypted_count = 0

    for folder_name in ("Documents", "Pictures"):

        source_dir = device_dir / folder_name
        if source_dir.is_symlink():
            raise ValueError(
                f"Folder {folder_name} tidak boleh berupa symbolic link."
            )

        if not source_dir.is_dir():
            continue

        source_dir = _resolve_within(
            source_dir,
            device_dir,
            "Lokasi folder sumber tidak valid."
        )

        for source in source_dir.rglob("*"):

            if source.is_symlink() or not source.is_file():
                continue

            source = _resolve_within(
                source,
                source_dir,
                "File sumber berada di luar folder yang diizinkan."
            )
            relative_path = source.relative_to(device_dir)

            destination = (
                encrypted_dir
                / f"{relative_path.as_posix()}.enc"
            )

            if destination.exists() or destination.is_symlink():
                raise FileExistsError(
                    f"File terenkripsi sudah ada: {destination}"
                )

            destination_parent = _resolve_within(
                destination.parent,
                encrypted_dir,
                "Lokasi file terenkripsi tidak valid."
            )
            destination_parent.mkdir(
                parents=True,
                exist_ok=True
            )

            temp_path = destination.with_name(
                f".{destination.name}.{uuid.uuid4().hex}.tmp"
            )

            try:
                encrypt_file(
                    source,
                    temp_path,
                    device_key
                )

                # Verifikasi hasil enkripsi
                original_data = source.read_bytes()
                encrypted_data = temp_path.read_bytes()

                verified_data = Fernet(device_key).decrypt(
                    encrypted_data
                )

                if original_data != verified_data:
                    raise RuntimeError(
                        "Verifikasi enkripsi gagal."
                    )

                os.replace(temp_path, destination)
                source.unlink()

                encrypted_count += 1

            finally:
                if temp_path.exists():
                    temp_path.unlink()

    return encrypted_count

# ==========================
# DECRYPT DEVICE FILES
# ==========================

def decrypt_device_files(device_id):

    device_key = get_device_key(device_id)

    storage_root = Path(current_app.config["DEVICE_STORAGE"]).resolve()
    device_path = storage_root / f"device_{device_id}"
    if device_path.is_symlink():
        raise ValueError("Folder device tidak boleh berupa symbolic link.")

    device_dir = _resolve_within(
        device_path,
        storage_root,
        "Lokasi penyimpanan device tidak valid."
    )
    encrypted_path = device_dir / "encrypted"
    if encrypted_path.is_symlink():
        raise ValueError("Folder encrypted tidak boleh berupa symbolic link.")

    if not encrypted_path.is_dir():
        raise FileNotFoundError(
            "Folder encrypted tidak ditemukan."
        )

    encrypted_dir = _resolve_within(
        encrypted_path,
        device_dir,
        "Lokasi folder encrypted tidak valid."
    )

    decrypted_count = 0

    for encrypted_file in encrypted_dir.rglob("*.enc"):

        if encrypted_file.is_symlink() or not encrypted_file.is_file():
            continue

        encrypted_file = _resolve_within(
            encrypted_file,
            encrypted_dir,
            "File terenkripsi berada di luar folder yang diizinkan."
        )
        relative_path = encrypted_file.relative_to(encrypted_dir)

        original_relative_path = Path(
            str(relative_path)[:-4]
        )

        destination = device_dir / original_relative_path

        if destination.exists() or destination.is_symlink():
            raise FileExistsError(
                f"File tujuan sudah ada: {destination}"
            )

        destination_parent = _resolve_within(
            destination.parent,
            device_dir,
            "Lokasi file hasil dekripsi tidak valid."
        )
        destination_parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temp_path = destination.with_name(
            f".{destination.name}.{uuid.uuid4().hex}.tmp"
        )

        try:
            decrypt_file(
                encrypted_file,
                temp_path,
                device_key
            )

            # Verifikasi hasil dekripsi
            encrypted_data = encrypted_file.read_bytes()
            decrypted_data = temp_path.read_bytes()

            verified_data = Fernet(device_key).decrypt(
                encrypted_data
            )

            if decrypted_data != verified_data:
                raise RuntimeError(
                    "Verifikasi dekripsi gagal."
                )

            os.replace(temp_path, destination)
            encrypted_file.unlink()

            decrypted_count += 1

        finally:
            if temp_path.exists():
                temp_path.unlink()

    return decrypted_count