import os
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

load_dotenv(os.path.join(BASE_DIR, ".env"))


def _env_bool(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()

class Config:
    APP_ENV = APP_ENV
    SECRET_KEY = os.environ.get("SECRET_KEY")
    FILE_MASTER_KEY = os.environ.get("FILE_MASTER_KEY")

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool(
        "SESSION_COOKIE_SECURE",
        APP_ENV == "production"
    )
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    MAX_CONTENT_LENGTH = 32 * 1024 * 1024

    DATABASE = os.path.join(BASE_DIR, "instance", "mock_lock.db")

    DEVICE_STORAGE = os.path.join(
        BASE_DIR, "instance", "device_storage"
    )