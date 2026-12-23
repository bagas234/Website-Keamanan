import os
from flask import Flask
from cryptography.fernet import Fernet
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config
from app.database.schema import init_db
from app.extensions import oauth
from flask_wtf.csrf import CSRFProtect
from app.security.firewall import register_firewall

csrf = CSRFProtect()

def create_app(test_config=None):
    app = Flask(
        __name__,
        instance_path=Config.INSTANCE_DIR,
        instance_relative_config=True,
        template_folder="../templates",
        static_folder="../static"
    )
    app.config.from_object(Config)

    # Izinkan konfigurasi khusus untuk testing/CI tanpa mengubah .env lokal.
    if test_config is not None:
        app.config.update(test_config)

    google_settings = (
        app.config["GOOGLE_CLIENT_ID"],
        app.config["GOOGLE_CLIENT_SECRET"],
        app.config["GOOGLE_REDIRECT_URI"],
    )
    if any(google_settings) and not all(google_settings):
        raise RuntimeError(
            "GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, dan "
            "GOOGLE_REDIRECT_URI harus dikonfigurasi bersama."
        )
    app.config["GOOGLE_LOGIN_ENABLED"] = all(google_settings)
    oauth.init_app(app)
    if app.config["GOOGLE_LOGIN_ENABLED"]:
        oauth.register(
            name="google",
            client_id=app.config["GOOGLE_CLIENT_ID"],
            client_secret=app.config["GOOGLE_CLIENT_SECRET"],
            server_metadata_url=(
                "https://accounts.google.com/.well-known/openid-configuration"
            ),
            client_kwargs={"scope": "openid email profile"},
        )

    trusted_proxy_count = app.config["TRUSTED_PROXY_COUNT"]
    if trusted_proxy_count < 0:
        raise RuntimeError("TRUSTED_PROXY_COUNT tidak boleh negatif.")
    if trusted_proxy_count:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=trusted_proxy_count,
        )

    # Membuat folder instance jika belum tersedia
    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["DEVICE_STORAGE"], exist_ok=True)

    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY belum dikonfigurasi.")

    if app.config["APP_ENV"] == "production":
        if len(app.config["SECRET_KEY"]) < 32:
            raise RuntimeError(
                "SECRET_KEY production harus memiliki minimal 32 karakter."
            )
        if not app.config["SESSION_COOKIE_SECURE"]:
            raise RuntimeError(
                "SESSION_COOKIE_SECURE harus aktif di production."
            )

    master_key = app.config.get("FILE_MASTER_KEY")
    if not master_key:
        raise RuntimeError("FILE_MASTER_KEY belum dikonfigurasi.")

    try:
        Fernet(master_key.encode("ascii"))
    except (ValueError, UnicodeEncodeError, TypeError) as error:
        raise RuntimeError("FILE_MASTER_KEY tidak valid.") from error

    csrf.init_app(app)
    register_firewall(app)

    # Registrasi Blueprint
    from app.routes.main import main_bp
    from app.routes.auth import auth_bp
    from app.routes.devices import devices_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(devices_bp)

    # Context processor
    @app.context_processor
    def inject_user():
        from flask import session
        return {
            "current_username": session.get("username"),
            "google_login_enabled": app.config["GOOGLE_LOGIN_ENABLED"],
        }

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'self'; form-action 'self'; "
            "frame-ancestors 'none'; object-src 'none'; "
            "script-src 'self'; style-src 'self'; img-src 'self' data:"
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), geolocation=(), microphone=()"
        )
        if (
            app.config["APP_ENV"] == "production"
            and app.config["SESSION_COOKIE_SECURE"]
        ):
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000"
            )
        return response

    # Inisialisasi database
    with app.app_context():
        init_db()

    return app