import hashlib
import re
import secrets
import sqlite3
from collections.abc import Mapping
from datetime import datetime

from flask import (
    Blueprint,
    current_app,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)
from authlib.integrations.base_client.errors import OAuthError

from app.database.connection import get_db
from app.extensions import oauth
from app.security.decorators import login_required
from app.services.audit import log_event


auth_bp = Blueprint("auth", __name__)
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
MAX_USERNAME_LENGTH = 64
DUMMY_PASSWORD_HASH = generate_password_hash(
    "mock-lock-invalid-login-dummy-password"
)


def _start_session(user):
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session.permanent = True


def _google_username(email, google_sub):
    local_part = email.partition("@")[0]
    prefix = re.sub(r"[^a-zA-Z0-9_.-]+", "-", local_part)
    prefix = prefix.strip("._-").lower() or "google-user"
    suffix = hashlib.sha256(google_sub.encode("utf-8")).hexdigest()[:16]
    return f"{prefix[:47]}-{suffix}"


# ==========================
# REGISTER
# ==========================

@auth_bp.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if (
            len(username) < 3
            or len(username) > MAX_USERNAME_LENGTH
            or len(password) < MIN_PASSWORD_LENGTH
            or len(password) > MAX_PASSWORD_LENGTH
        ):
            flash(
                "Username harus 3-64 karakter dan password 12-128 karakter.",
                "danger"
            )
            return render_template("register.html")

        try:
            with get_db() as db:

                db.execute(
                    """
                    INSERT INTO users
                    (username, password_hash, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (
                        username,
                        generate_password_hash(password),
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    )
                )

                user_id = db.execute(
                    "SELECT id FROM users WHERE username=?",
                    (username,)
                ).fetchone()["id"]

            log_event(
                user_id,
                "REGISTER",
                "Akun berhasil dibuat."
            )

            flash("Registrasi berhasil. Silakan login.", "success")

            return redirect(url_for("auth.login"))

        except sqlite3.IntegrityError:

            flash("Username sudah digunakan.", "danger")

    return render_template("register.html")


# ==========================
# LOGIN
# ==========================

@auth_bp.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with get_db() as db:
            user = db.execute(
                "SELECT * FROM users WHERE username=?",
                (username,)
            ).fetchone()

        password_hash = (
            user["password_hash"] if user else DUMMY_PASSWORD_HASH
        )
        password_matches = (
            check_password_hash(password_hash, password)
            if len(password) <= MAX_PASSWORD_LENGTH
            else False
        )

        if user and password_matches:
            _start_session(user)

            log_event(
                user["id"],
                "LOGIN_SUCCESS",
                "Pengguna berhasil login."
            )

            return redirect(url_for("main.index"))

        flash("Username atau password salah.", "danger")

        if user:
            log_event(
                user["id"],
                "LOGIN_FAILED",
                "Percobaan login gagal."
            )

    return render_template("login.html")


@auth_bp.route("/google")
def google_login():
    if not current_app.config["GOOGLE_LOGIN_ENABLED"]:
        flash("Login Google belum dikonfigurasi.", "warning")
        return redirect(url_for("auth.login"))

    return oauth.create_client("google").authorize_redirect(
        current_app.config["GOOGLE_REDIRECT_URI"]
    )


@auth_bp.route("/google/callback")
def google_callback():
    if not current_app.config["GOOGLE_LOGIN_ENABLED"]:
        flash("Login Google belum dikonfigurasi.", "warning")
        return redirect(url_for("auth.login"))

    try:
        token = oauth.create_client("google").authorize_access_token()
    except OAuthError:
        current_app.logger.warning("Google OAuth callback gagal.")
        flash("Autentikasi Google gagal. Silakan coba lagi.", "danger")
        return redirect(url_for("auth.login"))

    user_info = token.get("userinfo") if isinstance(token, Mapping) else None
    if (
        not isinstance(user_info, Mapping)
        or user_info.get("email_verified") is not True
    ):
        current_app.logger.warning(
            "Google OAuth ditolak karena email tidak terverifikasi."
        )
        flash("Email Google belum terverifikasi.", "danger")
        return redirect(url_for("auth.login"))

    google_sub = user_info.get("sub")
    email = user_info.get("email")
    if (
        not isinstance(google_sub, str)
        or not google_sub
        or len(google_sub) > 255
        or not isinstance(email, str)
        or len(email) > 254
    ):
        current_app.logger.warning(
            "Google OAuth mengembalikan profil tidak valid."
        )
        flash("Profil Google tidak valid.", "danger")
        return redirect(url_for("auth.login"))

    local_part, separator, domain = email.partition("@")
    if (
        not separator
        or not local_part
        or not domain
        or any(character.isspace() for character in email)
    ):
        current_app.logger.warning(
            "Google OAuth mengembalikan email tidak valid."
        )
        flash("Profil Google tidak valid.", "danger")
        return redirect(url_for("auth.login"))

    event_action = "LOGIN_GOOGLE"
    with get_db() as db:
        user = db.execute(
            "SELECT id, username FROM users WHERE google_sub=?",
            (google_sub,)
        ).fetchone()

        if user is None:
            username = _google_username(email, google_sub)
            password_hash = generate_password_hash(secrets.token_urlsafe(32))
            try:
                cursor = db.execute(
                    """
                    INSERT INTO users
                    (username, password_hash, google_sub, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        username,
                        password_hash,
                        google_sub,
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    )
                )
            except sqlite3.IntegrityError:
                user = db.execute(
                    "SELECT id, username FROM users WHERE google_sub=?",
                    (google_sub,)
                ).fetchone()
                if user is None:
                    current_app.logger.error(
                        "Username Google bertabrakan dengan akun yang ada."
                    )
                    flash(
                        "Akun Google tidak dapat dibuat. Hubungi administrator.",
                        "danger"
                    )
                    return redirect(url_for("auth.register"))
            else:
                user = db.execute(
                    "SELECT id, username FROM users WHERE id=?",
                    (cursor.lastrowid,)
                ).fetchone()
                event_action = "REGISTER_GOOGLE"

    _start_session(user)
    log_event(
        user["id"],
        event_action,
        "Autentikasi Google berhasil."
    )
    return redirect(url_for("main.index"))


# ==========================
# LOGOUT
# ==========================

@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():

    user_id = session["user_id"]

    log_event(
        user_id,
        "LOGOUT",
        "Pengguna logout."
    )

    session.clear()

    return redirect(url_for("auth.login"))