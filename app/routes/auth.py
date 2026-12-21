import sqlite3
from datetime import datetime

from flask import (
    Blueprint,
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

from app.database.connection import get_db
from app.security.decorators import login_required
from app.services.audit import log_event


auth_bp = Blueprint("auth", __name__)
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
MAX_USERNAME_LENGTH = 64
DUMMY_PASSWORD_HASH = generate_password_hash(
    "mock-lock-invalid-login-dummy-password"
)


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

            session.clear()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session.permanent = True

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