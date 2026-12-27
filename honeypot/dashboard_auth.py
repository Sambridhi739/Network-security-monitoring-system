import sqlite3
import secrets
import os

from pathlib import Path
from datetime import timedelta
from flask import (
    request, redirect, url_for,
    render_template_string, session
)
from flask_login import (
    LoginManager, UserMixin,
    login_user, logout_user,
    current_user
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_NAME = BASE_DIR / "security.db"
KEY_FILE = BASE_DIR / ".secret_key"

LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SOC Analyst Login</title>

    <style>
        body {
            background: #0f172a;
            color: white;
            font-family: Arial, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
        }

        .login-box {
            background: #1e293b;
            padding: 35px;
            border-radius: 15px;
            width: 340px;
            max-width: 85%;
        }

        h1 {
            color: #38bdf8;
            font-size: 25px;
        }

        p {
            color: #94a3b8;
        }

        input {
            box-sizing: border-box;
            width: 100%;
            padding: 12px;
            margin: 10px 0;
            background: #334155;
            border: 1px solid #64748b;
            border-radius: 6px;
            color: white;
        }

        button {
            width: 100%;
            padding: 12px;
            background: #38bdf8;
            border: none;
            border-radius: 6px;
            cursor: pointer;
            font-weight: bold;
        }

        .error {
            color: #f87171;
        }
    </style>
</head>

<body>
<div class="login-box">

    <h1>Network Security Monitor</h1>
    <p>Authorized SOC Personnel Only</p>

    {% if error %}
        <p class="error">{{ error }}</p>
    {% endif %}

    <form method="POST">
        <input type="hidden"
               name="csrf_token"
               value="{{ csrf_token() }}">

        <label>Username</label>

        <input type="text"
               name="username"
               autocomplete="username"
               required>

        <label>Password</label>

        <input type="password"
               name="password"
               autocomplete="current-password"
               required>

        <button type="submit">Secure Login</button>
    </form>

</div>
</body>
</html>
"""


class User(UserMixin):
    def __init__(self, user_id, username):
        self.id = str(user_id)
        self.username = username


def setup_auth(app):

    if not KEY_FILE.exists():
        fd = os.open(
            KEY_FILE,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )

        with os.fdopen(fd, "w") as file:
            file.write(secrets.token_hex(32))

    app.secret_key = KEY_FILE.read_text().strip()

    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30)
    )

    login_manager = LoginManager(app)
    login_manager.login_view = "login"

    CSRFProtect(app)

    @login_manager.user_loader
    def load_user(user_id):
        with sqlite3.connect(DB_NAME) as conn:
            row = conn.execute("""
                SELECT id, username
                FROM users
                WHERE id = ?
            """, (user_id,)).fetchone()

        if row:
            return User(row[0], row[1])

        return None

    @app.before_request
    def protect_dashboard():
        if request.endpoint in ("login", "static"):
            return None

        if not current_user.is_authenticated:
            return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():

        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        error = None

        if request.method == "POST":
            username = request.form.get(
                "username", ""
            ).strip()

            password = request.form.get(
                "password", ""
            )

            with sqlite3.connect(DB_NAME) as conn:
                row = conn.execute("""
                    SELECT id, username, password_hash
                    FROM users
                    WHERE username = ?
                """, (username,)).fetchone()

            if row and check_password_hash(
                row[2], password
            ):
                session.clear()
                login_user(User(row[0], row[1]))
                session.permanent = True

                return redirect(url_for("dashboard"))

            error = "Invalid username or password."

        return render_template_string(
            LOGIN_HTML,
            error=error
        )

    @app.route("/logout", methods=["POST"])
    def logout():
        logout_user()
        session.clear()

        return redirect(url_for("login"))
