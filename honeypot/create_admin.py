import sqlite3
from getpass import getpass
from pathlib import Path
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_NAME = BASE_DIR / "security.db"

username = input("Enter admin username: ").strip()
password = getpass("Enter admin password: ")
confirm = getpass("Confirm password: ")

if not username:
    raise SystemExit("Username cannot be empty.")

if password != confirm:
    raise SystemExit("Passwords do not match.")

if len(password) < 12:
    raise SystemExit("Use at least 12 characters.")

password_hash = generate_password_hash(password)

with sqlite3.connect(DB_NAME) as conn:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    try:
        conn.execute("""
            INSERT INTO users (username, password_hash)
            VALUES (?, ?)
        """, (username, password_hash))

    except sqlite3.IntegrityError:
        raise SystemExit("Username already exists.")

print("Administrator account created successfully!")
