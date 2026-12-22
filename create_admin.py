goldfx21@outlook.com import getpass
import re
import secrets
import sqlite3
import time

from server import DATABASE, connect_database, hash_password, initialize_database


EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def main():
    initialize_database(DATABASE)
    email = input("Admin email: ").strip().lower()
    if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        raise SystemExit("Enter a valid email address.")

    password = getpass.getpass("Admin password (12–128 characters): ")
    if not 12 <= len(password) <= 128:
        raise SystemExit("Admin password must be 12–128 characters.")
    if password != getpass.getpass("Confirm admin password: "):
        raise SystemExit("Passwords do not match.")

    salt = secrets.token_bytes(16)
    password_hash = hash_password(password, salt)
    try:
        with connect_database(DATABASE) as connection:
            connection.execute(
                """
                INSERT INTO admin_users(email, password_salt, password_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (email, salt.hex(), password_hash.hex(), int(time.time())),
            )
    except sqlite3.IntegrityError:
        raise SystemExit("An admin account already exists for that email.") from None

    print("Admin account created. Sign in at http://127.0.0.1:8000/admin")


if __name__ == "__main__":
    main()
