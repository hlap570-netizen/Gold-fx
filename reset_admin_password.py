goldfx21@outlook.com import getpass
import secrets

from server import (
    DATABASE,
    EMAIL_PATTERN,
    connect_database,
    hash_password,
    initialize_database,
)


def reset_admin_password(email, password, database=DATABASE):
    email = email.strip().lower()
    if not EMAIL_PATTERN.fullmatch(email):
        raise ValueError("Enter a valid email address.")
    if not 12 <= len(password) <= 128:
        raise ValueError("Admin password must be 12–128 characters.")

    salt = secrets.token_bytes(16)
    password_hash = hash_password(password, salt)
    with connect_database(database) as connection:
        connection.execute("BEGIN IMMEDIATE")
        admin = connection.execute(
            "SELECT id FROM admin_users WHERE email = ?",
            (email,),
        ).fetchone()
        if admin is None:
            return False
        connection.execute(
            """
            UPDATE admin_users
            SET password_salt = ?, password_hash = ?
            WHERE id = ?
            """,
            (salt.hex(), password_hash.hex(), admin["id"]),
        )
        connection.execute(
            "DELETE FROM admin_sessions WHERE admin_id = ?",
            (admin["id"],),
        )
    return True


def main():
    initialize_database(DATABASE)
    email = input("Admin email: ").strip().lower()
    password = getpass.getpass("New admin password (12–128 characters): ")
    if password != getpass.getpass("Confirm new admin password: "):
        raise SystemExit("Passwords do not match.")
    try:
        updated = reset_admin_password(email, password)
    except ValueError as error:
        raise SystemExit(str(error)) from None
    if not updated:
        raise SystemExit("No admin account exists for that email.")
    print("Admin password updated. Sign in at http://127.0.0.1:8000/admin")


if __name__ == "__main__":
    main()

