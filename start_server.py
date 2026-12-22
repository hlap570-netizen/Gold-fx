from getpass import getpass
import os
from pathlib import Path
import socket
import subprocess
import sys


HOST = "127.0.0.1"
PORT = 8000
SMTP_USER = "goldfx21@outlook.com"


def main():
    with socket.socket() as connection:
        if connection.connect_ex((HOST, PORT)) == 0:
            raise SystemExit(
                "Port 8000 is already in use. Stop the existing Gold FX server "
                "with Ctrl+C, then run this launcher again."
            )

    password = getpass(f"Outlook app password for {SMTP_USER} (input hidden): ").strip()
    if not password:
        raise SystemExit("An app password is required to send reset emails.")

    server_path = Path(__file__).with_name("server.py")
    environment = os.environ.copy()
    environment.update(
        {
            "GOLD_FX_SMTP_HOST": "smtp-mail.outlook.com",
            "GOLD_FX_SMTP_PORT": "587",
            "GOLD_FX_SMTP_USER": SMTP_USER,
            "GOLD_FX_SMTP_PASSWORD": password,
            "GOLD_FX_SMTP_FROM": SMTP_USER,
            "GOLD_FX_PUBLIC_URL": f"http://{HOST}:{PORT}",
        }
    )
    subprocess.run(
        [sys.executable, str(server_path)],
        cwd=str(server_path.parent),
        env=environment,
        check=False,
    )


if __name__ == "__main__":
    main()
