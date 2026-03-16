"""
SecureChat CLI

Usage:
  python cli.py register <username>
  python cli.py send <username> <recipient> "<message>"
  python cli.py fetch <username>
"""
import argparse
import getpass
import os
import sys

from client.client import SecureChatClient

SERVER_URL = os.environ.get("SECURECHAT_SERVER", "http://127.0.0.1:8000")


def keys_path(username: str) -> str:
    return f"{username}.keys.json"


def prompt_password(confirm: bool = False) -> str:
    try:
        password = getpass.getpass("Password: ")
        if confirm:
            if getpass.getpass("Confirm password: ") != password:
                print("Passwords do not match.")
                sys.exit(1)
    except (getpass.GetPassWarning, Exception):
        # Fallback for terminals that can't hide input (e.g. Git Bash on Windows)
        password = input("Password (input visible): ")
        if confirm:
            if input("Confirm password (input visible): ") != password:
                print("Passwords do not match.")
                sys.exit(1)
    return password


def cmd_register(args):
    path = keys_path(args.username)
    if os.path.exists(path):
        print(f"Keys file already exists: {path}")
        print("If you want to re-register, delete that file first.")
        sys.exit(1)

    password = prompt_password(confirm=True)
    SecureChatClient.register(args.username, SERVER_URL, path, password)
    print(f"Registered as '{args.username}'. Keys saved to {path}")


def cmd_send(args):
    path = keys_path(args.username)
    if not os.path.exists(path):
        print(f"No keys found for '{args.username}'. Run: python cli.py register {args.username}")
        sys.exit(1)

    password = prompt_password()
    try:
        client = SecureChatClient.load(args.username, SERVER_URL, path, password)
    except ValueError as e:
        print(e)
        sys.exit(1)

    client.send(args.recipient, args.message)
    print(f"Message sent to '{args.recipient}'.")


def cmd_fetch(args):
    path = keys_path(args.username)
    if not os.path.exists(path):
        print(f"No keys found for '{args.username}'. Run: python cli.py register {args.username}")
        sys.exit(1)

    password = prompt_password()
    try:
        client = SecureChatClient.load(args.username, SERVER_URL, path, password)
    except ValueError as e:
        print(e)
        sys.exit(1)

    messages = client.fetch()
    if not messages:
        print("No new messages.")
        return

    for sender, text in messages:
        print(f"[{sender}] {text}")


def main():
    parser = argparse.ArgumentParser(description="SecureChat CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_reg = sub.add_parser("register", help="Register a new user")
    p_reg.add_argument("username")

    p_send = sub.add_parser("send", help="Send an encrypted message")
    p_send.add_argument("username", help="Your username")
    p_send.add_argument("recipient", help="Recipient username")
    p_send.add_argument("message")

    p_fetch = sub.add_parser("fetch", help="Fetch and decrypt your messages")
    p_fetch.add_argument("username")

    args = parser.parse_args()
    {"register": cmd_register, "send": cmd_send, "fetch": cmd_fetch}[args.command](args)


if __name__ == "__main__":
    main()
