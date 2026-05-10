#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path

from vault_utils import (
    PBKDF2_ITERATIONS,
    VAULT_DIR,
    aes_cbc_encrypt,
    b64url_encode,
    compute_tag,
    derive_keys,
    ensure_vault_dir,
    protected_header,
    IV_LENGTH,
)


def prompt_password() -> str:
    while True:
        password = getpass("Password: ")
        if not password:
            print("Password cannot be empty.")
            continue
        confirm = getpass("Confirm password: ")
        if password != confirm:
            print("Passwords do not match. Try again.")
            continue
        return password


def prompt_message() -> str:
    print(
        "Enter secret message (finish with a single '.' on a line or Ctrl-D/Ctrl-Z):"
    )
    lines: list[str] = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line == ".":
            break
        lines.append(line)
    return "\n".join(lines).strip("\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Create a password protected vault entry.")
    parser.add_argument("--message", help="Secret message to store. Prompts if omitted.")
    parser.add_argument("--password", help="Password to use. Prompts (with confirmation) if omitted.")
    parser.add_argument("--hint", help="Password hint to store with the vault.")
    parser.add_argument("--outfile", help="Optional path for the resulting vault file.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    ensure_vault_dir()
    if args.message is not None:
        message = args.message
    else:
        message = prompt_message()
    if not message:
        print("Message cannot be empty.")
        return
    hint = args.hint if args.hint is not None else input("Password hint (optional): ").strip()
    password = args.password if args.password else prompt_password()

    salt = os.urandom(16)
    iv = os.urandom(IV_LENGTH)
    mac_key, enc_key = derive_keys(password, salt)
    protected, protected_raw = protected_header()
    ciphertext = aes_cbc_encrypt(enc_key, iv, message.encode("utf-8"))
    tag = compute_tag(mac_key, protected_raw, iv, ciphertext)

    now = datetime.now(timezone.utc)
    record = {
        "protected": protected,
        "salt": b64url_encode(salt),
        "iv": b64url_encode(iv),
        "ciphertext": b64url_encode(ciphertext),
        "tag": b64url_encode(tag),
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "hint": hint,
        "created": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
    }

    if args.outfile:
        destination = Path(args.outfile).expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
    else:
        timestamp = now.strftime("%Y%m%d-%H%M%S")
        destination = VAULT_DIR / f"vault-{timestamp}.json"
        counter = 1
        while destination.exists():
            destination = VAULT_DIR / f"vault-{timestamp}-{counter}.json"
            counter += 1

    destination.write_text(json.dumps(record, indent=2))
    print(f"Vault saved to {destination}")


if __name__ == "__main__":
    main()
