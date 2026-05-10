#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import hmac
from getpass import getpass
from pathlib import Path

from vault_utils import (
    PBKDF2_ITERATIONS,
    VAULT_DIR,
    aes_cbc_decrypt,
    b64url_decode,
    compute_tag,
    derive_keys,
    ensure_vault_dir,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Open an encrypted vault entry.")
    parser.add_argument("--vault", help="Path to the vault file. Lists available files if omitted.")
    parser.add_argument("--password", help="Password to use. Prompts if omitted.")
    return parser.parse_args()


def choose_vault(explicit_path: str | None) -> Path | None:
    if explicit_path:
        candidate = Path(explicit_path).expanduser().resolve()
        if not candidate.is_file():
            print(f"Vault file {candidate} does not exist.")
            return None
        return candidate

    ensure_vault_dir()
    vaults = sorted(VAULT_DIR.glob("*.json"))
    if not vaults:
        print("No vault files found in the vaults directory.")
        return None

    print("Available vaults:")
    for idx, vault_path in enumerate(vaults, 1):
        hint = ""
        try:
            data = json.loads(vault_path.read_text())
            hint_val = data.get("hint")
            hint = f" (hint: {hint_val})" if hint_val else ""
        except Exception:
            hint = " (unreadable metadata)"
        print(f"[{idx}] {vault_path.name}{hint}")

    selection = input(f"Select vault [1-{len(vaults)}] (default {len(vaults)}): ").strip()
    if not selection:
        return vaults[-1]
    if selection.isdigit():
        choice = int(selection)
        if 1 <= choice <= len(vaults):
            return vaults[choice - 1]
    candidate = Path(selection)
    if candidate.is_file():
        return candidate
    print("Invalid selection.")
    return None


def main() -> None:
    args = parse_args()
    vault_path = choose_vault(args.vault)
    if not vault_path:
        return

    try:
        payload = json.loads(vault_path.read_text())
    except json.JSONDecodeError as exc:
        print(f"Failed to parse {vault_path}: {exc}")
        return

    try:
        protected_raw = b64url_decode(payload["protected"])
        salt = b64url_decode(payload["salt"])
        iv = b64url_decode(payload["iv"])
        ciphertext = b64url_decode(payload["ciphertext"])
        tag = b64url_decode(payload["tag"])
    except KeyError as exc:
        print(f"Vault file missing required field: {exc}")
        return

    iterations = int(payload.get("iterations", PBKDF2_ITERATIONS))
    password = args.password if args.password is not None else getpass("Password: ")
    mac_key, enc_key = derive_keys(password, salt, iterations=iterations)
    expected_tag = compute_tag(mac_key, protected_raw, iv, ciphertext)
    if not hmac.compare_digest(tag, expected_tag):
        print("Authentication failed. The vault may be corrupted or the password is wrong.")
        return

    try:
        plaintext = aes_cbc_decrypt(enc_key, iv, ciphertext)
    except RuntimeError as exc:
        print("Failed to decrypt vault. Is the password correct?")
        details = exc.args[1] if len(exc.args) > 1 else ""
        if details:
            print(details.strip())
        return

    print("\nDecrypted message:")
    print(plaintext.decode("utf-8"))


if __name__ == "__main__":
    main()
