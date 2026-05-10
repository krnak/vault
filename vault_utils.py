#!/usr/bin/env python3
"""
Shared helpers for working with password protected vaults.

AES-256-CBC encryption is delegated to the system `openssl` binary and the
authentication tag is produced via HMAC-SHA256 to approximate the structure of
a JWE (specifically the A256CBC-HS512 content encryption algorithm).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import subprocess
from pathlib import Path
from typing import Tuple


VAULT_DIR = Path(__file__).resolve().parent / "vaults"
PBKDF2_ITERATIONS = 200_000
IV_LENGTH = 16  # bytes for AES-CBC


def ensure_vault_dir() -> None:
    """Make sure the vault directory exists."""
    VAULT_DIR.mkdir(parents=True, exist_ok=True)


def b64url_encode(data: bytes) -> str:
    """URL-safe base64 encoding without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    """Decode URL-safe base64 strings that omit trailing padding."""
    pad_len = (-len(data)) % 4
    return base64.urlsafe_b64decode(data + ("=" * pad_len))


def protected_header() -> Tuple[str, bytes]:
    """
    Return a tuple of (base64url protected header, raw header bytes).

    The header announces the use of direct encryption (dir) with
    AES-256-CBC + HMAC-SHA512 (represented as A256CBC-HS512 in JWE).
    """
    header = {"alg": "dir", "enc": "A256CBC-HS512", "typ": "JWE"}
    raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return b64url_encode(raw), raw


def derive_keys(
    password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS
) -> Tuple[bytes, bytes]:
    """
    Derive both the MAC and encryption key material from the provided password.

    The function returns a tuple (mac_key, enc_key).
    """
    material = hashlib.pbkdf2_hmac(
        "sha512", password.encode("utf-8"), salt, iterations, dklen=64
    )
    return material[:32], material[32:]


def compute_tag(mac_key: bytes, protected: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Compute an authentication tag across the protected header, IV, and ciphertext."""
    mac = hmac.new(mac_key, digestmod=hashlib.sha256)
    mac.update(protected)
    mac.update(iv)
    mac.update(ciphertext)
    return mac.digest()


def _run_openssl_aes_cbc(key: bytes, iv: bytes, payload: bytes, decrypt: bool) -> bytes:
    """Thin wrapper around openssl enc for AES-256-CBC operations."""
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    if len(iv) != IV_LENGTH:
        raise ValueError("AES-CBC requires a 16-byte IV")

    cmd = [
        "openssl",
        "enc",
        "-aes-256-cbc",
        "-nosalt",
        "-K",
        key.hex(),
        "-iv",
        iv.hex(),
    ]
    if decrypt:
        cmd.append("-d")

    result = subprocess.run(
        cmd,
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "openssl command failed",
            result.stderr.decode("utf-8", errors="replace"),
        )
    return result.stdout


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Encrypt the plaintext with AES-256-CBC using PKCS#7 padding."""
    return _run_openssl_aes_cbc(key, iv, plaintext, decrypt=False)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt ciphertext previously produced by aes_cbc_encrypt."""
    return _run_openssl_aes_cbc(key, iv, ciphertext, decrypt=True)
