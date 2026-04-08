#!/usr/bin/env python3
"""
Simple password vault — two-factor encryption with integrity checking.

Each password is encrypted using BOTH:
  1. Your master password (same for all accounts, memorized)
  2. A per-account code (unique per account, stored separately)

Features:
  - HMAC integrity check detects tampering of vault.json
  - Encrypted backup path ("safe") — only you know where backups go
  - Auto-compressed backup on every add/remove/regen

Usage:
    python vault.py add <account>        Store a password
    python vault.py get <account>        Decrypt and show a password
    python vault.py remove <account>     Remove an entry
    python vault.py list                 List all account names
    python vault.py regen <account>      Change master/code without changing password
    python vault.py safe                 Set or change the backup directory
    python vault.py verify               Check vault integrity

NOT suitable for high-security use. Fine for minor personal accounts.
"""

import hashlib
import hmac
import json
import os
import sys
import getpass
import gzip
import shutil
import base64
import time
from pathlib import Path
from datetime import datetime


DB = Path(__file__).parent / "vault.json"


# --- Crypto helpers (stdlib only) ---

def derive_key(master: str, account_code: str, salt: bytes, length: int) -> bytes:
    """Derive a key from master password + per-account code + salt."""
    combined = master.encode() + b":" + account_code.encode() + b":" + salt
    key = combined
    for _ in range(100_000):
        key = hashlib.sha256(key).digest()
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(key + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(d ^ key[i % len(key)] for i, d in enumerate(data))


def encrypt(plaintext: str, master: str, account_code: str) -> dict:
    salt = os.urandom(16)
    key = derive_key(master, account_code, salt, len(plaintext.encode()))
    ct = xor_bytes(plaintext.encode(), key)
    return {
        "salt": base64.b64encode(salt).decode(),
        "data": base64.b64encode(ct).decode(),
    }


def decrypt(entry: dict, master: str, account_code: str) -> str:
    salt = base64.b64decode(entry["salt"])
    ct = base64.b64decode(entry["data"])
    key = derive_key(master, account_code, salt, len(ct))
    return xor_bytes(ct, key).decode()


def encrypt_simple(plaintext: str, master: str) -> dict:
    """Encrypt with master password only (no account code). Used for safe path."""
    return encrypt(plaintext, master, "")


def decrypt_simple(entry: dict, master: str) -> str:
    """Decrypt with master password only."""
    return decrypt(entry, master, "")


# --- HMAC integrity ---

def compute_hmac(data: dict, master: str) -> str:
    """Compute HMAC-SHA256 over vault accounts data."""
    # Sort keys for deterministic serialization
    accounts = {k: v for k, v in data.items() if k not in ("_hmac", "_safe")}
    safe = data.get("_safe")
    payload = json.dumps(accounts, sort_keys=True).encode()
    if safe:
        payload += json.dumps(safe, sort_keys=True).encode()
    return hmac.new(master.encode(), payload, hashlib.sha256).hexdigest()


def verify_hmac(data: dict, master: str) -> bool:
    """Verify vault integrity. Returns True if valid or no HMAC set yet."""
    stored = data.get("_hmac")
    if not stored:
        return True  # First run, no HMAC yet
    return hmac.compare_digest(stored, compute_hmac(data, master))


# --- Storage ---

def load() -> dict:
    if DB.exists():
        return json.loads(DB.read_text())
    return {}


def save(data: dict, master: str):
    data["_hmac"] = compute_hmac(data, master)
    DB.write_text(json.dumps(data, indent=2))


def get_accounts(data: dict) -> dict:
    """Return only account entries (no metadata keys)."""
    return {k: v for k, v in data.items() if not k.startswith("_")}


# --- Backup ---

def do_backup(data: dict, master: str):
    """Compress and copy vault.json to the safe location if configured."""
    safe_entry = data.get("_safe")
    if not safe_entry:
        return
    try:
        safe_dir = Path(decrypt_simple(safe_entry, master))
    except Exception:
        print("  Warning: could not decrypt safe path, skipping backup.")
        return
    if not safe_dir.exists():
        try:
            safe_dir.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            print(f"  Warning: could not create safe dir: {e}")
            return
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = safe_dir / f"vault_backup_{ts}.json.gz"
    with gzip.open(backup_path, "wt") as f:
        json.dump(data, f, indent=2)
    # Keep only the 5 most recent backups
    backups = sorted(safe_dir.glob("vault_backup_*.json.gz"))
    for old in backups[:-5]:
        old.unlink()
    print(f"  Backup saved ({backup_path.name})")


# --- Account code generation ---

def gen_account_code(account: str) -> str:
    seed = f"{account}:{time.time()}".encode() + os.urandom(16)
    return base64.b64encode(hashlib.sha256(seed).digest()[:12]).decode()


# --- Commands ---

def cmd_add(account: str):
    master = getpass.getpass("Master password: ")
    data = load()
    if not verify_hmac(data, master):
        print("WARNING: vault.json may have been tampered with!")
        if input("Continue anyway? (y/n): ").lower() != "y":
            return
    code = gen_account_code(account)
    pw = getpass.getpass(f"Password for '{account}': ")
    confirm = getpass.getpass(f"Confirm password for '{account}': ")
    if pw != confirm:
        print("Passwords don't match.")
        return
    data[account] = encrypt(pw, master, code)
    save(data, master)
    do_backup(data, master)
    print(f"Stored encrypted password for '{account}'")
    print()
    print(f"  ╔══════════════════════════════════════╗")
    print(f"  ║  Account code: {code:<21s}║")
    print(f"  ╚══════════════════════════════════════╝")
    print()
    print(f"  Save this somewhere separate! You need it to decrypt.")


def cmd_get(account: str):
    data = load()
    if account not in data:
        print(f"No entry for '{account}'")
        return
    master = getpass.getpass("Master password: ")
    if not verify_hmac(data, master):
        print("WARNING: vault.json may have been tampered with!")
        if input("Continue anyway? (y/n): ").lower() != "y":
            return
    code = getpass.getpass(f"Account code for '{account}': ")
    try:
        pw = decrypt(data[account], master, code)
        print(f"Password for '{account}': {pw}")
    except UnicodeDecodeError:
        print("Wrong master password or account code.")


def cmd_remove(account: str):
    data = load()
    if account not in data:
        print(f"No entry for '{account}'")
        return
    master = getpass.getpass("Master password: ")
    if not verify_hmac(data, master):
        print("WARNING: vault.json may have been tampered with!")
        if input("Continue anyway? (y/n): ").lower() != "y":
            return
    if input(f"Remove '{account}'? (y/n): ").lower() == "y":
        del data[account]
        save(data, master)
        do_backup(data, master)
        print(f"Removed '{account}'")


def cmd_regen(account: str):
    data = load()
    if account not in data:
        print(f"No entry for '{account}'")
        return
    print("Enter CURRENT credentials:")
    old_master = getpass.getpass("Master password: ")
    if not verify_hmac(data, old_master):
        print("WARNING: vault.json may have been tampered with!")
        if input("Continue anyway? (y/n): ").lower() != "y":
            return
    old_code = getpass.getpass(f"Account code for '{account}': ")
    try:
        pw = decrypt(data[account], old_master, old_code)
    except UnicodeDecodeError:
        print("Wrong master password or account code.")
        return
    print("Enter NEW credentials:")
    new_master = getpass.getpass("New master password: ")
    new_code = gen_account_code(account)
    data[account] = encrypt(pw, new_master, new_code)
    # Re-encrypt safe path with new master if it exists
    safe_entry = data.get("_safe")
    if safe_entry:
        try:
            safe_path = decrypt_simple(safe_entry, old_master)
            data["_safe"] = encrypt_simple(safe_path, new_master)
        except Exception:
            print("  Warning: could not re-encrypt safe path.")
    save(data, new_master)
    do_backup(data, new_master)
    print(f"Re-encrypted '{account}'")
    print()
    print(f"  ╔══════════════════════════════════════╗")
    print(f"  ║  New account code: {new_code:<17s}║")
    print(f"  ╚══════════════════════════════════════╝")
    print()
    print(f"  Save this somewhere separate!")


def cmd_safe():
    master = getpass.getpass("Master password: ")
    data = load()
    if not verify_hmac(data, master):
        print("WARNING: vault.json may have been tampered with!")
        if input("Continue anyway? (y/n): ").lower() != "y":
            return
    safe_entry = data.get("_safe")
    if safe_entry:
        try:
            current = decrypt_simple(safe_entry, master)
            print(f"Current safe location: {current}")
        except Exception:
            print("Could not decrypt current safe path (wrong master password?).")
    path = input("New safe directory path (empty to keep current): ").strip()
    if not path:
        return
    data["_safe"] = encrypt_simple(path, master)
    save(data, master)
    print(f"Safe location set. Backups will go to: {path}")


def cmd_verify():
    master = getpass.getpass("Master password: ")
    data = load()
    if not data.get("_hmac"):
        print("No HMAC stored yet — vault hasn't been signed.")
        return
    if verify_hmac(data, master):
        print("Vault integrity OK ✓")
    else:
        print("INTEGRITY CHECK FAILED ✗ — vault may have been tampered with!")


def cmd_list():
    data = load()
    accounts = get_accounts(data)
    if not accounts:
        print("Vault is empty.")
        return
    print(f"{len(accounts)} account(s):")
    for name in sorted(accounts):
        print(f"  {name}")


# --- Main ---

COMMANDS = {
    "add": cmd_add,
    "get": cmd_get,
    "remove": cmd_remove,
    "regen": cmd_regen,
    "safe": cmd_safe,
    "verify": cmd_verify,
    "list": cmd_list,
}

NO_ACCOUNT = {"list", "safe", "verify"}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(__doc__)
        sys.exit(1)

    cmd = sys.argv[1]

    if cmd in NO_ACCOUNT:
        COMMANDS[cmd]()
    elif len(sys.argv) < 3:
        print(f"Usage: python vault.py {cmd} <account>")
        sys.exit(1)
    else:
        COMMANDS[cmd](sys.argv[2])


if __name__ == "__main__":
    main()
