# vault

A single-file, zero-dependency password vault with two-factor encryption.

Each password is encrypted using **both** a master password (memorized) and a unique per-account code (stored separately). An attacker needs both to decrypt anything.

```
$ python vault.py add github
Master password:
Password for 'github':
Confirm password for 'github':
Stored encrypted password for 'github'

  ╔══════════════════════════════════════╗
  ║  Account code: a1B2c3D4e5F6g7H8     ║
  ╚══════════════════════════════════════╝

  Save this somewhere separate! You need it to decrypt.
```

## Why?

Most password managers use a single master password. If it's compromised, everything is exposed. Vault splits the secret into two pieces — something you **know** (master password) and something you **have** (per-account code). Lose one, and the attacker still has nothing.

It's also ~300 lines of Python with no dependencies. You can read the entire thing in 10 minutes and understand exactly what it's doing with your passwords.

## Usage

```bash
python vault.py add <account>      # Store a password
python vault.py get <account>      # Decrypt and show a password
python vault.py remove <account>   # Remove an entry
python vault.py list               # List all account names
python vault.py regen <account>    # Re-encrypt with new master/code
python vault.py safe               # Set encrypted backup directory
python vault.py verify             # Check vault integrity
```

## How it works

- **Key derivation**: Master password + account code + random salt → 100,000 rounds of SHA-256 (PBKDF-style)
- **Encryption**: XOR stream cipher with the derived key
- **Integrity**: HMAC-SHA256 over the entire vault detects tampering
- **Backups**: Auto-compressed gzip backups on every write, rotated to keep the last 5
- **Storage**: Everything lives in `vault.json` next to the script

## Security model

This is a personal tool, not a production security product. Specifically:

- ✅ Two-factor encryption (master + per-account code)
- ✅ Slow key derivation (100k iterations) to resist brute force
- ✅ HMAC integrity checking
- ✅ Random salt per entry
- ✅ Zero dependencies (stdlib only — nothing to supply-chain attack)
- ⚠️ XOR stream cipher, not AES — fine for personal use, not for state secrets
- ⚠️ No memory protection — passwords exist in plaintext in RAM briefly
- ⚠️ No clipboard integration — passwords print to stdout

## Requirements

Python 3.6+. No pip install, no venv, no dependencies.

## License

MIT
