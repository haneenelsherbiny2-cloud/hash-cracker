"""Application settings shared by the CLI and web interface."""
from pathlib import Path
import os
import secrets

BASE_DIR = Path(__file__).resolve().parent
WORDLIST_DIR = (BASE_DIR / "data" / "wordlists").resolve()
SUPPORTED_ALGORITHMS = ("MD5", "NTLM", "SHA-1", "SHA-256", "SHA-512")
SUPPORTED_ATTACKS = ("dictionary", "brute_force")
MAX_WORDLIST_BYTES = 100 * 1024 * 1024
MAX_BRUTE_FORCE_LENGTH = 6
SECRET_KEY = os.environ.get("HASH_CRACKER_SECRET_KEY") or secrets.token_hex(32)
