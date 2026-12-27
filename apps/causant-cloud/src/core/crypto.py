import os
import re
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv

load_dotenv()

_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_GEN_HINT = 'python -c "import secrets; print(secrets.token_hex(32))"'


def _load_master_key() -> bytes:
    raw_hex = (os.getenv("CAUSANT_VAULT_MASTER_KEY") or "").strip()
    if not raw_hex:
        raise RuntimeError(
            "CRITICAL: CAUSANT_VAULT_MASTER_KEY is missing from environment. "
            f"Generate a 64-char hex AES-256-GCM key with: {_GEN_HINT}"
        )
    if not _HEX_64_RE.fullmatch(raw_hex):
        raise RuntimeError(
            "CRITICAL: CAUSANT_VAULT_MASTER_KEY must be exactly 64 hexadecimal characters "
            f"(32 bytes for AES-256-GCM). Got length={len(raw_hex)}. "
            f"Generate a valid key with: {_GEN_HINT}"
        )
    return bytes.fromhex(raw_hex)


MASTER_KEY = _load_master_key()


def encrypt_vault_secret(plain_text: str) -> tuple[bytes, bytes]:
    """Encrypts a secret using AES-256-GCM with a securely generated 96-bit nonce."""
    aesgcm = AESGCM(MASTER_KEY)
    nonce = os.urandom(12)  # NIST standard 96-bit IV
    encrypted_data = aesgcm.encrypt(nonce, plain_text.encode("utf-8"), associated_data=None)
    return encrypted_data, nonce


def decrypt_vault_secret(encrypted_data: bytes, nonce: bytes) -> str:
    """Decrypts the vault secret back into RAM."""
    aesgcm = AESGCM(MASTER_KEY)
    decrypted_data = aesgcm.decrypt(nonce, encrypted_data, associated_data=None)
    return decrypted_data.decode("utf-8")