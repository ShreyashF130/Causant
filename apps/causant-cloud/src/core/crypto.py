import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
load_dotenv()
# In a true monopoly, this key is fetched dynamically from AWS KMS or HashiCorp Vault.
# For now, it is a 32-byte (256-bit) hex string stored securely in your server's .env file.
MASTER_KEY_HEX = os.getenv("CAUSANT_VAULT_MASTER_KEY")
if not MASTER_KEY_HEX:
    raise RuntimeError("CRITICAL: CAUSANT_VAULT_MASTER_KEY is missing from environment.")

MASTER_KEY = bytes.fromhex(MASTER_KEY_HEX)

def encrypt_vault_secret(plain_text: str) -> tuple[bytes, bytes]:
    """Encrypts a secret using AES-256-GCM with a securely generated 96-bit nonce."""
    aesgcm = AESGCM(MASTER_KEY)
    nonce = os.urandom(12)  # NIST standard 96-bit IV
    encrypted_data = aesgcm.encrypt(nonce, plain_text.encode('utf-8'), associated_data=None)
    return encrypted_data, nonce

def decrypt_vault_secret(encrypted_data: bytes, nonce: bytes) -> str:
    """Decrypts the vault secret back into RAM."""
    aesgcm = AESGCM(MASTER_KEY)
    decrypted_data = aesgcm.decrypt(nonce, encrypted_data, associated_data=None)
    return decrypted_data.decode('utf-8')