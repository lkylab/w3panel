"""
W3Panel v2 — Secrets-at-rest encryption (AES-256-GCM).

Key source (hybrid):
  1. W3PANEL_SECRETS_KEY environment variable if set (lets deployments keep
     the key out of DB backups), or
  2. derived (SHA-256) from the db/secret_key material created by settings.py.

Ciphertext format: 'enc1:' + urlsafe_b64(nonce[12] || AESGCM ciphertext+tag).
"""
import base64
import hashlib
import logging
import os
from pathlib import Path

logger = logging.getLogger('w3panel.secrets')

PREFIX = 'enc1:'
_NONCE_LEN = 12


def get_secrets_key() -> bytes:
    """32-byte AES key from env var, else derived from db/secret_key material."""
    env = os.environ.get('W3PANEL_SECRETS_KEY', '').strip()
    if env:
        return hashlib.sha256(('w3p-secrets:' + env).encode()).digest()

    material = ''
    key_file = Path(__file__).resolve().parents[2] / 'db' / 'secret_key'
    try:
        material = key_file.read_text().strip()
    except OSError:
        pass
    if not material:
        from django.conf import settings
        material = settings.SECRET_KEY
    return hashlib.sha256(('w3p-secrets:' + material).encode()).digest()


def encrypt_value(plaintext: str) -> str:
    """Encrypt a secret for storage. Never returns plaintext."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = get_secrets_key()
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode('utf-8'), None)
    return PREFIX + base64.urlsafe_b64encode(nonce + ct).decode('ascii')


def decrypt_value(token: str) -> str:
    """Decrypt a stored secret. Plaintext values pass through unchanged;
    undecryptable values (key rotated/corrupted) fail closed to ''."""
    if not token:
        return ''
    if not token.startswith(PREFIX):
        return token
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        blob = base64.urlsafe_b64decode(token[len(PREFIX):].encode('ascii'))
        nonce, ct = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
        return AESGCM(get_secrets_key()).decrypt(nonce, ct, None).decode('utf-8')
    except Exception:
        logger.warning('Could not decrypt a stored secret (key changed or value corrupted).')
        return ''
