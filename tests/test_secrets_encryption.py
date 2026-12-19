"""Item-16 hardening: BackupDestination secrets are encrypted at rest.

Key source (hybrid): W3PANEL_SECRETS_KEY env if set, else derived from
the db/secret_key material — so DB backups alone never expose credentials.
"""
import base64
import os
from unittest.mock import patch

from django.db import connection
from django.test import TestCase

from packages.core.models import BackupDestination, Package, User


class SecretsAtRestTests(TestCase):
    def setUp(self):
        Package.objects.create(name='Enc Plan', disk_limit_mb=1000, bandwidth_limit_gb=10)
        self.user = User.objects.create_user('secuser', 'secuser@local.test', 'Pass123!')

    def _raw_value(self, column: str) -> str:
        """Read the stored value straight from SQLite (bypasses field decryption)."""
        with connection.cursor() as cur:
            cur.execute(
                f'SELECT {column} FROM w3panel_backup_destination WHERE owner_id = %s',
                [self.user.pk],
            )
            rows = cur.fetchall()
        return str(rows[0][0]) if rows else ''

    def _make_destination(self) -> BackupDestination:
        return BackupDestination.objects.create(
            owner=self.user,
            name='enc-dest',
            dest_type='s3',
            sftp_password='sftp-pass-123',
            sftp_private_key='-----BEGIN OPENSSH PRIVATE KEY-----abc',
            s3_secret_key='super-secret-s3-key-42',
            restic_password='restic-pass-123',
        )

    def test_all_secrets_encrypted_at_rest_and_decrypted_on_read(self):
        dest = self._make_destination()
        # ORM reads return plaintext
        dest.refresh_from_db()
        self.assertEqual(dest.s3_secret_key, 'super-secret-s3-key-42')
        self.assertEqual(dest.sftp_password, 'sftp-pass-123')
        self.assertEqual(dest.restic_password, 'restic-pass-123')
        self.assertIn('OPENSSH PRIVATE KEY', dest.sftp_private_key)

        # Raw storage holds ciphertext, never plaintext
        for column, secret in (
            ('s3_secret_key', 'super-secret-s3-key-42'),
            ('sftp_password', 'sftp-pass-123'),
            ('restic_password', 'restic-pass-123'),
            ('sftp_private_key', '-----BEGIN OPENSSH PRIVATE KEY-----'),
        ):
            raw = self._raw_value(column)
            self.assertTrue(raw.startswith('enc1:'), f'{column} not encrypted: {raw[:40]}')
            self.assertNotIn(secret, raw)

    def test_ciphertext_differs_between_saves(self):
        dest = self._make_destination()
        first = self._raw_value('s3_secret_key')
        dest.s3_secret_key = 'super-secret-s3-key-42'
        dest.save(update_fields=['s3_secret_key'])
        second = self._raw_value('s3_secret_key')
        self.assertNotEqual(first, second)  # random nonce per encryption

    def test_preencrypted_value_is_not_double_encrypted(self):
        from packages.core.crypto import encrypt_value
        dest = self._make_destination()
        token = encrypt_value('roundtrip-x')
        BackupDestination.objects.filter(pk=dest.pk).update(s3_secret_key=token)
        dest.refresh_from_db()
        self.assertEqual(dest.s3_secret_key, 'roundtrip-x')
        self.assertEqual(self._raw_value('s3_secret_key').count('enc1:'), 1)

    def test_wrong_key_fails_closed_without_plaintext(self):
        dest = self._make_destination()
        with patch.dict(os.environ, {'W3PANEL_SECRETS_KEY': 'a-different-key'}):
            dest.refresh_from_db()
            self.assertEqual(dest.s3_secret_key, '')
            self.assertEqual(dest.sftp_password, '')
            self.assertEqual(dest.restic_password, '')
            self.assertEqual(dest.sftp_private_key, '')

    def test_env_key_is_used_when_present(self):
        with patch.dict(os.environ, {'W3PANEL_SECRETS_KEY': 'deployment-key'}):
            dest = self._make_destination()
            # Decryptable under the same env key
            dest.refresh_from_db()
            self.assertEqual(dest.s3_secret_key, 'super-secret-s3-key-42')
            env_raw = self._raw_value('s3_secret_key')
        # ...but NOT decryptable once the env key is gone (file-derived key)
        dest.refresh_from_db()
        self.assertEqual(dest.s3_secret_key, '')

    def test_crypto_roundtrip_unit(self):
        from packages.core.crypto import decrypt_value, encrypt_value
        token = encrypt_value('hello w3panel')
        self.assertTrue(token.startswith('enc1:'))
        self.assertNotIn('hello', base64.urlsafe_b64decode(token[5:]).decode('latin-1'))
        self.assertEqual(decrypt_value(token), 'hello w3panel')
        # plaintext passthrough (legacy/empty values)
        self.assertEqual(decrypt_value(''), '')
        self.assertEqual(decrypt_value('plain'), 'plain')
