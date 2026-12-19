"""Pin hardened panel settings: insecure defaults must never return."""
from django.conf import settings
from django.test import TestCase

import panel.settings as panel_settings

INSECURE_DEV_KEY = 'django-insecure-w3panel-dev-key-change-in-production'


class SettingsHardeningTests(TestCase):
    def test_secret_key_is_not_the_hardcoded_dev_default(self):
        self.assertNotEqual(settings.SECRET_KEY, INSECURE_DEV_KEY)
        self.assertNotEqual(panel_settings.SECRET_KEY, INSECURE_DEV_KEY)

    def test_allowed_hosts_do_not_accept_every_host(self):
        self.assertNotIn('*', settings.ALLOWED_HOSTS)
        self.assertNotIn('*', panel_settings.ALLOWED_HOSTS)
        self.assertTrue({'localhost', '127.0.0.1'} <= set(panel_settings.ALLOWED_HOSTS))

    def test_csrf_trusted_origins_not_wildcarded(self):
        self.assertNotIn('https://*', panel_settings.CSRF_TRUSTED_ORIGINS)
        self.assertNotIn('http://*', panel_settings.CSRF_TRUSTED_ORIGINS)

    def test_secure_cookie_and_hsts_flags_outside_debug(self):
        self.assertFalse(panel_settings.DEBUG)
        self.assertTrue(getattr(panel_settings, 'SESSION_COOKIE_SECURE', False))
        self.assertTrue(getattr(panel_settings, 'CSRF_COOKIE_SECURE', False))
        self.assertGreater(getattr(panel_settings, 'SECURE_HSTS_SECONDS', 0), 0)
