"""
W3Panel v2 — Django Settings
"""
import os
import socket
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_secret_key(base_dir: Path) -> str:
    """SECRET_KEY from env, else a 0600 key file under db/, else ephemeral random."""
    env_key = os.environ.get('SECRET_KEY', '').strip()
    if env_key:
        return env_key

    from django.utils.crypto import get_random_string

    key_file = base_dir / 'db' / 'secret_key'
    try:
        if key_file.exists():
            stored = key_file.read_text().strip()
            if stored:
                return stored
    except OSError:
        return get_random_string(50)

    # Atomic O_EXCL write so concurrent gunicorn workers share one key
    try:
        key_file.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        generated = get_random_string(50)
        with os.fdopen(fd, 'w') as fh:
            fh.write(generated)
        return generated
    except FileExistsError:
        return key_file.read_text().strip()
    except OSError:
        return get_random_string(50)


# Security
SECRET_KEY = _load_secret_key(BASE_DIR)
DEBUG = os.environ.get('DEBUG', 'False').lower() == 'true'


def _local_allowed_hosts() -> set:
    """localhost plus this machine's own names/addresses.

    Host headers must still match the server itself; environment entries
    (ALLOWED_HOSTS=a.com,b.com) extend this for reverse-proxy deployments.
    """
    hosts = {'localhost', '127.0.0.1', '[::1]'}
    try:
        hostname = socket.gethostname()
        hosts.add(hostname)
        for info in socket.getaddrinfo(hostname, None):
            addr = info[4][0]
            hosts.add(f'[{addr}]' if ':' in addr else addr)
    except OSError:
        pass
    return hosts


ALLOWED_HOSTS = sorted(
    {h.strip() for h in os.environ.get('ALLOWED_HOSTS', '').split(',') if h.strip()}
    | _local_allowed_hosts()
)
CSRF_TRUSTED_ORIGINS = [
    o.strip() for o in os.environ.get('CSRF_TRUSTED_ORIGINS', '').split(',') if o.strip()
]

# Version
from packages.core.version import get_panel_version
W3PANEL_VERSION = get_panel_version(BASE_DIR)

# Apps
INSTALLED_APPS = [
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'whitenoise',
    # W3Panel packages
    'packages.core',
    'packages.license',
    'packages.plugins',
    # W3Panel apps
    'apps.admin',
    'apps.user',
    'apps.api',
]

# Middleware
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'packages.core.middleware.PortSessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    # W3Panel middleware
    'packages.core.middleware.LicenseEnforcementMiddleware',
    'packages.core.middleware.PortIsolationMiddleware',
    'packages.core.middleware.RoleEnforcementMiddleware',
    'packages.core.middleware.APIRateLimitMiddleware',
]

# Database
DB_DIR = BASE_DIR / 'db'
DB_DIR.mkdir(exist_ok=True)
try:
    os.chmod(DB_DIR, 0o700)
    db_file = DB_DIR / 'panel.db'
    if db_file.exists():
        os.chmod(db_file, 0o600)
except OSError:
    pass

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': DB_DIR / 'panel.db',
    }
}

# Auth
AUTH_USER_MODEL = 'core.User'
SESSION_COOKIE_AGE = 1800
SESSION_EXPIRE_AT_BROWSER_CLOSE = False
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
LOGIN_URL = '/login/'

# Transport security (panel serves TLS directly via gunicorn in production)
if not DEBUG:
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True

# Static files
STATIC_URL = '/static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STATICFILES_DIRS = [
    BASE_DIR / 'static',
]

# Templates
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [
            BASE_DIR / 'templates',
        ],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.messages.context_processors.messages',
                'packages.core.context_processors.panel_context',
                'packages.core.context_processors.system_metrics',
            ],
        },
    },
]

# URLs
ROOT_URLCONF = 'panel.urls'
WSGI_APPLICATION = 'panel.wsgi.application'

# Ports
ADMIN_PORT = 2087
USER_PORT = 2083
API_PORT = 2080

# License
LICENSE_SERVER = 'https://license.lkylab.com/api/validate'
LICENSE_GRACE_PERIOD_DAYS = 7

# API
API_RATE_LIMIT = 50  # requests per minute
API_RATE_LIMIT_BURST = 100

# Logging
LOG_DIR = BASE_DIR / 'logs'
LOG_DIR.mkdir(exist_ok=True)

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '[{asctime}] {levelname} {name}: {message}',
            'style': '{',
        },
    },
    'handlers': {
        'console': {
            'level': 'INFO',
            'class': 'logging.StreamHandler',
            'formatter': 'verbose',
        },
        'file': {
            'level': 'WARNING',
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': LOG_DIR / 'panel.log',
            'maxBytes': 10 * 1024 * 1024,
            'backupCount': 10,
            'formatter': 'verbose',
        },
    },
    'loggers': {
        'w3panel': {
            'handlers': ['console', 'file'],
            'level': 'INFO',
            'propagate': True,
        },
    },
}