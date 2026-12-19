"""
W3Panel v2 — Core Auth
Session-based authentication with brute-force protection.
"""
import secrets
import hashlib
from datetime import timedelta

from django.utils import timezone
from django.http import HttpRequest

from .models import User, AuditLog


MAX_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
MAX_OTP_ATTEMPTS = 5
MAX_IP_FAILURES = 10
IP_FAILURE_WINDOW_MINUTES = 15


def _ip_is_throttled(ip_address: str) -> bool:
    """True when this source IP produced too many recent failed logins.

    Caps cross-account password spraying and sustained lockout abuse from a
    single address (the per-account lockout alone allows a drive-by DoS).
    Uses REMOTE_ADDR only - proxy headers are client-controlled.
    """
    if not ip_address:
        return False
    since = timezone.now() - timedelta(minutes=IP_FAILURE_WINDOW_MINUTES)
    return AuditLog.objects.filter(
        action='login_failed',
        ip_address=ip_address,
        timestamp__gte=since,
    ).count() >= MAX_IP_FAILURES
MAX_OTP_ATTEMPTS = 5


def register_otp_failure(request: HttpRequest) -> bool:
    """
    Count a failed 2FA code attempt inside the pending-2FA session window.
    Returns True once MAX_OTP_ATTEMPTS is reached (the caller must close the
    pending window and force a full re-login).
    """
    attempts = request.session.get('pending_2fa_attempts', 0) + 1
    request.session['pending_2fa_attempts'] = attempts
    return attempts >= MAX_OTP_ATTEMPTS


def clear_otp_attempts(request: HttpRequest) -> None:
    """Reset the OTP attempt counter."""
    request.session.pop('pending_2fa_attempts', None)


def authenticate_user(username: str, password: str, ip_address: str = '') -> tuple:
    """
    Authenticate user with brute-force protection.
    Returns (user, is_2fa_required) or raises ValueError.
    """
    # Check source-IP throttle first (covers unknown usernames too)
    if _ip_is_throttled(ip_address):
        raise ValueError('Too many failed attempts from your address. Try again in a few minutes.')

    try:
        user = User.objects.get(username=username, is_active=True)
    except User.DoesNotExist:
        # Allow sign-in with the account email address as well
        user = User.objects.filter(email__iexact=(username or '').strip(), is_active=True).first()
        if user is None:
            raise ValueError('Invalid credentials')

    # Check lockout
    if user.locked_until and user.locked_until > timezone.now():
        _log_action(user, 'login_failed', username, ip_address)
        remaining = int((user.locked_until - timezone.now()).total_seconds() / 60)
        raise ValueError(f'Account locked. Try again in {remaining} minutes.')

    # Check password
    if not user.check_password(password):
        _log_action(user, 'login_failed', username, ip_address)
        user.failed_logins += 1
        if user.failed_logins >= MAX_ATTEMPTS:
            user.locked_until = timezone.now() + timedelta(minutes=LOCKOUT_MINUTES)
            user.failed_logins = 0
            _log_action(user, 'login_lockout', username, ip_address)
        user.save(update_fields=['failed_logins', 'locked_until'])
        raise ValueError('Invalid credentials')

    # Successful auth — reset counters
    user.failed_logins = 0
    user.locked_until = None
    user.save(update_fields=['failed_logins', 'locked_until'])

    _log_action(user, 'login_success', username, ip_address)

    # Check if 2FA is required
    is_2fa_required = user.is_2fa_enabled and bool(user.otp_secret)
    return user, is_2fa_required


def create_session(request: HttpRequest, user: User) -> None:
    """Create session for authenticated user, rotating the session key
    to prevent session fixation."""
    request.session.cycle_key()
    request.session['user_id'] = user.pk
    request.session['role'] = user.role
    request.session.set_expiry(1800)  # 30 minutes


def destroy_session(request: HttpRequest) -> None:
    """Destroy user session."""
    user_id = request.session.get('user_id')
    if user_id:
        try:
            user = User.objects.get(pk=user_id)
            _log_action(user, 'logout', '', request.META.get('REMOTE_ADDR', ''))
        except User.DoesNotExist:
            pass
    request.session.flush()


def verify_2fa(user: User, code: str) -> bool:
    """Verify TOTP 2FA code."""
    if not user.otp_secret:
        return False

    import pyotp
    totp = pyotp.TOTP(user.otp_secret)
    return totp.verify(code, valid_window=1)


def _log_action(user, action, target='', ip_address=''):
    try:
        AuditLog.objects.create(
            user=user,
            action=action,
            target=target,
            ip_address=ip_address or None,
        )
    except Exception:
        pass
