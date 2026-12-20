"""
W3Panel v2 — Core Utilities
"""
import os
import re
import shlex
import secrets
import subprocess
import time
from django.http import HttpRequest

_SAFE_SUDO_USER_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$')
_BLOCKED_TENANT_SUDO_USERS = frozenset({'root', 'w3panel'})

# ---------------------------------------------------------------------------
# Status caching (expensive install/probe checks) + pagination helpers
# ---------------------------------------------------------------------------
_STATUS_CACHE = {}
_STATUS_CACHE_TTL = 60.0


def cached_status(key: str, fn):
    """Process-local 60s TTL cache for expensive install/status probes."""
    now = time.time()
    entry = _STATUS_CACHE.get(key)
    if entry and now - entry[0] < _STATUS_CACHE_TTL:
        return entry[1]
    value = fn()
    _STATUS_CACHE[key] = (now, value)
    return value


def reset_status_cache():
    """Clear the status cache (tests and install/uninstall flows)."""
    _STATUS_CACHE.clear()


def paginate_qs(request, queryset, default_per_page=25):
    """Paginate a queryset/list from ?page= and ?per_page= query params.

    Returns (page_obj, querystring_without_page).
    """
    from django.core.paginator import Paginator

    try:
        per_page = int(request.GET.get('per_page', default_per_page))
    except (TypeError, ValueError):
        per_page = default_per_page
    per_page = min(max(1, per_page), 100)

    paginator = Paginator(queryset, per_page)
    try:
        page_number = int(request.GET.get('page', 1))
    except (TypeError, ValueError):
        page_number = 1
    page_obj = paginator.get_page(page_number)

    params = request.GET.copy()
    params.pop('page', None)
    return page_obj, params.urlencode()


def get_client_ip(request: HttpRequest) -> str:
    """Get client IP address from request."""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', '0.0.0.0')


def _build_terminal_cmd(script: str, extra_args: list[str] | None = None,
                        sudo_user: str = None, use_sudo: bool = False,
                        home_dir: str = None) -> tuple[list[str], str | None]:
    """Build subprocess argv and parent cwd for terminal execution/completion."""
    args = list(extra_args) if extra_args else []
    if use_sudo and sudo_user:
        if (sudo_user.lower() in _BLOCKED_TENANT_SUDO_USERS
                or not _SAFE_SUDO_USER_RE.fullmatch(sudo_user)):
            raise ValueError('Disallowed terminal execution user.')
        safe_home = home_dir if home_dir else f'/home/{sudo_user}'
        cmd = [
            'sudo', '-n', '-H', '-u', sudo_user, '--',
            'env', '-i',
            f'HOME={safe_home}',
            f'USER={sudo_user}',
            f'LOGNAME={sudo_user}',
            'PATH=/usr/local/bin:/usr/bin:/bin',
            'TERM=xterm-256color',
            'LANG=C.UTF-8',
            'bash', '-c', script, 'w3p-term', *args,
        ]
        return cmd, '/'
    if use_sudo:
        return ['sudo', '-n', '--', 'bash', '-c', script, 'w3p-term', *args], None
    return ['bash', '-c', script, 'w3p-term', *args], None


def run_terminal_command(request: HttpRequest, cmd: str, default_cwd: str, session_key: str,
                         sudo_user: str = None, use_sudo: bool = False, timeout: int = 15,
                         home_dir: str = None) -> dict:
    """Execute a shell command while preserving working directory across requests."""
    current_cwd = request.session.get(session_key) or default_cwd
    marker = f"__W3P_CWD_{secrets.token_hex(8)}__"
    script = (
        f"cd {shlex.quote(current_cwd)} 2>/dev/null || cd {shlex.quote(default_cwd)}\n"
        f"{{\n{cmd}\n}}\n"
        f"__w3p_rc=$?\n"
        f"printf '\\n{marker}:%s' \"$PWD\"\n"
        f"exit $__w3p_rc"
    )

    run_cmd, proc_cwd = _build_terminal_cmd(
        script, sudo_user=sudo_user, use_sudo=use_sudo, home_dir=home_dir
    )
    res = subprocess.run(run_cmd, capture_output=True, text=True, timeout=timeout, cwd=proc_cwd)
    stdout = res.stdout or ''
    new_cwd = current_cwd

    marker_prefix = f"{marker}:"
    idx = stdout.rfind(marker_prefix)
    if idx != -1:
        parsed = stdout[idx + len(marker_prefix):].splitlines()[0].strip()
        if parsed:
            new_cwd = parsed
            request.session[session_key] = new_cwd
        stdout = stdout[:idx]
        if stdout.endswith('\n'):
            stdout = stdout[:-1]

    display_cwd = new_cwd
    if home_dir:
        norm_home = os.path.normpath(home_dir)
        norm_cwd = os.path.normpath(new_cwd)
        if norm_cwd == norm_home:
            display_cwd = '~'
        elif norm_cwd.startswith(norm_home + os.sep):
            display_cwd = '~/' + norm_cwd[len(norm_home) + 1:]

    return {
        'stdout': stdout,
        'stderr': res.stderr,
        'returncode': res.returncode,
        'cwd': display_cwd,
    }


def _split_completion_context(line: str, cursor: int) -> tuple[int, str, str]:
    """Return (token_start, token, mode) where mode is 'cmd', 'dir', or 'file'."""
    cursor = max(0, min(cursor, len(line)))
    before = line[:cursor]

    # Locate the start of the current segment after |, ||, &&, ;, (
    seg_start = 0
    for sep_idx, ch in enumerate(before):
        if ch in ('|', ';', '&', '('):
            seg_start = sep_idx + 1
    segment = before[seg_start:]

    # Locate the start of the current token within the segment
    tok_rel = len(segment)
    for i in range(len(segment) - 1, -1, -1):
        if segment[i].isspace() or segment[i] in ('>', '<'):
            break
        tok_rel = i
    token_start = seg_start + tok_rel
    token = before[token_start:cursor]

    preceding = segment[:tok_rel].strip()
    if not preceding:
        mode = 'file' if '/' in token else 'cmd'
    else:
        first_word = preceding.split()[0]
        mode = 'dir' if first_word in ('cd', 'pushd', 'rmdir') else 'file'

    return token_start, token, mode


def complete_terminal_command(request: HttpRequest, line: str, cursor: int, default_cwd: str,
                              session_key: str, sudo_user: str = None, use_sudo: bool = False,
                              timeout: int = 5, home_dir: str = None) -> dict:
    """Perform bash compgen-based tab completion within the terminal's execution context."""
    cursor = max(0, min(cursor, len(line)))
    token_start, token, mode = _split_completion_context(line, cursor)
    current_cwd = request.session.get(session_key) or default_cwd

    tilde_prefix = False
    lookup_token = token
    if home_dir and mode != 'cmd' and (token == '~' or token.startswith('~/')):
        tilde_prefix = True
        norm_home = os.path.normpath(home_dir)
        lookup_token = norm_home + token[1:]

    # Pass lookup_token strictly as positional arg "$1" so bash never evaluates it.
    if mode == 'cmd':
        script = (
            'cd "$1" 2>/dev/null || cd "$2"\n'
            'compgen -c -- "$3" | sort -u\n'
        )
    elif mode == 'dir':
        script = (
            'cd "$1" 2>/dev/null || cd "$2"\n'
            'compgen -d -- "$3" | sort -u | while IFS= read -r p; do printf "%s/\\n" "$p"; done\n'
        )
    else:
        script = (
            'cd "$1" 2>/dev/null || cd "$2"\n'
            'compgen -f -- "$3" | sort -u | while IFS= read -r p; do '
            'if [ -d "$p" ]; then printf "%s/\\n" "$p"; else printf "%s\\n" "$p"; fi; done\n'
        )

    run_cmd, proc_cwd = _build_terminal_cmd(
        script,
        extra_args=[current_cwd, default_cwd, lookup_token],
        sudo_user=sudo_user,
        use_sudo=use_sudo,
        home_dir=home_dir,
    )
    res = subprocess.run(run_cmd, capture_output=True, text=True, timeout=timeout, cwd=proc_cwd)
    raw_matches = [m for m in (res.stdout or '').splitlines() if m]

    matches = []
    norm_home = os.path.normpath(home_dir) if home_dir else ''
    for m in raw_matches:
        if tilde_prefix and norm_home and m.startswith(norm_home):
            m = '~' + m[len(norm_home):]
        matches.append(m)

    if not matches:
        return {'line': line, 'cursor': cursor, 'matches': [], 'truncated': False}

    if len(matches) == 1:
        replacement = matches[0]
        if not replacement.endswith('/'):
            replacement += ' '
        new_line = line[:token_start] + replacement + line[cursor:]
        new_cursor = token_start + len(replacement)
        return {'line': new_line, 'cursor': new_cursor, 'matches': matches, 'truncated': False}

    common = os.path.commonprefix(matches)
    if len(common) > len(token):
        new_line = line[:token_start] + common + line[cursor:]
        new_cursor = token_start + len(common)
        return {
            'line': new_line,
            'cursor': new_cursor,
            'matches': matches[:60],
            'truncated': len(matches) > 60,
        }

    return {
        'line': line,
        'cursor': cursor,
        'matches': matches[:60],
        'truncated': len(matches) > 60,
    }
