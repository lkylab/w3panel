"""
W3Panel v2 — Syntax Checking for File Manager Code Editor
All checks are strictly parse/lint-only (never execute user code).
"""
import ast
import configparser
import json
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

MAX_SYNTAX_CHECK_BYTES = 2 * 1024 * 1024  # 2 MB
CHECK_TIMEOUT_SECONDS = 5

SUPPORTED_LANGUAGES = (
    'php',
    'html',
    'xml',
    'css',
    'javascript',
    'json',
    'python',
    'shell',
    'sql',
    'yaml',
    'ini',
    'nginx',
    'markdown',
    'text',
)

_EXT_TO_LANG = {
    '.php': 'php',
    '.phtml': 'php',
    '.php5': 'php',
    '.php7': 'php',
    '.php8': 'php',
    '.inc': 'php',
    '.html': 'html',
    '.htm': 'html',
    '.xhtml': 'html',
    '.xml': 'xml',
    '.svg': 'xml',
    '.rss': 'xml',
    '.atom': 'xml',
    '.xsl': 'xml',
    '.xslt': 'xml',
    '.css': 'css',
    '.scss': 'css',
    '.sass': 'css',
    '.less': 'css',
    '.js': 'javascript',
    '.mjs': 'javascript',
    '.cjs': 'javascript',
    '.jsx': 'javascript',
    '.ts': 'javascript',
    '.tsx': 'javascript',
    '.json': 'json',
    '.jsonc': 'json',
    '.py': 'python',
    '.pyw': 'python',
    '.sh': 'shell',
    '.bash': 'shell',
    '.zsh': 'shell',
    '.sql': 'sql',
    '.yaml': 'yaml',
    '.yml': 'yaml',
    '.ini': 'ini',
    '.cfg': 'ini',
    '.cnf': 'ini',
    '.env': 'ini',
    '.properties': 'ini',
    '.conf': 'nginx',
    '.md': 'markdown',
    '.markdown': 'markdown',
    '.txt': 'text',
    '.log': 'text',
}

_BASENAME_TO_LANG = {
    '.htaccess': 'nginx',
    '.htpasswd': 'text',
    '.user.ini': 'ini',
    'php.ini': 'ini',
    'nginx.conf': 'nginx',
    '.env': 'ini',
    '.env.local': 'ini',
    '.env.production': 'ini',
    '.env.development': 'ini',
    '.env.example': 'ini',
    '.bashrc': 'shell',
    '.bash_profile': 'shell',
    '.profile': 'shell',
    '.zshrc': 'shell',
    '.gitignore': 'text',
    'dockerfile': 'shell',
}

_PHP_ERROR_RE = re.compile(
    r'(?:Parse|Fatal|Syntax)\s+error:\s*(.+?)\s+in\s+Standard input code\s+on\s+line\s+(\d+)',
    re.IGNORECASE,
)
_BASH_ERROR_RE = re.compile(r'^(?:\S*/)?(?:bash|sh):\s*(?:line\s+)?(\d+):\s*(.+)$', re.IGNORECASE)
_NODE_LOC_RE = re.compile(r':(\d+)(?::(\d+))?\s*$')

_HTML_VOID_TAGS = frozenset({
    'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
    'link', 'meta', 'param', 'source', 'track', 'wbr',
})
_HTML_OPTIONAL_CLOSE_TAGS = frozenset({
    'html', 'head', 'body', 'p', 'li', 'dt', 'dd', 'option', 'optgroup',
    'colgroup', 'thead', 'tbody', 'tfoot', 'tr', 'td', 'th', 'rt', 'rp',
})


def detect_language(filename: str, explicit: str = '') -> str:
    """Detect canonical editor language from explicit override or filename."""
    exp = (explicit or '').strip().lower()
    if exp in SUPPORTED_LANGUAGES:
        return exp

    base = os.path.basename(filename or '').lower()
    if base in _BASENAME_TO_LANG:
        return _BASENAME_TO_LANG[base]
    if base.startswith('.env.'):
        return 'ini'
    if base.endswith('.blade.php'):
        return 'php'

    _, ext = os.path.splitext(base)
    return _EXT_TO_LANG.get(ext, 'text')


def _make_error(message: str, line: int = 1, column: int = 1, severity: str = 'error') -> dict:
    return {
        'line': max(1, int(line or 1)),
        'column': max(1, int(column or 1)),
        'severity': severity if severity in ('error', 'warning') else 'error',
        'message': (message or 'Syntax error').strip(),
    }


def _find_php_binary() -> str | None:
    """Locate a PHP CLI binary without hardcoding a single version."""
    found = shutil.which('php')
    if found:
        return found
    candidates = []
    for pattern in ('/usr/bin/php*', '/usr/local/lsws/lsphp*/bin/php'):
        parent = Path(pattern).parent
        if '*' in str(parent):
            for p in sorted(Path('/').glob(pattern.lstrip('/')), reverse=True):
                if p.is_file() and os.access(p, os.X_OK):
                    candidates.append(str(p))
        elif parent.is_dir():
            for p in sorted(parent.glob(Path(pattern).name), reverse=True):
                if re.fullmatch(r'php\d+\.\d+', p.name) and p.is_file() and os.access(p, os.X_OK):
                    candidates.append(str(p))
    return candidates[0] if candidates else None


def _run_linter(cmd: list[str], stdin_data: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        input=stdin_data,
        shell=False,
        capture_output=True,
        text=True,
        timeout=CHECK_TIMEOUT_SECONDS,
    )


def _check_php(content: str) -> tuple[bool, str, list[dict]]:
    php_bin = _find_php_binary()
    if not php_bin:
        return False, '', []
    if not content.strip():
        return True, 'php -l', []
    proc = _run_linter(
        [php_bin, '-d', 'display_errors=stderr', '-d', 'log_errors=0', '-l'],
        stdin_data=content,
    )
    if proc.returncode == 0:
        return True, 'php -l', []
    output = f"{proc.stderr or ''}\n{proc.stdout or ''}".strip()
    m = _PHP_ERROR_RE.search(output)
    if m:
        return True, 'php -l', [_make_error(m.group(1), int(m.group(2)))]
    first = next((ln.strip() for ln in output.splitlines() if ln.strip()), 'PHP syntax error')
    return True, 'php -l', [_make_error(first, 1)]


def _check_json(content: str) -> tuple[bool, str, list[dict]]:
    if not content.strip():
        return True, 'json', []
    try:
        json.loads(content)
        return True, 'json', []
    except json.JSONDecodeError as exc:
        return True, 'json', [_make_error(exc.msg, exc.lineno, exc.colno)]


def _check_python(content: str, filename: str) -> tuple[bool, str, list[dict]]:
    try:
        ast.parse(content, filename=os.path.basename(filename) or '<editor>')
        return True, 'python ast', []
    except SyntaxError as exc:
        return True, 'python ast', [_make_error(exc.msg or 'Syntax error', exc.lineno or 1, exc.offset or 1)]


def _check_xml(content: str) -> tuple[bool, str, list[dict]]:
    if not content.strip():
        return True, 'xml', []
    try:
        ET.fromstring(content)
        return True, 'xml', []
    except ET.ParseError as exc:
        line, col = exc.position if exc.position else (1, 0)
        msg = re.sub(r':\s*line\s+\d+,\s*column\s+\d+\s*$', '', str(exc)).strip()
        return True, 'xml', [_make_error(msg, line, col + 1)]


def _parse_node_syntax_error(stderr: str, tmp_path: str) -> dict:
    cleaned = (stderr or '').replace(tmp_path, '<file>')
    lines = [ln.rstrip() for ln in cleaned.splitlines()]
    line_no = 1
    col_no = 1
    msg = 'JavaScript syntax error'

    for ln in lines:
        m = _NODE_LOC_RE.search(ln)
        if m and ln.startswith('<file>:'):
            line_no = int(m.group(1))
            if m.group(2):
                col_no = int(m.group(2))
            break

    caret_line = next((ln for ln in lines if ln.strip() == '^' or re.fullmatch(r'\s*\^+\s*', ln)), '')
    if caret_line and col_no == 1:
        col_no = caret_line.index('^') + 1

    for ln in lines:
        if ln.startswith(('SyntaxError:', 'ReferenceError:', 'Error:')):
            msg = ln.split(':', 1)[1].strip() or ln
            break
    return _make_error(msg, line_no, col_no)


def _check_javascript(content: str, filename: str) -> tuple[bool, str, list[dict]]:
    if filename.lower().endswith(('.ts', '.tsx', '.jsx')):
        return False, '', []
    node_bin = shutil.which('node')
    if not node_bin:
        return False, '', []
    if not content.strip():
        return True, 'node --check', []

    lower = filename.lower()
    suffix = '.mjs' if lower.endswith('.mjs') else ('.cjs' if lower.endswith('.cjs') else '.js')

    def _run_with_suffix(ext: str) -> tuple[int, str, str]:
        tmp_path = ''
        try:
            with tempfile.NamedTemporaryFile(
                mode='w', encoding='utf-8', suffix=ext, prefix='w3syntax_', delete=False
            ) as tmp:
                tmp_path = tmp.name
                tmp.write(content)
            os.chmod(tmp_path, 0o600)
            proc = _run_linter([node_bin, '--check', tmp_path])
            return proc.returncode, proc.stderr or '', tmp_path
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    rc, stderr, tmp_path = _run_with_suffix(suffix)
    if rc == 0:
        return True, 'node --check', []

    if suffix == '.js' and (
        'Cannot use import statement outside a module' in stderr
        or "Unexpected token 'export'" in stderr
    ):
        rc2, stderr2, tmp_path2 = _run_with_suffix('.mjs')
        if rc2 == 0:
            return True, 'node --check', []
        rc, stderr, tmp_path = rc2, stderr2, tmp_path2

    return True, 'node --check', [_parse_node_syntax_error(stderr, tmp_path)]


def _check_shell(content: str) -> tuple[bool, str, list[dict]]:
    if not content.strip():
        return True, 'bash -n', []
    first_line = content.splitlines()[0] if content else ''
    use_sh = bool(re.match(r'^#!\s*(?:/usr/bin/env\s+)?(?:/usr)?/bin/sh\b', first_line))
    shell_bin = shutil.which('sh' if use_sh else 'bash') or shutil.which('bash') or shutil.which('sh')
    if not shell_bin:
        return False, '', []
    label = f"{os.path.basename(shell_bin)} -n"
    proc = _run_linter([shell_bin, '-n'], stdin_data=content)
    if proc.returncode == 0:
        return True, label, []

    output = f"{proc.stderr or ''}\n{proc.stdout or ''}".strip()
    errors = []
    for ln in output.splitlines():
        m = _BASH_ERROR_RE.match(ln.strip())
        if m:
            errors.append(_make_error(m.group(2), int(m.group(1))))
    if not errors:
        first = next((ln.strip() for ln in output.splitlines() if ln.strip()), 'Shell syntax error')
        errors.append(_make_error(first, 1))
    return True, label, errors


def _check_ini(content: str) -> tuple[bool, str, list[dict]]:
    if not content.strip():
        return True, 'ini', []

    # PHP .user.ini / php.ini / .env files legitimately omit [section] headers.
    first_active = ''
    for ln in content.splitlines():
        stripped = ln.strip()
        if stripped and not stripped.startswith(('#', ';')):
            first_active = stripped
            break

    prepended = False
    parse_text = content
    if first_active and not first_active.startswith('['):
        parse_text = '[__root__]\n' + content
        prepended = True

    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(parse_text)
        return True, 'ini', []
    except configparser.ParsingError as exc:
        errors = []
        offset = 1 if prepended else 0
        for lineno, raw in exc.errors:
            errors.append(_make_error(f'Invalid entry: {raw.strip()}', max(1, lineno - offset)))
        if not errors:
            errors.append(_make_error(str(exc).splitlines()[0], 1))
        return True, 'ini', errors
    except configparser.Error as exc:
        return True, 'ini', [_make_error(str(exc).splitlines()[0], 1)]


def _check_css(content: str) -> tuple[bool, str, list[dict]]:
    """Lexical balance check for CSS comments, strings, braces, parens, brackets."""
    errors = []
    stack = []
    matching = {'{': '}', '(': ')', '[': ']'}
    closers = {v: k for k, v in matching.items()}

    i = 0
    n = len(content)
    line = 1
    col = 1
    in_comment = False
    comment_start = (1, 1)
    quote = ''
    quote_start = (1, 1)

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ''

        if in_comment:
            if ch == '*' and nxt == '/':
                in_comment = False
                i += 2
                col += 2
                continue
        elif quote:
            if ch == '\\' and nxt:
                if nxt == '\n':
                    line += 1
                    col = 1
                else:
                    col += 2
                i += 2
                continue
            if ch == quote:
                quote = ''
            elif ch == '\n':
                errors.append(_make_error(f'Unclosed string starting with {quote}', quote_start[0], quote_start[1]))
                quote = ''
        else:
            if ch == '/' and nxt == '*':
                in_comment = True
                comment_start = (line, col)
                i += 2
                col += 2
                continue
            if ch in ('"', "'"):
                quote = ch
                quote_start = (line, col)
            elif ch in matching:
                stack.append((ch, line, col))
            elif ch in closers:
                expected_open = closers[ch]
                if not stack:
                    errors.append(_make_error(f'Unexpected "{ch}"', line, col))
                elif stack[-1][0] != expected_open:
                    top_ch, top_ln, top_col = stack[-1]
                    errors.append(_make_error(f'Mismatched "{ch}" (expected "{matching[top_ch]}" for "{top_ch}" at line {top_ln})', line, col))
                    stack.pop()
                else:
                    stack.pop()

        if ch == '\n':
            line += 1
            col = 1
        else:
            col += 1
        i += 1

    if in_comment:
        errors.append(_make_error('Unclosed comment "/*"', comment_start[0], comment_start[1]))
    if quote:
        errors.append(_make_error(f'Unclosed string starting with {quote}', quote_start[0], quote_start[1]))
    for open_ch, open_ln, open_col in stack:
        errors.append(_make_error(f'Unclosed "{open_ch}"', open_ln, open_col))

    return True, 'css', errors[:50]


class _HTMLTagChecker(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.stack: list[tuple[str, int, int]] = []
        self.errors: list[dict] = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in _HTML_VOID_TAGS:
            return
        line, col = self.getpos()
        self.stack.append((t, line, col + 1))

    def handle_startendtag(self, tag, attrs):
        return

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in _HTML_VOID_TAGS:
            return
        line, col = self.getpos()
        for idx in range(len(self.stack) - 1, -1, -1):
            if self.stack[idx][0] == t:
                unclosed = self.stack[idx + 1:]
                for u_tag, u_line, u_col in reversed(unclosed):
                    if u_tag not in _HTML_OPTIONAL_CLOSE_TAGS:
                        self.errors.append(_make_error(f'Unclosed <{u_tag}> before </{t}>', u_line, u_col))
                del self.stack[idx:]
                return
        self.errors.append(_make_error(f'Unexpected closing tag </{t}>', line, col + 1))


def _check_html(content: str) -> tuple[bool, str, list[dict]]:
    if not content.strip():
        return True, 'html', []
    # Mask PHP blocks and Django/Jinja template tags while preserving line count.
    def _blank_keep_lines(match):
        return re.sub(r'[^\n]', ' ', match.group(0))

    masked = re.sub(r'<\?(?:php|=)?[\s\S]*?\?>', _blank_keep_lines, content, flags=re.IGNORECASE)
    masked = re.sub(r'\{%[\s\S]*?%\}|\{\{[\s\S]*?\}\}|\{#[\s\S]*?#\}', _blank_keep_lines, masked)

    parser = _HTMLTagChecker()
    try:
        parser.feed(masked)
        parser.close()
    except Exception as exc:
        return True, 'html', [_make_error(str(exc), 1)]

    for u_tag, u_line, u_col in reversed(parser.stack):
        if u_tag not in _HTML_OPTIONAL_CLOSE_TAGS:
            parser.errors.append(_make_error(f'Unclosed <{u_tag}>', u_line, u_col))

    return True, 'html', parser.errors[:50]


def _check_yaml(content: str) -> tuple[bool, str, list[dict]]:
    try:
        import yaml  # optional dependency
    except ImportError:
        return False, '', []
    if not content.strip():
        return True, 'yaml', []
    try:
        yaml.safe_load(content)
        return True, 'yaml', []
    except yaml.YAMLError as exc:
        mark = getattr(exc, 'problem_mark', None)
        line = (mark.line + 1) if mark else 1
        col = (mark.column + 1) if mark else 1
        msg = getattr(exc, 'problem', None) or str(exc)
        return True, 'yaml', [_make_error(msg, line, col)]


def check_syntax(filename: str, content: str, language: str = '') -> dict:
    """Validate syntax for the given file content without executing it."""
    if not isinstance(content, str):
        return {'status': 0, 'error': 'Invalid content.'}
    if len(content.encode('utf-8', errors='replace')) > MAX_SYNTAX_CHECK_BYTES:
        return {'status': 0, 'error': 'File too large for syntax check (max 2 MB).'}

    lang = detect_language(filename, language)

    try:
        if lang == 'php':
            supported, checker, errors = _check_php(content)
        elif lang == 'json':
            supported, checker, errors = _check_json(content)
        elif lang == 'python':
            supported, checker, errors = _check_python(content, filename)
        elif lang == 'xml':
            supported, checker, errors = _check_xml(content)
        elif lang == 'javascript':
            supported, checker, errors = _check_javascript(content, filename)
        elif lang == 'shell':
            supported, checker, errors = _check_shell(content)
        elif lang == 'ini':
            supported, checker, errors = _check_ini(content)
        elif lang == 'css':
            supported, checker, errors = _check_css(content)
        elif lang == 'html':
            supported, checker, errors = _check_html(content)
        elif lang == 'yaml':
            supported, checker, errors = _check_yaml(content)
        else:
            supported, checker, errors = False, '', []
    except subprocess.TimeoutExpired:
        return {'status': 0, 'error': 'Syntax check timed out.'}
    except Exception as exc:
        return {'status': 0, 'error': f'Syntax check failed: {exc}'}

    return {
        'status': 1,
        'supported': supported,
        'valid': (len(errors) == 0) if supported else True,
        'language': lang,
        'checker': checker,
        'errors': errors,
    }
