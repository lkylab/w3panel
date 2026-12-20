"""Tests for File Manager code editor syntax highlighting and syntax checking."""
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import Client, TestCase

from apps.filemanager.syntax import (
    MAX_SYNTAX_CHECK_BYTES,
    check_syntax,
    detect_language,
)
from packages.core.models import Package, User
from tests.test_client_surfaces import make_privileged_fake


class SyntaxModuleTests(TestCase):
    def test_detect_language(self):
        self.assertEqual(detect_language('index.php'), 'php')
        self.assertEqual(detect_language('view.blade.php'), 'php')
        self.assertEqual(detect_language('page.html'), 'html')
        self.assertEqual(detect_language('feed.xml'), 'xml')
        self.assertEqual(detect_language('icon.svg'), 'xml')
        self.assertEqual(detect_language('style.css'), 'css')
        self.assertEqual(detect_language('app.scss'), 'css')
        self.assertEqual(detect_language('app.js'), 'javascript')
        self.assertEqual(detect_language('mod.mjs'), 'javascript')
        self.assertEqual(detect_language('config.json'), 'json')
        self.assertEqual(detect_language('manage.py'), 'python')
        self.assertEqual(detect_language('deploy.sh'), 'shell')
        self.assertEqual(detect_language('schema.sql'), 'sql')
        self.assertEqual(detect_language('docker-compose.yml'), 'yaml')
        self.assertEqual(detect_language('.user.ini'), 'ini')
        self.assertEqual(detect_language('.env.production'), 'ini')
        self.assertEqual(detect_language('.htaccess'), 'nginx')
        self.assertEqual(detect_language('nginx.conf'), 'nginx')
        self.assertEqual(detect_language('README.md'), 'markdown')
        self.assertEqual(detect_language('notes.txt'), 'text')
        self.assertEqual(detect_language('notes.txt', 'php'), 'php')
        self.assertEqual(detect_language('notes.txt', 'not-a-lang'), 'text')

    def test_json_syntax(self):
        ok = check_syntax('a.json', '{"k": [1, 2, 3]}')
        self.assertTrue(ok['supported'])
        self.assertTrue(ok['valid'])
        self.assertEqual(ok['errors'], [])

        bad = check_syntax('a.json', '{\n  "k": [1, 2,]\n}')
        self.assertTrue(bad['supported'])
        self.assertFalse(bad['valid'])
        self.assertEqual(len(bad['errors']), 1)
        self.assertEqual(bad['errors'][0]['line'], 2)

        empty = check_syntax('a.json', '   ')
        self.assertTrue(empty['valid'])

    def test_python_syntax_never_executes(self):
        tmp = tempfile.mkdtemp(prefix='w3syn_py_')
        self.addCleanup(shutil.rmtree, tmp, True)
        sentinel = Path(tmp) / 'ran.txt'
        code = f'open({str(sentinel)!r}, "w").write("pwned")\n'
        res = check_syntax('script.py', code)
        self.assertTrue(res['valid'])
        self.assertFalse(sentinel.exists(), 'syntax check must never execute Python code')

        bad = check_syntax('script.py', 'def broken(:\n    pass\n')
        self.assertFalse(bad['valid'])
        self.assertEqual(bad['errors'][0]['line'], 1)

    def test_xml_syntax(self):
        self.assertTrue(check_syntax('a.xml', '<root><item id="1"/></root>')['valid'])
        bad = check_syntax('a.xml', '<root>\n  <item></wrong>\n</root>')
        self.assertFalse(bad['valid'])
        self.assertEqual(bad['errors'][0]['line'], 2)

    def test_css_syntax(self):
        self.assertTrue(check_syntax('a.css', '/* ok */ .btn { color: #fff; background: url("a{b"); }')['valid'])

        unclosed = check_syntax('a.css', '.a {\n  color: red;\n')
        self.assertFalse(unclosed['valid'])
        self.assertEqual(unclosed['errors'][0]['line'], 1)

        comment = check_syntax('a.css', '.a { color: red; }\n/* unclosed')
        self.assertFalse(comment['valid'])
        self.assertEqual(comment['errors'][0]['line'], 2)

        extra = check_syntax('a.css', '.a { color: red; }\n}')
        self.assertFalse(extra['valid'])
        self.assertEqual(extra['errors'][0]['line'], 2)

    def test_html_syntax(self):
        valid_html = (
            '<!DOCTYPE html><html><body>'
            '<div class="x"><br><img src="a.png"><p>one<p>two</div>'
            '{% if ok %}<span>hi</span>{% endif %}'
            '<?php echo "<div>"; ?>'
            '</body></html>'
        )
        self.assertTrue(check_syntax('index.html', valid_html)['valid'])

        bad = check_syntax('index.html', '<div>\n  <span>text\n</div>\n')
        self.assertFalse(bad['valid'])
        self.assertEqual(bad['errors'][0]['line'], 2)
        self.assertIn('span', bad['errors'][0]['message'])

    def test_ini_syntax_sectionless_and_error_line(self):
        ok = check_syntax('.user.ini', 'memory_limit = 256M\nupload_max_filesize = 64M\n')
        self.assertTrue(ok['valid'])

        bad = check_syntax('.user.ini', 'memory_limit = 256M\nnot a valid line\n')
        self.assertFalse(bad['valid'])
        self.assertEqual(bad['errors'][0]['line'], 2)

    def test_php_syntax_mocked_and_missing_binary(self):
        err_proc = subprocess.CompletedProcess(
            args=['php'],
            returncode=255,
            stdout='',
            stderr='Parse error: syntax error, unexpected token ";" in Standard input code on line 4\n',
        )
        with patch('apps.filemanager.syntax._find_php_binary', return_value='/usr/bin/php'), \
                patch('apps.filemanager.syntax._run_linter', return_value=err_proc) as mock_run:
            res = check_syntax('index.php', '<?php\n$a = 1;\n\n$b = ;\n')
            self.assertTrue(res['supported'])
            self.assertFalse(res['valid'])
            self.assertEqual(res['checker'], 'php -l')
            self.assertEqual(res['errors'][0]['line'], 4)
            self.assertIn('unexpected token', res['errors'][0]['message'])
            # Verify list-form command without file path args
            cmd = mock_run.call_args[0][0]
            self.assertIsInstance(cmd, list)
            self.assertIn('-l', cmd)

        with patch('apps.filemanager.syntax._find_php_binary', return_value=None):
            res = check_syntax('index.php', '<?php $a = ;')
            self.assertFalse(res['supported'])
            self.assertTrue(res['valid'])

    def test_javascript_syntax_strips_temp_path(self):
        def fake_run(cmd, stdin_data=None):
            tmp_path = cmd[-1]
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=1,
                stdout='',
                stderr=f'{tmp_path}:3\nconst x = ;\n          ^\n\nSyntaxError: Unexpected token \';\'\n',
            )

        with patch('apps.filemanager.syntax.shutil.which', return_value='/usr/bin/node'), \
                patch('apps.filemanager.syntax._run_linter', side_effect=fake_run):
            res = check_syntax('app.js', 'const a = 1;\nconst b = 2;\nconst x = ;\n')
            self.assertTrue(res['supported'])
            self.assertFalse(res['valid'])
            self.assertEqual(res['errors'][0]['line'], 3)
            self.assertNotIn('/tmp/', res['errors'][0]['message'])

    def test_shell_syntax_mocked(self):
        err_proc = subprocess.CompletedProcess(
            args=['/usr/bin/bash', '-n'],
            returncode=2,
            stdout='',
            stderr='/usr/bin/bash: line 5: syntax error: unexpected end of file\n',
        )
        with patch('apps.filemanager.syntax.shutil.which', return_value='/usr/bin/bash'), \
                patch('apps.filemanager.syntax._run_linter', return_value=err_proc):
            res = check_syntax('run.sh', 'if true; then\necho hi\n')
            self.assertTrue(res['supported'])
            self.assertFalse(res['valid'])
            self.assertEqual(res['errors'][0]['line'], 5)

    def test_size_limit_and_unsupported_language(self):
        big = 'x' * (MAX_SYNTAX_CHECK_BYTES + 1)
        res = check_syntax('big.json', big)
        self.assertEqual(res['status'], 0)
        self.assertIn('too large', res['error'].lower())

        txt = check_syntax('notes.txt', 'plain text')
        self.assertEqual(txt['status'], 1)
        self.assertFalse(txt['supported'])
        self.assertTrue(txt['valid'])

    def test_timeout_handled(self):
        with patch('apps.filemanager.syntax._find_php_binary', return_value='/usr/bin/php'), \
                patch('apps.filemanager.syntax._run_linter', side_effect=subprocess.TimeoutExpired(['php'], 5)):
            res = check_syntax('slow.php', '<?php echo 1;')
            self.assertEqual(res['status'], 0)
            self.assertIn('timed out', res['error'].lower())


class FileManagerEditorViewTests(TestCase):
    PORT = '2083'

    def setUp(self):
        Package.objects.create(name='Editor Plan', disk_limit_mb=1000, bandwidth_limit_gb=10)
        self.tenant = User.objects.create_user('fmed', 'fmed@local.test', 'Pass123!', role='user')
        self.c = Client()
        self.c.post('/user/login/', {'username': 'fmed', 'password': 'Pass123!'}, SERVER_PORT=self.PORT)

    def _users_dir(self):
        tmp = tempfile.mkdtemp(prefix='w3fm_ed_')
        self.addCleanup(shutil.rmtree, tmp, True)
        base = Path(tmp, 'fmed')
        base.mkdir()
        return tmp, base

    def test_editor_loads_codemirror_only_in_edit_mode(self):
        tmp, base = self._users_dir()
        (base / 'app.php').write_text('<?php echo "hi";\n')
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)):
            listing = self.c.get('/filemanager/', SERVER_PORT=self.PORT)
            self.assertEqual(listing.status_code, 200)
            self.assertNotContains(listing, 'vendor/codemirror/lib/codemirror.js')

            editor = self.c.get('/filemanager/?edit=app.php', SERVER_PORT=self.PORT)
            self.assertEqual(editor.status_code, 200)
            self.assertContains(editor, 'vendor/codemirror/lib/codemirror.js')
            self.assertContains(editor, 'vendor/codemirror/mode/php/php.js')
            self.assertContains(editor, 'vendor/codemirror/addon/lint/lint.js')
            self.assertContains(editor, 'id="fm-code-editor"')
            self.assertContains(editor, 'id="fm-check-syntax-btn"')
            self.assertContains(editor, 'id="fm-editor-lang"')
            self.assertEqual(editor.context['editing_language'], 'php')

    def test_check_syntax_endpoint_returns_json(self):
        tmp, _ = self._users_dir()
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)):
            resp = self.c.post('/filemanager/', {
                'action': 'check_syntax',
                'file_path': 'config.json',
                'language': 'json',
                'content': '{\n  "bad": ,\n}',
            }, SERVER_PORT=self.PORT)
            self.assertEqual(resp.status_code, 200)
            data = json.loads(resp.content)
            self.assertEqual(data['status'], 1)
            self.assertTrue(data['supported'])
            self.assertFalse(data['valid'])
            self.assertEqual(data['language'], 'json')
            self.assertEqual(data['errors'][0]['line'], 2)

            ok_resp = self.c.post('/filemanager/', {
                'action': 'check_syntax',
                'file_path': 'config.json',
                'language': 'json',
                'content': '{"ok": true}',
            }, SERVER_PORT=self.PORT)
            self.assertEqual(ok_resp.status_code, 200)
            ok_data = json.loads(ok_resp.content)
            self.assertTrue(ok_data['valid'])
            self.assertEqual(ok_data['errors'], [])

    def test_save_file_still_allows_wip_syntax(self):
        tmp, base = self._users_dir()
        (base / 'wip.json').write_text('{}')
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)), \
                patch('apps.filemanager.filemanager._run', side_effect=make_privileged_fake()):
            resp = self.c.post('/filemanager/', {
                'action': 'save_file',
                'file_path': 'wip.json',
                'content': '{ "wip": ',
            }, SERVER_PORT=self.PORT)
            self.assertEqual(resp.status_code, 302)
            self.assertEqual((base / 'wip.json').read_text(), '{ "wip": ')
