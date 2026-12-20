"""Repro: files/folders created via the file manager must appear in the listing.

Uses a faithful privileged fake (touch/mkdir actually happen) so the test
mirrors production, where sudo NOPASSWD: ALL really creates the entries.
"""
import os
import shutil
import tempfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from django.test import Client, TestCase

from packages.core.models import Package, User


def make_faithful_fake():
    """Like make_privileged_fake but touch/mkdir REALLY create the entry
    (the shared test fake returns rc=0 without performing them)."""
    def fake_run(cmd, input=None, timeout=30, cwd=None):
        try:
            if cmd[:2] == ['sudo', 'touch']:
                Path(cmd[2]).touch()
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            if cmd[:2] == ['sudo', 'mkdir'] and '-p' not in cmd:
                Path(cmd[2]).mkdir()
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
        except Exception as e:
            return CompletedProcess(args=cmd, returncode=1, stdout='', stderr=str(e))
    return fake_run


class FileManagerVisibilityTests(TestCase):
    PORT = '2083'

    def setUp(self):
        Package.objects.create(name='FM Plan', disk_limit_mb=1000, bandwidth_limit_gb=10)
        self.tenant = User.objects.create_user('fmv', 'fmv@local.test', 'Pass123!', role='user')
        self.c = Client()
        self.c.post('/user/login/', {'username': 'fmv', 'password': 'Pass123!'}, SERVER_PORT=self.PORT)

    def _users_dir(self):
        tmp = tempfile.mkdtemp(prefix='w3fm_vis_')
        self.addCleanup(shutil.rmtree, tmp, True)
        base = Path(tmp, 'fmv')
        base.mkdir()
        return tmp, base

    def test_created_file_and_folder_appear_in_listing(self):
        tmp, base = self._users_dir()
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)), \
                patch('apps.filemanager.filemanager._run', side_effect=make_faithful_fake()):
            # Create a file and a folder from the home root (what the modal does)
            resp = self.c.post('/filemanager/?path=', {
                'action': 'create_file', 'filename': 'index.html',
            }, SERVER_PORT=self.PORT)
            self.assertEqual(resp.status_code, 302)
            resp = self.c.post('/filemanager/?path=', {
                'action': 'create_dir', 'dirname': 'assets',
            }, SERVER_PORT=self.PORT)
            self.assertEqual(resp.status_code, 302)

            # Both entries must exist on disk (fake is faithful)
            self.assertTrue((base / 'index.html').exists(), 'file missing on disk')
            self.assertTrue((base / 'assets').is_dir(), 'folder missing on disk')

            # And both must be listed by the view (what the user sees)
            resp = self.c.get('/filemanager/?path=', SERVER_PORT=self.PORT)
            self.assertEqual(resp.status_code, 200)
            import json
            import re
            items = resp.context['items'] if resp.context else []
            names = {it['name'] for it in items}
            self.assertIn('index.html', names, f'file not listed; items={names}')
            self.assertIn('assets', names, f'folder not listed; items={names}')

            # Verify rendered json_script blocks are arrays (not double-encoded strings)
            html = resp.content.decode()
            m_items = re.search(
                r'<script id="filemanager-items-json" type="application/json">(.*?)</script>',
                html, re.DOTALL,
            )
            self.assertIsNotNone(m_items)
            parsed_items = json.loads(m_items.group(1))
            self.assertIsInstance(parsed_items, list)
            self.assertEqual({it['name'] for it in parsed_items}, {'index.html', 'assets'})

            m_dirs = re.search(
                r'<script id="filemanager-validdirs-json" type="application/json">(.*?)</script>',
                html, re.DOTALL,
            )
            self.assertIsNotNone(m_dirs)
            parsed_dirs = json.loads(m_dirs.group(1))
            self.assertIsInstance(parsed_dirs, list)
            self.assertIn('assets', parsed_dirs)

    def test_public_html_and_other_folder_json_payloads_are_lists(self):
        import json
        import re
        tmp, base = self._users_dir()
        pub = base / 'public_html'
        (pub / 'wp-content').mkdir(parents=True)
        (pub / '.well-known').mkdir()
        (pub / 'index.php').write_text('<?php echo 1;')
        (pub / '.gitignore').write_text('vendor/')
        other = base / 'other_folder'
        other.mkdir()
        (other / 'notes.txt').write_text('hi')
        (base / '.config').mkdir()

        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)):
            for rel, expected in [
                ('public_html', {'wp-content', '.well-known', 'index.php', '.gitignore'}),
                ('other_folder', {'notes.txt'}),
            ]:
                resp = self.c.get(f'/filemanager/?path={rel}', SERVER_PORT=self.PORT)
                self.assertEqual(resp.status_code, 200)
                m_items = re.search(
                    r'<script id="filemanager-items-json" type="application/json">(.*?)</script>',
                    resp.content.decode(), re.DOTALL,
                )
                self.assertIsNotNone(m_items)
                parsed = json.loads(m_items.group(1))
                self.assertIsInstance(parsed, list)
                self.assertEqual({it['name'] for it in parsed}, expected)

            # Hidden folders must also appear in sidebar folder_tree and valid_directories_json
            tree_names = {f['name'] for f in resp.context['folder_tree']}
            self.assertIn('.config', tree_names)
            pub_node = next(f for f in resp.context['folder_tree'] if f['name'] == 'public_html')
            self.assertIn('.well-known', {s['name'] for s in pub_node['subdirs']})
            m_dirs = re.search(
                r'<script id="filemanager-validdirs-json" type="application/json">(.*?)</script>',
                resp.content.decode(), re.DOTALL,
            )
            valid_dirs = json.loads(m_dirs.group(1))
            self.assertIn('.config', valid_dirs)
            self.assertIn('public_html/.well-known', valid_dirs)

    def test_permission_denied_falls_back_to_mocked_sudo(self):
        import json
        from apps.filemanager import filemanager as fm

        tmp, base = self._users_dir()
        pub = base / 'public_html'
        pub.mkdir()

        def fake_run(cmd, input=None, timeout=30, cwd=None):
            if cmd[:3] == ['sudo', 'test', '-d']:
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            if cmd[:2] == ['sudo', 'find'] and '-printf' in cmd:
                fmt = cmd[cmd.index('-printf') + 1]
                if fmt == r'%P\0':
                    return CompletedProcess(args=cmd, returncode=0, stdout='public_html\0public_html/app\0', stderr='')
                if '-maxdepth' in cmd:
                    return CompletedProcess(
                        args=cmd, returncode=0,
                        stdout='d\t4096\t750\t1700000000.0\tapp\0f\t42\t640\t1700000001.0\tindex.php\0',
                        stderr='',
                    )
                return CompletedProcess(
                    args=cmd, returncode=0,
                    stdout='f\t42\t640\t1700000001.0\tpublic_html/index.php\0',
                    stderr='',
                )
            return CompletedProcess(args=cmd, returncode=1, stdout='', stderr='unexpected cmd')

        def fake_walk(path, onerror=None, **kw):
            if onerror:
                onerror(PermissionError(13, 'Permission denied', path))
            return iter([])

        with patch('apps.filemanager.filemanager._run', side_effect=fake_run), \
                patch('apps.filemanager.filemanager.Path.is_dir', side_effect=PermissionError('denied')), \
                patch('apps.filemanager.filemanager.os.scandir', side_effect=PermissionError('denied')), \
                patch('apps.filemanager.filemanager.os.walk', side_effect=fake_walk):
            self.assertTrue(fm.is_dir_accessible(str(pub)))
            entries = fm.scan_dir_entries(str(pub))
            self.assertEqual([e['name'] for e in entries], ['app', 'index.php'])
            self.assertTrue(entries[0]['is_dir'])
            self.assertEqual(entries[0]['perms'], '0750')
            self.assertEqual(entries[1]['size'], 42)
            self.assertEqual(entries[1]['perms'], '0640')

            dirs = fm.list_all_dirs(str(base))
            self.assertIn('public_html', dirs)
            self.assertIn('public_html/app', dirs)

            search_resp = fm.search_files(str(base), '', 'index')
            search_data = json.loads(search_resp.content)
            self.assertEqual(search_data['status'], 1)
            self.assertEqual([r['rel_path'] for r in search_data['results']], ['public_html/index.php'])
