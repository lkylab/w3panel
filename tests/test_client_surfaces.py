"""Stream-6 coverage: client file-manager actions, SSO impersonation, and
client backup flows (download / inspect / upload-restore).

Privileged helpers are replaced with an in-process fake that performs the
equivalent local filesystem operation, so tests run end-to-end without sudo.
"""
import io
import json
import os
import shutil
import tarfile
import tempfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase


from packages.core.models import Backup, LoginToken, Package, SystemSetting, User, Website


def make_privileged_fake():
    """Fake for apps.filemanager.filemanager._run that emulates the sudo'd
    coreutils actually operating on the test filesystem."""
    from django.http import JsonResponse

    def fake_run(cmd, input=None, timeout=30, cwd=None):
        try:
            if cmd[:2] == ['sudo', 'tee'] and input is not None:
                Path(cmd[2]).write_text(input)
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            if cmd[:2] == ['sudo', 'mv']:
                args = [a for a in cmd[2:] if not a.startswith('-')]
                m_src, m_dst = args[-2], args[-1]
                if os.path.isdir(m_dst):
                    m_dst = os.path.join(m_dst, os.path.basename(m_src.rstrip(os.sep)))
                if os.path.isdir(m_src):
                    if os.path.isdir(m_dst):
                        shutil.rmtree(m_dst)
                    shutil.move(m_src, m_dst)
                else:
                    if os.path.exists(m_dst):
                        os.unlink(m_dst)
                    shutil.move(m_src, m_dst)
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            if cmd[:2] == ['sudo', 'cp']:
                args = [a for a in cmd[2:] if not a.startswith('-')]
                src, dst = args[-2], args[-1]
                if os.path.isdir(src):
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                else:
                    shutil.copy2(src, dst)
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            if cmd[:2] == ['sudo', 'mkdir'] and '-p' in cmd:
                Path(cmd[3]).mkdir(parents=True, exist_ok=True)
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            if cmd[:2] == ['sudo', 'chmod']:
                mode = next((t for t in reversed(cmd) if t.isdigit()), '644')
                target = cmd[-1]
                os.chmod(target, int(mode, 8))
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            if cmd[:2] == ['sudo', 'chown']:
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            if cmd[:2] == ['sudo', 'rm']:
                target = cmd[-1]
                if os.path.isdir(target):
                    shutil.rmtree(target, ignore_errors=True)
                elif os.path.exists(target):
                    os.unlink(target)
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            if cmd[:2] == ['sudo', 'test'] and '-e' in cmd:
                rc = 0 if os.path.exists(cmd[-1]) else 1
                return CompletedProcess(args=cmd, returncode=rc, stdout='', stderr='')
            return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
        except Exception as e:
            return CompletedProcess(args=cmd, returncode=1, stdout='', stderr=str(e))

    return fake_run


class FileManagerActionsTests(TestCase):
    """End-to-end coverage of the client file-manager view actions."""

    def setUp(self):
        Package.objects.create(name='FM Plan', disk_limit_mb=1000, bandwidth_limit_gb=10)
        self.tenant = User.objects.create_user('fmt', 'fmt@local.test', 'Pass123!', role='user')
        self.other = User.objects.create_user('fmother', 'fmother@local.test', 'Pass123!', role='user')
        self.c = Client()
        resp = self._post('/user/login/', {'username': 'fmt', 'password': 'Pass123!'})
    PORT = '2083'

    def _get(self, path, **kw):
        kw.setdefault('SERVER_PORT', self.PORT)
        return self.c.get(path, **kw)

    def _post(self, path, data=None, **kw):
        kw.setdefault('SERVER_PORT', self.PORT)
        return self.c.post(path, data, **kw)

    def _users_dir(self):
        tmp = tempfile.mkdtemp(prefix='w3fm_')
        self.addCleanup(shutil.rmtree, tmp, True)
        base = Path(tmp, 'fmt')
        base.mkdir()
        return tmp, base

    def _fake(self):
        fake = make_privileged_fake()
        return patch('apps.filemanager.filemanager._run', side_effect=fake)

    def test_download_own_file_and_traversal_blocked(self):
        tmp, base = self._users_dir()
        (base / 'notes.txt').write_text('hello w3panel')
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)):
            resp = self._get('/filemanager/?action=download&file=notes.txt')
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b'hello w3panel', b''.join(resp.streaming_content))
            resp = self._get('/filemanager/?action=download&file=../../etc/passwd')
            self.assertEqual(resp.status_code, 404)

    def test_edit_view_and_save_file(self):
        tmp, base = self._users_dir()
        (base / 'notes.txt').write_text('version one')
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)), \
                self._fake():
            resp = self._get('/filemanager/?edit=notes.txt')
            self.assertContains(resp, 'version one')
            resp = self._post('/filemanager/', {
                'action': 'save_file', 'file_path': 'notes.txt', 'content': 'version two',
            })
            self.assertEqual(resp.status_code, 302)
            self.assertEqual((base / 'notes.txt').read_text(), 'version two')

    def test_upload_creates_file(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        tmp, base = self._users_dir()
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)), \
                self._fake():
            resp = self._post('/filemanager/', {
                'action': 'upload',
                'files': SimpleUploadedFile('uploaded.txt', b'uploaded body'),
            })
            self.assertEqual(resp.status_code, 302)
            self.assertEqual((base / 'uploaded.txt').read_text(), 'uploaded body')

    def test_rename_within_jail_and_traversal_rejected(self):
        tmp, base = self._users_dir()
        (base / 'old.txt').write_text('x')
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)), \
                self._fake():
            resp = self._post('/filemanager/', {
                'action': 'rename', 'old_name': 'old.txt', 'new_name': 'new.txt',
            })
            self.assertEqual(resp.status_code, 302)
            self.assertTrue((base / 'new.txt').exists())
            resp = self._post('/filemanager/', {
                'action': 'rename', 'old_name': 'new.txt', 'new_name': '../escape.txt',
            })
            self.assertEqual(resp.status_code, 302)
            self.assertFalse((base.parent / 'escape.txt').exists())

    def test_trash_restore_delete_flow(self):
        tmp, base = self._users_dir()
        (base / 'doomed.txt').write_text('bye')
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)), \
                self._fake():
            # trash (soft delete)
            self._post('/filemanager/', {'action': 'delete', 'items': 'doomed.txt'})
            self.assertFalse((base / 'doomed.txt').exists())
            trash_dir = base / '.trash'
            self.assertTrue((trash_dir / 'doomed.txt').exists())
            # restore
            self._post('/filemanager/', {'action': 'restore', 'items': 'doomed.txt'})
            self.assertTrue((base / 'doomed.txt').exists())
            # permanent delete
            self._post('/filemanager/', {'action': 'delete', 'items': 'doomed.txt', 'skip_trash': '1'})
            self.assertFalse((base / 'doomed.txt').exists())

    def test_copy_and_move_between_directories(self):
        tmp, base = self._users_dir()
        (base / 'src').mkdir()
        (base / 'src' / 'a.txt').write_text('aaa')
        (base / 'dst').mkdir()
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)), \
                self._fake():
            self._post('/filemanager/', {'action': 'copy', 'items': 'src/a.txt', 'dest_dir': 'dst'})
            self.assertTrue((base / 'dst' / 'a.txt').exists())
            self.assertTrue((base / 'src' / 'a.txt').exists())
            self._post('/filemanager/', {'action': 'move', 'items': 'src/a.txt', 'dest_dir': 'dst'})
            self.assertFalse((base / 'src' / 'a.txt').exists())
            self.assertTrue((base / 'dst' / 'a.txt').exists())
            self.assertTrue((base / 'dst' / 'a.txt').exists())

    def test_change_permissions(self):
        tmp, base = self._users_dir()
        f = base / 'script.sh'
        f.write_text('#!/bin/bash\n')
        f.chmod(0o644)
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)), \
                self._fake():
            self._post('/filemanager/', {'action': 'chmod', 'item_path': 'script.sh', 'mode': '755'})
            self.assertEqual(oct(f.stat().st_mode)[-3:], '755')

    def test_search_api_returns_matches(self):
        tmp, base = self._users_dir()
        (base / 'report-q1.txt').write_text('x')
        (base / 'other.txt').write_text('y')
        with patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmp}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(tmp)):
            resp = self._get('/filemanager/?action=search&q=report')
            data = resp.json()
            self.assertEqual(data['status'], 1)
            names = [r['name'] for r in data['results']]
            self.assertIn('report-q1.txt', names)
            self.assertNotIn('other.txt', names)


class SsoImpersonationTests(TestCase):
    """Admin 1-click autologin via one-time LoginToken bridging ports 2087->2083."""

    def setUp(self):
        Package.objects.create(name='SSO Plan', disk_limit_mb=1000, bandwidth_limit_gb=10)
        self.admin = User.objects.create_user('ssoadmin', 'ssoadmin@local.test', 'Pass123!', role='admin')
        self.tenant = User.objects.create_user('sstenant', 'sstenant@local.test', 'Pass123!', role='user')
        SystemSetting.set('initial_setup_completed', 'true')

    def test_full_autologin_flow_and_one_time_use(self):
        c_admin = Client()
        resp = c_admin.post('/login/', {'username': 'ssoadmin', 'password': 'Pass123!'}, SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 302)
        resp = c_admin.post(f'/users/{self.tenant.id}/autologin/', SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 302)
        token = LoginToken.objects.latest('id')
        self.assertFalse(token.is_used)

        c_user = Client()
        resp = c_user.get(f'/sso/?token={token.token}', SERVER_PORT='2083')
        from importlib import import_module
        from django.conf import settings as dj_settings
        store = import_module(dj_settings.SESSION_ENGINE).SessionStore(c_user.cookies['w3p_client_session'].value)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(store.get('user_id'), self.tenant.pk)
        token.refresh_from_db()
        self.assertTrue(token.is_used)

        # Replaying the same token must fail
        c_replay = Client()
        resp = c_replay.get(f'/sso/?token={token.token}', SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(c_replay.session.get('user_id'), None)

    def test_expired_token_rejected(self):
        from django.utils import timezone
        from datetime import timedelta
        token = LoginToken.create_for_user(self.tenant, validity_seconds=120)
        token.expires_at = timezone.now() - timedelta(seconds=1)
        token.save(update_fields=['expires_at'])
        c = Client()
        resp = c.get(f'/sso/?token={token.token}', SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(c.session.get('user_id'), None)

    def test_invalid_token_rejected(self):
        c = Client()
        resp = c.get('/sso/?token=not-a-real-token-value', SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(c.cookies.get('w3p_client_session'), None)


class ClientBackupFlowTests(TestCase):
    """Client backup download authorization, archive inspection, upload restore."""

    def setUp(self):
        Package.objects.create(name='BK Plan', disk_limit_mb=1000, bandwidth_limit_gb=10)
        self.tenant = User.objects.create_user('bkt', 'bkt@local.test', 'Pass123!', role='user')
        self.other = User.objects.create_user('bko', 'bko@local.test', 'Pass123!', role='user')
        self.c = Client()
        resp = self._post('/user/login/', {'username': 'bkt', 'password': 'Pass123!'})
    PORT = '2083'

    def _get(self, path, **kw):
        kw.setdefault('SERVER_PORT', self.PORT)
        return self.c.get(path, **kw)

    def _post(self, path, data=None, **kw):
        kw.setdefault('SERVER_PORT', self.PORT)
        return self.c.post(path, data, **kw)

    def _make_backup_with_file(self, owner, name='bk.tar.gz'):
        tmp = tempfile.mkdtemp(prefix='w3bk_')
        self.addCleanup(shutil.rmtree, tmp, True)
        archive = Path(tmp, name)
        with tarfile.open(archive, 'w:gz') as t:
            manifest = json.dumps({'websites': [], 'databases': [], 'mailboxes': [], 'format': 'w3panel-v2'}).encode()
            info = tarfile.TarInfo(name='w3panel_backup.json')
            info.size = len(manifest)
            t.addfile(info, io.BytesIO(manifest))
        return Backup.objects.create(
            owner=owner, name=name, backup_type='account', engine='local',
            file_path=str(archive), status='completed',
        )

    def test_download_own_backup_and_foreign_blocked(self):
        own = self._make_backup_with_file(self.tenant)
        foreign = self._make_backup_with_file(self.other, name='foreign.tar.gz')

        resp = self._get(f'/user/backups/{own.id}/download/')
        if resp.status_code != 200:
            print('DEBUG backup download:', resp.status_code, resp.get('Location', ''))
        self.assertEqual(resp.status_code, 200)

        resp = self._get(f'/user/backups/{foreign.id}/download/')
        self.assertEqual(resp.status_code, 404)

    def test_inspect_uploaded_archive(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as t:
            manifest = json.dumps({
                'format': 'w3panel-v2',
                'websites': [{'domain': 'inspect.example.com'}],
                'databases': [],
                'mailboxes': [],
            }).encode()
            info = tarfile.TarInfo(name='w3panel_backup.json')
            info.size = len(manifest)
            t.addfile(info, io.BytesIO(manifest))
        upload = SimpleUploadedFile(
            'bk.tar.gz', buf.getvalue())

        resp = self._post('/user/backups/inspect/', {'archive': upload})
        data = resp.json()
        self.assertTrue(data['success'])
        self.assertEqual(data['manifest']['websites'][0]['domain'], 'inspect.example.com')

    def test_inspect_rejects_traversal_archive(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as t:
            info = tarfile.TarInfo('../../evil.txt')
            info.size = 4
            t.addfile(info, io.BytesIO(b'evil'))
        upload = SimpleUploadedFile('evil.tar.gz', buf.getvalue())

        resp = self._post('/user/backups/inspect/', {'archive': upload})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(resp.json()['success'])

    def test_upload_restore_rejects_invalid_archive_gracefully(self):
        upload = SimpleUploadedFile('not-a-backup.tar.gz', b'garbage-bytes')
        resp = self._post('/user/backups/upload-restore/', {'archive': upload})
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(Backup.objects.filter(owner=self.tenant).exists())
