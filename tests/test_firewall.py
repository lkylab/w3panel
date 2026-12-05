"""
W3Panel v2 — Firewall Lockdown Tests
Verifies that install.sh, wizard UFW setup, and Firewall Manager never open
ports 22, 2087, or 2083 to 0.0.0.0/0 and restrict them to the logged-in IP.
"""
import os
import stat
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase, Client
from packages.core.models import User, SystemSetting, FirewallRule


class InstallScriptFirewallTests(TestCase):
    def _run_install_firewall_block(self, tool: str, env_extra: dict):
        install_text = Path('/home/lky/Documents/Projects/w3panel/install.sh').read_text(encoding='utf-8')
        start = install_text.index('# ── Firewall ──')
        end = install_text.index('# ── Sudoers ──')
        fw_block = install_text[start:end]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / 'bin'
            bin_dir.mkdir()
            log_file = tmp_path / 'fw.log'

            # Stub logger helpers, VENV Python DB write, and firewall binary
            stub_script = (
                f"#!/usr/bin/env bash\n"
                f"echo \"$(basename \"$0\") $*\" >> \"{log_file}\"\n"
            )
            stub = bin_dir / tool
            stub.write_text(stub_script, encoding='utf-8')
            stub.chmod(stub.stat().st_mode | stat.S_IEXEC)

            sudo_stub = bin_dir / 'sudo'
            sudo_stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding='utf-8')
            sudo_stub.chmod(sudo_stub.stat().st_mode | stat.S_IEXEC)

            wrapper = (
                "info() { :; }\n"
                "success() { echo \"SUCCESS: $*\"; }\n"
                "warn() { echo \"WARN: $*\"; }\n"
                "ADMIN_PORT=2087\n"
                "USER_PORT=2083\n"
                "PANEL_USER=w3panel\n"
                f"VENV_DIR={tmp_path}\n"
                f"{fw_block}\n"
            )
            clean_env = {
                'PATH': f"{bin_dir}:/usr/bin:/bin",
                'HOME': str(tmp_path),
            }
            clean_env.update(env_extra)
            proc = subprocess.run(
                ['bash', '-c', wrapper],
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = log_file.read_text(encoding='utf-8').splitlines() if log_file.exists() else []
            return lines, proc.stdout

    def test_ufw_restricts_ssh_and_panel_ports_to_logged_in_ip(self):
        lines, out = self._run_install_firewall_block(
            'ufw',
            {'SSH_CONNECTION': '198.51.100.42 54321 10.0.0.5 22'},
        )
        self.assertIn('ufw allow from 198.51.100.42 to any port 22 proto tcp comment SSH', lines)
        self.assertIn('ufw allow from 198.51.100.42 to any port 2087 proto tcp comment W3Panel Admin', lines)
        self.assertIn('ufw allow from 198.51.100.42 to any port 2083 proto tcp comment W3Panel User', lines)
        self.assertIn('ufw allow 80/tcp comment HTTP', lines)
        self.assertIn('ufw allow 443/tcp comment HTTPS', lines)
        self.assertNotIn('ufw allow 22/tcp', [l[:16] for l in lines])
        self.assertNotIn('ufw allow 2087/tcp', [l[:18] for l in lines])
        self.assertNotIn('ufw allow 2083/tcp', [l[:18] for l in lines])
        self.assertIn('198.51.100.42', out)

    def test_ufw_never_opens_management_ports_without_logged_in_ip(self):
        with patch.dict(os.environ, {}, clear=True):
            # Force /proc ancestor walk & who to miss by using W3PANEL_ALLOW_IP='' and no SSH_CONNECTION
            lines, out = self._run_install_firewall_block('ufw', {'W3PANEL_ALLOW_IP': '0.0.0.0'})
        # Even if ancestor shell isn't SSH (empty in CI/local), verify no global allow 22/2087/2083
        for forbidden in ('ufw allow 22/tcp', 'ufw allow 2087/tcp', 'ufw allow 2083/tcp'):
            self.assertFalse(any(l.startswith(forbidden) for l in lines), f"Unexpected open rule: {l if (l := lines) else ''}")

    def test_firewalld_restricts_ssh_and_panel_ports_to_logged_in_ip(self):
        lines, out = self._run_install_firewall_block(
            'firewall-cmd',
            {'W3PANEL_ALLOW_IP': '203.0.113.77'},
        )
        self.assertIn('firewall-cmd --permanent --remove-service=ssh', lines)
        self.assertIn('firewall-cmd --permanent --remove-port=22/tcp', lines)
        self.assertIn('firewall-cmd --permanent --remove-port=2087/tcp', lines)
        self.assertIn('firewall-cmd --permanent --remove-port=2083/tcp', lines)
        self.assertTrue(any('source address="203.0.113.77" port protocol="tcp" port="22" accept' in l for l in lines))
        self.assertTrue(any('source address="203.0.113.77" port protocol="tcp" port="2087" accept' in l for l in lines))
        self.assertTrue(any('source address="203.0.113.77" port protocol="tcp" port="2083" accept' in l for l in lines))
        self.assertIn('firewall-cmd --reload', lines)


class DjangoFirewallViewsTests(TestCase):
    def setUp(self):
        SystemSetting.set('initial_setup_completed', 'true')
        self.admin = User.objects.create_user('fw_admin', 'fw@local.test', 'AdminPass123!', role='admin')
        self.client = Client()
        self.client.post('/login/', {'username': 'fw_admin', 'password': 'AdminPass123!'}, SERVER_PORT='2087')

    @patch('apps.admin.views._run_privileged', return_value=None)
    def test_wizard_ufw_scopes_management_ports_to_allowed_ip(self, mock_priv):
        from apps.admin.views import _apply_wizard_ufw

        SystemSetting.set('admin_allowed_ip', '198.51.100.10')
        _apply_wizard_ufw({
            'enable_mail': False,
            'enable_ftp': False,
            'client_ip': '198.51.100.10',
        })
        cmds = [' '.join(c.args[0]) for c in mock_priv.call_args_list]
        self.assertIn('ufw allow from 198.51.100.10 to any port 22 proto tcp', cmds)
        self.assertIn('ufw allow from 198.51.100.10 to any port 2087 proto tcp', cmds)
        self.assertIn('ufw allow from 198.51.100.10 to any port 2083 proto tcp', cmds)
        self.assertIn('ufw allow 80/tcp', cmds)
        self.assertIn('ufw allow 443/tcp', cmds)
        self.assertNotIn('ufw allow 22/tcp', cmds)
        self.assertNotIn('ufw allow 2087/tcp', cmds)
        self.assertNotIn('ufw allow 2083/tcp', cmds)

    @patch('apps.admin.views._run_privileged', return_value=None)
    def test_admin_firewall_rule_honors_source_ip(self, mock_priv):
        resp = self.client.post('/security/firewall/', {
            'action': 'add_rule',
            'port': '22',
            'protocol': 'tcp',
            'f_action': 'ALLOW',
            'source_ip': '203.0.113.55',
            'comment': 'Admin IP',
        }, SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 302)
        rule = FirewallRule.objects.get(port='22')
        self.assertEqual(rule.source_ip, '203.0.113.55')
        cmds = [' '.join(c.args[0]) for c in mock_priv.call_args_list]
        self.assertIn('ufw allow from 203.0.113.55 to any port 22 proto tcp', cmds)
