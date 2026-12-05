"""
W3Panel v2 — Dynamic Version Resolution
Resolves the running panel version dynamically from environment overrides,
git metadata, or provisioned install/update metadata files.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding='utf-8').strip()
    except OSError:
        return ''


def _has_git_tags(git_dir: Path) -> bool:
    tags_dir = git_dir / 'refs' / 'tags'
    try:
        if tags_dir.is_dir() and any(tags_dir.iterdir()):
            return True
    except OSError:
        pass
    packed = _read_text(git_dir / 'packed-refs')
    return 'refs/tags/' in packed


def _read_git_head_sha(git_dir: Path) -> str:
    head = _read_text(git_dir / 'HEAD')
    if not head:
        return ''
    if head.startswith('ref:'):
        ref_name = head[4:].strip()
        ref_sha = _read_text(git_dir / ref_name)
        if ref_sha:
            return ref_sha[:7]
        packed = _read_text(git_dir / 'packed-refs')
        for line in packed.splitlines():
            if not line or line.startswith('#') or line.startswith('^'):
                continue
            parts = line.split()
            if len(parts) == 2 and parts[1] == ref_name:
                return parts[0][:7]
        return ''
    return head[:7]


def get_panel_version(base_dir: Path | str | None = None) -> str:
    """Resolve W3Panel version dynamically."""
    env_ver = os.environ.get('W3PANEL_VERSION', '').strip()
    if env_ver:
        return env_ver

    root = Path(base_dir) if base_dir else BASE_DIR
    base_version = _read_text(root / 'VERSION') or '2.0.0'

    git_dir = root / '.git'
    if git_dir.is_dir():
        if _has_git_tags(git_dir):
            try:
                res = subprocess.run(
                    ['git', '-C', str(root), 'describe', '--tags', '--abbrev=7', 'HEAD'],
                    capture_output=True,
                    text=True,
                    timeout=2,
                )
                if res.returncode == 0 and res.stdout.strip():
                    return res.stdout.strip().lstrip('v')
            except Exception:
                pass
        short_sha = _read_git_head_sha(git_dir)
        if not short_sha:
            try:
                res = subprocess.run(
                    ['git', '-C', str(root), 'rev-parse', '--short=7', 'HEAD'],
                    capture_output=True,
                    text=True,
                    timeout=2,
                )
                if res.returncode == 0:
                    short_sha = res.stdout.strip()[:7]
            except Exception:
                pass
        if short_sha:
            return f"{base_version}+{short_sha}"

    provisioned_version = _read_text(root / '.w3panel_version')
    if provisioned_version:
        return provisioned_version

    commit_sha = _read_text(root / '.w3panel_commit')
    if commit_sha:
        return f"{base_version}+{commit_sha[:7]}"

    return base_version
