#!/usr/bin/env python3
"""Verify a source-only distribution or register its pinned public gitlinks."""
import argparse
import configparser
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_DIRS = {'.git', '.githooks', '.github', '.idea', '.vscode', '.ssh',
                  '.private-notes', '.DS_Store', 'node_modules', '__pycache__',
                  '.cache', 'results', 'history', 'validation', 'baselines'}
RAW_SUFFIXES = {'.csv', '.tsv', '.jsonl', '.log', '.qcow2', '.img', '.pyc',
                '.o', '.so', '.a', '.pdf', '.png', '.zip'}
SECRET = re.compile(rb'gh[pousr]_[A-Za-z0-9]{30,}|sk-(?:proj-)?[A-Za-z0-9_-]{40,}'
                    rb'|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')


def inspect_name(name):
    path = Path(name)
    if path.is_absolute() or '\\' in name or '..' in path.parts or any(part in FORBIDDEN_DIRS for part in path.parts):
        raise ValueError('Private, generated, or historical path in source: ' + name)
    if (path.name in {'AGENTS.md', 'CLAUDE.md', 'id_rsa', 'id_ed25519'}
            or path.suffix in RAW_SUFFIXES
            or (path.name.startswith('.env') and path.name not in {'.env.example', '.env.template'})):
        raise ValueError('Unexpected non-source file: ' + name)


def inspect_content(name, data):
    if SECRET.search(data):
        raise ValueError('Credential-like content in source: ' + name)
    if name.startswith('patches/') and name.endswith('.patch'):
        header, marker, _ = data.partition(b'diff --git ')
        if (not marker or not header.startswith(b'From ' + b'0' * 40 + b' ')
                or b'From: Anonymous Authors <anonymous@example.invalid>\n' not in header
                or b'Date: Mon, 1 Jan 2001 00:00:00 +0000\n' not in header):
            raise ValueError('Patch mail metadata is not anonymous: ' + name)
        identities = re.findall(rb'^(?:From|Signed-off-by|Co-Authored-By|Reviewed-by|Tested-by|Acked-by|Cc): (.+)$', header, re.M | re.I)
        if any(identity != b'Anonymous Authors <anonymous@example.invalid>' for identity in identities):
            raise ValueError('Non-anonymous patch identity: ' + name)


def inspect_archive(path):
    name = path.relative_to(ROOT).as_posix()
    if not re.fullmatch(r'benchmark/w4/tasks/w4d-poco-w1(?:-rollback)?/environment/commit-replay\.tar\.xz', name):
        raise ValueError('Unexpected archive in source distribution: ' + name)
    with tarfile.open(path, mode='r|xz') as archive:
        for member in archive:
            inspect_name(member.name)
            if (not member.isfile() or member.uid != 0 or member.gid != 0
                    or member.uname or member.gname or member.pax_headers):
                raise ValueError('Unexpected archive metadata or entry type: ' + member.name)
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError('Unreadable workload input: ' + member.name)
            inspect_content(member.name, stream.read())


def modules():
    data = json.loads((ROOT / 'SOURCE-MODULES.json').read_text())
    config = configparser.ConfigParser()
    config.read(ROOT / '.gitmodules')
    entries = data['modules']
    if data['schema_version'] != 1 or len(entries) != 8:
        raise ValueError('Expected the eight pinned public source modules')
    paths = [entry['path'] for entry in entries]
    if len(set(paths)) != len(paths):
        raise ValueError('Duplicate module path')
    expected = {config[section]['path']: config[section]['url'] for section in config.sections()}
    if set(paths) != set(expected):
        raise ValueError('Source manifest and .gitmodules differ')
    for entry in entries:
        path = Path(entry['path'])
        if path.is_absolute() or '..' in path.parts or path.as_posix() != entry['path']:
            raise ValueError('Unsafe module path')
        if (not re.fullmatch(r'[0-9a-f]{40}', entry['commit'])
                or not entry['url'].startswith('https://')
                or expected[entry['path']] != entry['url']):
            raise ValueError('Invalid public source registration: ' + entry['path'])
    return entries


def check():
    modules()
    expected = {}
    for line in (ROOT / 'SOURCE-SHA256SUMS').read_text().splitlines():
        digest, name = line.split('  ', 1)
        path = Path(name)
        if (not re.fullmatch(r'[0-9a-f]{64}', digest) or path.is_absolute()
                or '..' in path.parts or name in expected):
            raise ValueError('Invalid source hash entry')
        expected[name] = digest
    files = {}
    for path in ROOT.rglob('*'):
        relative = path.relative_to(ROOT)
        if relative.parts and relative.parts[0] == '.git':
            continue
        inspect_name(relative.as_posix())
        if path.is_symlink():
            raise ValueError('Source distribution must contain only regular files')
        if path.is_file() and path.name != 'SOURCE-SHA256SUMS':
            files[path.relative_to(ROOT).as_posix()] = path
    if set(files) != set(expected):
        raise ValueError('Source file list differs; missing=' + repr(sorted(set(expected) - set(files)))
                         + ', extra=' + repr(sorted(set(files) - set(expected))))
    checked_archives = set()
    for name, path in files.items():
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected[name]:
            raise ValueError('Source checksum differs: ' + name)
        inspect_content(name, data)
        if path.name.endswith(('.xz', '.gz', '.bz2', '.tar', '.tgz')):
            if not re.fullmatch(r'benchmark/w4/tasks/w4d-poco-w1(?:-rollback)?/environment/commit-replay\.tar\.xz', name):
                raise ValueError('Unexpected archive in source distribution: ' + name)
            if digest not in checked_archives:
                inspect_archive(path)
                checked_archives.add(digest)
    print(f'PASS: {len(files)} source files, eight public pins, anonymous patch metadata, '
          'checked workload archives, no private or generated paths')


def register():
    entries = modules()
    if not (ROOT / '.git').is_dir():
        raise ValueError('Run git init in the source distribution first')
    top = Path(subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', '--show-toplevel'], text=True).strip())
    if top.resolve() != ROOT:
        raise ValueError('Refusing to modify a parent repository')
    rows = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '--stage', '-z'], text=True)
    current = {}
    for row in filter(None, rows.split('\0')):
        info, name = row.split('\t', 1)
        current[name] = info.split()
    for entry in entries:
        path, pin = entry['path'], entry['commit']
        if path in current and current[path] != ['160000', pin, '0']:
            raise ValueError('Existing index entry differs: ' + path)
        if any(name.startswith(path + '/') for name in current):
            raise ValueError('Existing tracked files occupy the module path: ' + path)
        for parent in (ROOT / path, *(ROOT / path).parents):
            if parent == ROOT:
                break
            if parent.is_symlink():
                raise ValueError('Symlink occupies module path: ' + path)
    for entry in entries:
        subprocess.run(['git', '-C', str(ROOT), 'update-index', '--add', '--cacheinfo',
                        '160000,' + entry['commit'] + ',' + entry['path']], check=True)
    print('Registered eight pinned public submodules in the local index; no downloads or commits performed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--check', action='store_true')
    action.add_argument('--register-submodules', action='store_true')
    args = parser.parse_args()
    try:
        check() if args.check else register()
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, str(error) + '\n')


if __name__ == '__main__':
    main()
