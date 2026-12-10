"""Explicit setup-only Debian dependency lock for an immutable task image.

No package resolution or installation occurs during a task. The lock retains
all downloaded .deb bytes, their metadata and hashes under one owned directory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import signal
import subprocess
import tarfile
import threading
import uuid

# A bound against a hung step, not a measurement: on a slow disk (a build VM on
# NFS) the first docker create of an image unpacks gigabytes first.
PREPARATION_TIMEOUT = 1800
# Task preparation resolves in parallel threads of one process. Two resolvers
# fetching the same apt indexes through the guest's apt cache at once get
# transient errors from it, after which an affected apt (noble's 2.8, LP
# #2003851) can wait forever on the retry: resolve one at a time.
RESOLVER_LOCK = threading.Lock()


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as source:
        for block in iter(lambda: source.read(1048576), b''):
            value.update(block)
    return value.hexdigest()


def load(reference, base_image):
    if not isinstance(reference, dict) or set(reference) != {'manifest', 'sha256'}:
        raise ValueError('execution dependencies require exact manifest/sha256 binding')
    path = Path(reference['manifest'])
    if path.is_symlink() or not path.is_file() or digest(path) != reference['sha256']:
        raise ValueError('execution dependency lock differs')
    lock = json.loads(path.read_text())
    if lock.get('schema_version') != 1 or lock.get('base_image_id') != base_image:
        raise ValueError('execution dependency original image differs')
    files = lock.get('packages')
    if not isinstance(files, list) or not files or len(files) > 512:
        raise ValueError('execution dependency closure missing or too large')
    seen = set()
    for row in files:
        name = row.get('filename', '')
        file = path.parent / 'debs' / name
        if (not re.fullmatch(r'[A-Za-z0-9_.+:%~-]+\.deb', name) or name in seen or
                not file.is_file() or file.stat().st_size != row.get('bytes') or
                any(not isinstance(row.get(key), str) or not row[key] for key in ('package', 'version', 'architecture'))):
            raise ValueError('execution dependency package bytes/metadata differ')
        seen.add(name)
    return path, lock


def reject_install_overlap(path, lock, task_state_profile):
    """Check load()-verified .deb payloads before replacing pre-install seeds.

    Ordinary parent directories do not alter a selected directory's payload.
    A file/link ancestor does. This checks archive paths, not arbitrary effects
    of Debian maintainer scripts, and never extracts or installs a package.
    """
    install = (task_state_profile or {}).get('install_roots')
    if install is None:
        return
    roots = install.get('paths') if isinstance(install, dict) else None
    if (not isinstance(install, dict) or set(install) != {'schema_version', 'paths'} or
            type(install['schema_version']) is not int or install['schema_version'] != 1 or
            not isinstance(roots, list) or not roots or
            any(not isinstance(root, str) or root == '/' or not root.startswith('/') or
                str(PurePosixPath(root)) != root or '..' in PurePosixPath(root).parts for root in roots)):
        raise ValueError('execution dependency install roots malformed')
    for row in lock['packages']:
        source = path.parent / 'debs' / row['filename']
        # The reader sees the same open file descriptor whose bytes we verify;
        # a path replacement cannot substitute a different archive after load().
        with source.open('rb') as package:
            value = hashlib.sha256()
            for block in iter(lambda: package.read(1048576), b''):
                value.update(block)
            if package.tell() != row['bytes'] or value.hexdigest() != row['sha256']:
                raise ValueError('execution dependency package changed before payload check')
            package.seek(0)
            try:
                process = subprocess.Popen(['dpkg-deb', '--fsys-tarfile', '-'], stdin=package,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
            except OSError as error:
                raise ValueError('execution dependency payload reader unavailable') from error
            expired = threading.Event()
            def kill_reader():
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            def terminate():
                expired.set()
                kill_reader()
            deadline = threading.Timer(60, terminate)
            deadline.daemon = True
            deadline.start()
            completed = False
            try:
                count, size = 0, 0
                with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
                    for member in archive:
                        count += 1
                        size += member.size
                        if count > 1000000 or size > 8 * 1024 ** 3 or member.size < 0:
                            raise ValueError('execution dependency payload exceeds inspection bounds')
                        if not (member.isdir() or member.isfile() or member.issym() or member.islnk()):
                            raise ValueError('execution dependency payload type unsupported')
                        name = member.name.removeprefix('./')
                        if name in ('', '.') and member.isdir():
                            continue
                        if (len(name) > 4096 or any(ord(char) < 32 or ord(char) == 127 for char in name) or
                                any(part in ('', '.', '..') for part in name.split('/'))):
                            raise ValueError('execution dependency payload path malformed')
                        absolute = '/' + name
                        for root in roots:
                            if (absolute == root or absolute.startswith(root + '/') or
                                    not member.isdir() and root.startswith(absolute + '/')):
                                raise ValueError('execution dependency payload overlaps install root: ' + root)
                # Consume the reader's remaining tar padding so a valid writer
                # cannot fail with SIGPIPE after the parser reaches its trailer.
                for block in iter(lambda: process.stdout.read(65536), b''):
                    size += len(block)
                    if size > 8 * 1024 ** 3:
                        raise ValueError('execution dependency payload exceeds inspection bounds')
                if process.wait(timeout=5) != 0 or expired.is_set():
                    raise ValueError('execution dependency payload reader failed or timed out')
                completed = True
            except (tarfile.TarError, OSError, subprocess.TimeoutExpired) as error:
                raise ValueError('execution dependency payload reader/archive malformed') from error
            finally:
                deadline.cancel()
                deadline.join(timeout=5)
                if not completed:
                    kill_reader()
                process.stdout.close()
                process.wait(timeout=5)


def workspace_path(spec, original_path):
    """One explicit appended workspace bin entry; never seed an executable."""
    relative = spec.get('workspace_bin')
    if relative is None:
        return None
    path = PurePosixPath(relative) if isinstance(relative, str) else None
    workdir = spec.get('workdir', '')
    if (path is None or str(path) != relative or path.is_absolute() or '..' in path.parts or
            relative != '.local/bin' or not workdir.startswith('/') or
            not isinstance(original_path, str) or any(not entry.startswith('/') for entry in original_path.split(':'))):
        raise ValueError('workspace bin requires explicit .local/bin and original absolute image PATH')
    return original_path + ':' + workdir.rstrip('/') + '/' + relative


def install_dockerfile(reference):
    """Local locked .deb install only, inside the existing temporary image build."""
    # Hash is validated by load() before this text or its COPY inputs are used.
    return ("COPY execution-debs/ /opt/agentsfs-execution-debs/\n"
            # APT resolves Pre-Depends through its archive cache even for local-file
            # inputs; the cache must be the same absolute sealed directory.
            "RUN set -eu; DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends --no-download -o Dir::Cache::archives=/opt/agentsfs-execution-debs/ install /opt/agentsfs-execution-debs/*.deb; "
            "mkdir -p /usr/share/agentsfs; "
            "dpkg-query -W -f='${binary:Package}\\t${Version}\\t${Architecture}\\t${db:Status-Abbrev}\\n' > /usr/share/agentsfs/execution-installed.tsv; "
            "printf '%s\\n' " + shlex.quote(reference['sha256']) + " > /usr/share/agentsfs/execution-lock.sha256; "
            "rm -rf /opt/agentsfs-execution-debs /var/lib/apt/lists/*\n")



OWNER_LABEL = 'org.agentsfs.execution-dependencies.owner'


def cleanup_container(docker, name, *, expected_id=None, environment=None):
    """Resolve uncertain create by exact random name AND owner label; never adopt."""
    proof = dict(name=name, absent=False)
    try:
        inspected = subprocess.run([docker, 'container', 'inspect', name],
            capture_output=True, text=True, timeout=PREPARATION_TIMEOUT, env=environment)
        if inspected.returncode != 0:
            proof['absent'] = bool(re.search(r'No such (?:object|container)', inspected.stderr, re.I))
            if not proof['absent']:
                proof['error'] = 'owned-name lookup unavailable'
            return proof
        records = json.loads(inspected.stdout)
        if (not isinstance(records, list) or len(records) != 1 or
                records[0].get('Name') != '/' + name or
                (records[0].get('Config', {}).get('Labels') or {}).get(OWNER_LABEL) != name or
                re.fullmatch('[0-9a-f]{64}', records[0].get('Id', '')) is None or
                expected_id is not None and records[0]['Id'] != expected_id):
            proof['error'] = 'name lookup ownership differs; no deletion'
            return proof
        identity = records[0]['Id']
        proof.update(container_id=identity, owner_label_verified=True)
        removed = subprocess.run([docker, 'rm', '--force', identity],
            capture_output=True, text=True, timeout=PREPARATION_TIMEOUT, env=environment)
        proof['remove_exit_code'] = removed.returncode
        missing = []
        for lookup in (identity, name):
            result = subprocess.run([docker, 'container', 'inspect', lookup],
                capture_output=True, text=True, timeout=PREPARATION_TIMEOUT, env=environment)
            missing.append(result.returncode != 0 and bool(re.search(r'No such (?:object|container)', result.stderr, re.I)))
        proof['absent'] = all(missing)
    except BaseException as error:
        proof['error_type'] = type(error).__name__
    return proof


def cleanup_receipt(output, filename, proof, primary):
    value = dict(proof, primary_error_type=type(primary).__name__ if primary is not None else None)
    path = Path(output) / filename
    path.write_text(json.dumps(value, indent=2) + '\n')
    path.chmod(0o600)


PACKAGE_DECLARATION_SUFFIX = '.execution-packages.json'


def declared_packages(identity, hooks_root):
    """A task's registered toolchain packages, or () when it registers none.

    ``<hooks_root>/<suite>/<task>.execution-packages.json`` names Debian
    packages installed under /usr in the derived image of every method, so the
    controller's writer manifest finds them when the sandbox starts (plan
    ). The original image and scorer image are unchanged.    """
    parts = identity.split(':') if isinstance(identity, str) else []
    if len(parts) != 2 or any(re.fullmatch(r'[A-Za-z0-9_-]+', part) is None for part in parts):
        raise ValueError('invalid task identity for execution packages')
    path = Path(hooks_root) / parts[0] / (parts[1] + PACKAGE_DECLARATION_SUFFIX)
    if not path.exists() and not path.is_symlink():
        return ()
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise ValueError('execution package declaration must be a bounded registered regular file')
    declaration = json.loads(path.read_text())
    packages = declaration.get('packages') if isinstance(declaration, dict) else None
    if (not isinstance(declaration, dict) or set(declaration) != {'schema_version', 'identity', 'packages', 'decision'} or
            type(declaration['schema_version']) is not int or declaration['schema_version'] != 1 or
            declaration['identity'] != identity or not isinstance(declaration['decision'], str) or
            not isinstance(packages, list) or not packages or 'python3' in packages or
            len(packages) != len(set(packages)) or
            any(not isinstance(item, str) or re.fullmatch(r'[a-z0-9][a-z0-9+.-]*', item) is None for item in packages)):
        raise ValueError('execution package declaration schema/identity/packages differ')
    return tuple(packages)


def prepare_python3(image, output, *, offline=False, docker='docker', packages=()):
    """Prepare the declared Debian closure an original image lacks.

    ``packages`` are the task's registered toolchain packages
    (declared_packages). Without them this returns None when the image has
    python3, 'image-layer' when it has neither python3 nor apt-get (the
    control Python then comes from a lower layer), and otherwise the reference
    of a locked python3 package closure. With them it returns the reference of
    one locked closure of those packages, plus python3 when the image lacks it.
    """
    packages = list(packages)
    if re.fullmatch(r'sha256:[0-9a-f]{64}', image) is None:
        raise ValueError('exact original task image ID required')
    output = Path(output)
    name = 'pi-python3-probe-' + uuid.uuid4().hex
    container, primary, present, unmanaged = None, None, None, False
    script = ("if command -v python3 >/dev/null 2>&1; then printf 'present\\n'; "
              "elif command -v apt-get >/dev/null 2>&1; then printf 'absent\\n'; exit 127; "
              "else printf 'unmanaged\\n'; exit 127; fi")
    try:
        container = subprocess.check_output([docker, 'create', '--name', name, '--label', OWNER_LABEL + '=' + name,
            '--pull=never', '--read-only', '--network', 'none', '--cpus', '1', '--memory', '2g', '--pids-limit', '256',
            '--entrypoint', '/bin/sh', image, '-c', script], text=True, timeout=PREPARATION_TIMEOUT).strip()
        if re.fullmatch(r'[0-9a-f]{64}', container) is None:
            raise ValueError('Python probe has no exact container identity')
        result = subprocess.run([docker, 'start', '--attach', container], capture_output=True, text=True, timeout=PREPARATION_TIMEOUT)
        if (result.returncode, result.stdout) == (0, 'present\n'):
            present = True
        elif (result.returncode, result.stdout) == (127, 'absent\n'):
            present = False
        elif (result.returncode, result.stdout) == (127, 'unmanaged\n'):
            present, unmanaged = False, True
        else:
            raise ValueError('Python probe failed; missing Python is not established')
    except BaseException as error:
        primary = error
    finally:
        cleanup = cleanup_container(docker, name, expected_id=container if container and re.fullmatch(r'[0-9a-f]{64}', container) else None)
        try:
            cleanup_receipt(output, 'python3-probe-cleanup.json', cleanup, primary)
        except BaseException as error:
            if primary is None:
                primary = error
    if primary is not None:
        raise primary
    if cleanup.get('absent') is not True:
        raise RuntimeError('Python probe cleanup not independently proven')
    path = output / 'python3-probe.json'
    path.write_text(json.dumps(dict(base_image_id=image, python3_present=present, apt_get_present=not unmanaged), indent=2) + '\n')
    path.chmod(0o600)
    if not packages:
        if present:
            return None
        if unmanaged:
            return 'image-layer'
        if offline:
            raise ValueError('missing Python requires explicit online setup or an execution dependency lock')
        return prepare(image, ['python3'], output / 'python3-dependencies', allow_network=True, docker=docker)
    if unmanaged:
        raise ValueError('declared execution packages require apt-get in the original image')
    if offline:
        raise ValueError('declared execution packages require explicit online setup or an execution dependency lock')
    return prepare(image, (['python3'] if not present else []) + packages, output / 'execution-dependencies',
                   allow_network=True, docker=docker)


def prepare(image, packages, output, *, allow_network=False, docker='docker'):
    if not allow_network:
        raise ValueError('dependency resolution requires explicit --allow-network setup authorization')
    if re.fullmatch(r'sha256:[0-9a-f]{64}', image) is None:
        raise ValueError('exact original task image ID required')
    if (not packages or len(packages) > 32 or len(packages) != len(set(packages)) or
            any(re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?(?:=[A-Za-z0-9:.+~_-]+)?', item) is None for item in packages)):
        raise ValueError('explicit unique Debian package names/versions required')
    output = Path(output).resolve()
    if ',' in str(output) or '\n' in str(output):
        raise ValueError('dependency output cannot contain Docker mount delimiters')
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    (output / 'debs').mkdir(mode=0o700)
    name = 'pi-dependency-prepare-' + uuid.uuid4().hex
    script = "set -eu\ndpkg-query -W -f='${binary:Package}\\t${Version}\\t${Architecture}\\n' > /out/base-packages.tsv\n"
    script += 'apt-get update\napt-get -y --download-only --no-install-recommends -o Dir::Cache::archives=/out/debs install ' + shlex.join(packages) + '\n'
    script += "for file in /out/debs/*.deb; do test -f \"$file\"; printf '%s\\t' \"${file##*/}\"; for field in Package Version Architecture; do printf '%s\\t' \"$(dpkg-deb -f \"$file\" \"$field\")\"; done; printf '\\n'; done > /out/package-metadata.tsv\n"
    # The guest's apt cache, as the task image builds get it (prepare-task-image.py).
    proxy = os.environ.get('AGENTSFS_BUILD_HTTP_PROXY')
    argv = [docker, 'create', '--name', name, '--label', OWNER_LABEL + '=' + name, '--pull=never', '--network', 'bridge',
            '--cpus', '1', '--memory', '2g', '--pids-limit', '256', *(['--env', 'http_proxy=' + proxy] if proxy else []),
            '--mount', 'type=bind,src=' + str(output) + ',dst=/out', '--user', '0',
            '--entrypoint', '/bin/sh', image, '-c', script]
    container = None
    completed = False
    primary = None
    cleanup = {}
    with RESOLVER_LOCK:
        try:
            container = subprocess.check_output(argv, text=True, timeout=PREPARATION_TIMEOUT).strip()
            if re.fullmatch('[0-9a-f]{64}', container) is None:
                raise ValueError('dependency resolver has no exact container identity')
            with (output / 'resolution.log').open('wb') as log:
                subprocess.run([docker, 'start', '--attach', container], stdout=log, stderr=subprocess.STDOUT,
                               timeout=PREPARATION_TIMEOUT, check=True)
            completed = True
        except BaseException as error:
            primary = error
        finally:
            cleanup = cleanup_container(docker, name, expected_id=container if container and re.fullmatch('[0-9a-f]{64}', container) else None)
            try:
                cleanup_receipt(output, 'resolver-cleanup.json', cleanup, primary)
            except BaseException as error:
                if primary is None:
                    primary = error
    if primary is not None:
        raise primary
    if not completed or cleanup.get('absent') is not True:
        raise RuntimeError('dependency resolver cleanup not independently proven; retained output')
    records = []
    for line in (output / 'package-metadata.tsv').read_text().splitlines():
        fields = line.rstrip('\t').split('\t')
        if len(fields) != 4:
            raise ValueError('downloaded package metadata malformed')
        filename, package, version, architecture = fields
        path = output / 'debs' / filename
        records.append(dict(filename=filename, package=package, version=version, architecture=architecture,
                            bytes=path.stat().st_size, sha256=digest(path)))
    lock = dict(schema_version=1, base_image_id=image, requested_packages=packages, packages=records,
                resolver_cleanup=cleanup, base_packages_sha256=digest(output / 'base-packages.tsv'),
                resolution_log_sha256=digest(output / 'resolution.log'),
                scope='setup-only package download; no task source changed, compiler or model executed')
    path = output / 'dependencies.json'
    path.write_text(json.dumps(lock, sort_keys=True, indent=2) + '\n')
    reference = dict(manifest=str(path), sha256=digest(path))
    load(reference, image)
    for file in output.iterdir():
        if file.is_file():
            file.chmod(0o600)
    return reference


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--package', action='append', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--allow-network', action='store_true')
    args = parser.parse_args()
    print(json.dumps(prepare(args.image, args.package, args.output, allow_network=args.allow_network)))




def installed_receipt(image, reference, lock, output, *, docker='docker', environment=None):
    """Read immutable image package state; no runtime installation or trial."""
    name = 'pi-dependency-inspect-' + uuid.uuid4().hex
    container = None
    primary = None
    try:
        container = subprocess.check_output([docker, 'create', '--name', name, '--label', OWNER_LABEL + '=' + name, '--pull=never',
            '--read-only', '--network', 'none', '--cpus', '1', '--memory', '2g', '--pids-limit', '256',
            '--entrypoint', '/bin/sh', image, '-c',
            'cat /usr/share/agentsfs/execution-lock.sha256 /usr/share/agentsfs/execution-installed.tsv'],
            text=True, timeout=PREPARATION_TIMEOUT, env=environment).strip()
        if re.fullmatch('[0-9a-f]{64}', container) is None:
            raise ValueError('dependency inspection has no actual container identity')
        raw = subprocess.check_output([docker, 'start', '--attach', container], text=True, timeout=PREPARATION_TIMEOUT, env=environment)
    except BaseException as error:
        primary = error
    finally:
        cleanup = cleanup_container(docker, name, expected_id=container if container and re.fullmatch('[0-9a-f]{64}', container) else None, environment=environment)
        try:
            cleanup_receipt(output, 'dependency-inspection-cleanup.json', cleanup, primary)
        except BaseException as error:
            if primary is None:
                primary = error
    if primary is not None:
        raise primary
    if cleanup.get('absent') is not True:
        raise RuntimeError('dependency inspection container absence not proven')
    lines = raw.splitlines()
    if not lines or lines[0] != reference['sha256']:
        raise ValueError('installed image execution lock differs')
    installed = {}
    for line in lines[1:]:
        fields = line.split('\t')
        if len(fields) != 4:
            raise ValueError('installed dependency package inventory malformed')
        package, version, architecture, status = fields
        if status.strip() == 'ii':
            installed[(package.split(':')[0], architecture)] = version
    for package in lock['packages']:
        if installed.get((package['package'], package['architecture'])) != package['version']:
            raise ValueError('installed dependency version differs from downloaded lock')
    path = Path(output) / 'execution-installed.tsv'
    path.write_text('\n'.join(lines[1:]) + '\n')
    return dict(input=dict(reference), downloaded_packages=lock['packages'],
                installed_inventory=dict(path=path.name, sha256=digest(path)),
                exact_downloaded_versions_verified=True, inspection_container_removed=True)


if __name__ == '__main__':
    main()
