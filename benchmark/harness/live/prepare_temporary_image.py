#!/usr/bin/env python3
"""Build a bounded, offline derived task image with explicit temp provenance.

By default only the two empty sticky-directory namespace entries change. An
explicit dependency lock adds offline-installed packages during setup, with
exact package hashes/versions recorded. Base image lineage, execution config,
scoring image and public input stay bound. Existing outputs are never replaced.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import uuid
import tempfile

HERE = Path(__file__).resolve().parent
package_path = HERE.parent / 'auditing' / '__init__.py'
package = sys.modules.get('auditing')
if package is None:
    definition = importlib.util.spec_from_file_location('auditing', package_path,
        submodule_search_locations=[str(package_path.parent)])
    package = importlib.util.module_from_spec(definition)
    sys.modules['auditing'] = package
    try:
        definition.loader.exec_module(package)
    except BaseException:
        del sys.modules['auditing']
        raise
elif Path(package.__file__).resolve() != package_path.resolve():
    raise ImportError('temporary image helper resolved a conflicting auditor package')
# The neutral package loads the same canonical generic temporary helper without
# importing the retired session runner or changing process import search paths.
from temporary_workspace import (profile_dockerfile, validate_image_profile, temporary_profile,
                                 plan_task_state, seal_task_seed, task_seed_roots)
from auditing.core import child_environment

# A bound against a hung step, not a measurement: on a slow disk (a build VM on
# NFS) the first docker create of an image unpacks gigabytes first.
PREPARATION_TIMEOUT = 1800


def dependency_module():
    definition = importlib.util.spec_from_file_location('pi_execution_dependencies', HERE.parent / 'execution_dependencies.py')
    module = importlib.util.module_from_spec(definition)
    definition.loader.exec_module(module)
    return module


def collect_task_seed(docker, environment, sandbox, base, output):
    """Read a fresh stopped original image container, never a host directory."""
    ownership = dependency_module()
    name = 'pi-task-state-seed-' + uuid.uuid4().hex
    container = None
    try:
        container = subprocess.check_output([docker, 'create', '--name', name, '--label', ownership.OWNER_LABEL + '=' + name,
            '--network', 'none', '--entrypoint', '/bin/true', base['Id']], env=environment, text=True, timeout=PREPARATION_TIMEOUT).strip()
        if re.fullmatch(r'[0-9a-f]{64}', container) is None:
            container = None
            raise ValueError('stopped public image seed container identity differs')
        def archive(path):
            return subprocess.check_output([docker, 'cp', container + ':' + path, '-'], env=environment, timeout=PREPARATION_TIMEOUT)
        def text(path):
            with tarfile.open(fileobj=io.BytesIO(archive(path))) as source:
                members = source.getmembers()
                if len(members) != 1 or not members[0].isfile():
                    raise ValueError('image identity metadata must be a regular file')
                return source.extractfile(members[0]).read().decode()
        state = plan_task_state(sandbox, base['Config'], text('/etc/passwd'), text('/etc/group'))
        roots = task_seed_roots(state)
        volumes = base['Config'].get('Volumes') or {}
        if any(alias == volume or alias.startswith(volume.rstrip('/') + '/') or volume.startswith(alias + '/')
               for alias in [*state['managed_paths'], *state['temporary_aliases']] for volume in volumes):
            raise ValueError('image VOLUME hides public HOME/cache provenance')
        return seal_task_seed(state, {row['path']: archive(row['path']) for row in roots}, output / 'task-state.tar')
    finally:
        primary = sys.exc_info()[1]
        cleanup = ownership.cleanup_container(docker, name, expected_id=container, environment=environment)
        (output / 'task-state-container-cleanup.json').write_text(json.dumps(cleanup, indent=2) + '\n')
        if not cleanup['absent'] and primary is None:
            raise RuntimeError('public image seed owned-container cleanup is unqualified')


def collect_control_python(docker, environment, declaration, base, output):
    """Copy one regular immutable-image executable without running image code."""
    if declaration['source_image_id'] != base['Id']:
        raise ValueError('control Python immutable source image differs')
    ownership = dependency_module()
    name = 'pi-control-python-' + uuid.uuid4().hex
    container = None
    try:
        container = subprocess.check_output([docker, 'create', '--name', name, '--label', ownership.OWNER_LABEL+'='+name,
            '--network', 'none', '--entrypoint', '/bin/true', base['Id']], env=environment, text=True, timeout=PREPARATION_TIMEOUT).strip()
        if re.fullmatch(r'[0-9a-f]{64}', container) is None:
            container = None
            raise ValueError('control Python stopped container identity differs')
        with tempfile.TemporaryFile() as payload:
            subprocess.run([docker, 'cp', container+':'+declaration['source_executable'], '-'], env=environment,
                stdout=payload, stderr=subprocess.PIPE, timeout=PREPARATION_TIMEOUT, check=True)
            if not 0 < payload.tell() <= 65 * 1024 * 1024:
                raise ValueError('control Python archive size differs')
            payload.seek(0)
            with tarfile.open(fileobj=payload) as archive:
                members = archive.getmembers()
                if (len(members) != 1 or not members[0].isfile() or not 0 < members[0].size <= 64*1024*1024 or
                        members[0].name != Path(declaration['source_executable']).name or
                        members[0].mode & 0o7000 or members[0].mode & 0o111 != 0o111):
                    raise ValueError('control Python source must be one bounded regular executable')
                content = archive.extractfile(members[0]).read()
        if hashlib.sha256(content).hexdigest() != declaration['sha256']:
            raise ValueError('control Python source executable hash differs')
        directory = output/'control-python'; directory.mkdir(mode=0o755); directory.chmod(0o755)
        target = directory/'python'; target.write_bytes(content); target.chmod(0o555)
        return dict(declaration=declaration, artifact=dict(path='control-python/python',sha256=declaration['sha256'],
            bytes=len(content),mode=0o555))
    finally:
        primary = sys.exc_info()[1]
        cleanup = ownership.cleanup_container(docker, name, expected_id=container, environment=environment)
        (output/'control-python-container-cleanup.json').write_text(json.dumps(cleanup,indent=2)+'\n')
        if not cleanup['absent'] and primary is None:
            raise RuntimeError('control Python owned-container cleanup is unqualified')



def copy_control_prefix(source, destination, executable):
    """Relocate only original Python bin/lib layout; no candidate imports."""
    source, destination = Path(source), Path(destination)
    relative = Path(executable)
    if (relative.is_absolute() or len(relative.parts) != 2 or relative.parts[0] != 'bin' or
            re.fullmatch(r'python[0-9]+\.[0-9]+', relative.name) is None):
        raise ValueError('control Python prefix executable layout unsupported')
    if source.is_symlink() or not source.is_dir():
        raise ValueError('control Python prefix source is indirect')
    version = relative.name.removeprefix('python')
    selections = [relative, Path('lib') / ('python' + version)]
    selections += [p.relative_to(source) for p in sorted((source/'lib').glob('libpython*'))]
    selections += [p.relative_to(source) for p in sorted((source/'lib').glob('python*.zip'))]
    if not (source/selections[1]/'os.py').is_file():
        raise ValueError('control Python original standard library is absent')
    destination.mkdir(mode=0o755)
    for relative in selections:
        path, target = source/relative, destination/relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if path.is_dir() and not path.is_symlink():
            shutil.copytree(path, target, symlinks=True, ignore=shutil.ignore_patterns('site-packages'))
        elif path.is_symlink():
            target.symlink_to(os.readlink(path))
        elif path.is_file():
            shutil.copy2(path, target)
        else:
            raise ValueError('control Python prefix component unavailable')
    inventory = []
    for path in sorted(destination.rglob('*')):
        relative = str(path.relative_to(destination))
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            path.chmod(0o755)
            continue
        if stat.S_ISLNK(info.st_mode):
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(destination.resolve()):
                raise ValueError('control Python prefix link escapes private copy')
            inventory.append(dict(path=relative, type='symlink', target=os.readlink(path)))
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            path.chmod(0o555 if info.st_mode & 0o111 else 0o444)
            inventory.append(dict(path=relative, type='file', bytes=info.st_size,
                mode=stat.S_IMODE(path.stat().st_mode), sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
        else:
            raise ValueError('control Python prefix includes unsupported file type')
    return inventory


def collect_prepared_control_python(docker, environment, spec, derived, sandbox, output, assertion):
    """Discover only the prepared initial image/seed, never agent-authored state."""
    from temporary_workspace import prepare_temporary_workspace
    ownership = dependency_module()
    name = 'pi-control-discovery-' + uuid.uuid4().hex
    workspace = output/'control-discovery-workspace'
    workspace.mkdir()
    container = None
    program = ("import hashlib,json,os,stat,sys; from pathlib import Path; "
        "p=Path(sys.executable).resolve(strict=True); "
        "print(json.dumps(dict(executable=str(p),prefix=str(Path(sys.prefix).resolve()),"
        "sha256=hashlib.sha256(p.read_bytes()).hexdigest(),bytes=p.stat().st_size,mode=stat.S_IMODE(p.stat().st_mode))))")
    try:
        root=sandbox.get('workspace_metadata')
        if root is not None:
            os.chown(workspace,root['uid'],root['gid']);workspace.chmod(root['mode'])
        prepare_temporary_workspace(workspace, sandbox, seed_archive=output/'task-state.tar')
        container = subprocess.check_output([docker,'create','--name',name,'--label',ownership.OWNER_LABEL+'='+name,
            '--read-only','--network','none','--mount',f"type=bind,src={workspace.resolve()},dst={sandbox['workdir']}",
            '--entrypoint','python3',derived['Id'],'-S','-B','-c',program],env=environment,text=True,timeout=PREPARATION_TIMEOUT).strip()
        if re.fullmatch(r'[0-9a-f]{64}',container) is None:
            container = None
            raise ValueError('control discovery stopped-container identity differs')
        raw = subprocess.check_output([docker,'start','--attach',container],env=environment,timeout=PREPARATION_TIMEOUT)
        if len(raw)>16384:
            raise ValueError('control discovery metadata exceeds bound')
        metadata = json.loads(raw)
        if (set(metadata)!={'executable','prefix','sha256','bytes','mode'} or
                re.fullmatch(r'[0-9a-f]{64}',str(metadata['sha256'])) is None or
                type(metadata['bytes']) is not int or not 0<metadata['bytes']<=64*1024*1024 or
                type(metadata['mode']) is not int or metadata['mode'] & 0o7000 or metadata['mode'] & 0o111 != 0o111):
            raise ValueError('control discovery metadata differs')
        def original_path(value):
            for row in sandbox['task_state']['roots']:
                alias = sandbox['workdir']+'/'+row['relative']
                if value==alias or value.startswith(alias+'/'):
                    return row['path']+value[len(alias):]
            return value
        executable, prefix = original_path(metadata['executable']), original_path(metadata['prefix'])
        if any(not value.startswith('/') or '..' in Path(value).parts or str(Path(value))!=value for value in (executable,prefix)):
            raise ValueError('control discovery path differs')
        declaration = dict(schema_version=1,source_image_id=derived['Id'],source_executable=executable,
                           sha256=metadata['sha256'],flags=['-S','-B'])
        if assertion is not None:
            if any(assertion[key]!=declaration[key] for key in ('source_executable','sha256','flags')):
                raise ValueError('explicit control Python assertion differs from prepared original bytes')
            declaration = assertion
        if prefix=='/usr/local':
            row = next(row for row in sandbox['task_state']['roots'] if row['path']=='/usr/local')
            inventory=copy_control_prefix(workspace/row['relative'],output/'control-python',str(Path(executable).relative_to(prefix)))
            relative='control-python/'+str(Path(executable).relative_to(prefix))
            target=output/relative
            if hashlib.sha256(target.read_bytes()).hexdigest()!=declaration['sha256']:
                raise ValueError('relocated control executable differs from image')
            return dict(declaration=declaration,artifact=dict(path=relative,sha256=declaration['sha256'],
                bytes=metadata['bytes'],mode=stat.S_IMODE(target.stat().st_mode)),prefix_inventory=inventory)
        forbidden=[sandbox['workdir'],'/usr/local','/tmp','/var/tmp',
                   *[row['path'] for row in sandbox['task_state']['roots']]]
        if any(executable==path or executable.startswith(path+'/') or prefix==path or prefix.startswith(path+'/') for path in forbidden):
            raise ValueError('control Python prefix intersects recoverable state without supported private-prefix layout')
        return dict(declaration=declaration,origin='immutable-image',artifact=dict(path=executable,
            sha256=declaration['sha256'],bytes=metadata['bytes'],mode=metadata['mode']))
    finally:
        primary=sys.exc_info()[1]
        cleanup=ownership.cleanup_container(docker,name,expected_id=container,environment=environment)
        (output/'control-discovery-cleanup.json').write_text(json.dumps(cleanup,indent=2)+'\n')
        shutil.rmtree(workspace)
        if not cleanup['absent'] and primary is None:
            raise RuntimeError('control discovery owned-container cleanup unqualified')


class LayerDigest:
    """Read-through SHA-256 of an uncompressed layer stream, i.e. its diff ID."""
    def __init__(self, stream):
        self.stream, self.hash = stream, hashlib.sha256()

    def read(self, size=-1):
        data = self.stream.read(size)
        self.hash.update(data)
        return data


def saved_layer_members(image, path, diff_id):
    """Yield (member, layer) of one `docker image save` layer bound to its diff ID."""
    blob = image.extractfile(path)
    magic = blob.read(4)
    blob.seek(0)
    if magic[:2] == b'\x1f\x8b':
        blob = gzip.GzipFile(fileobj=blob)
    elif magic == b'\x28\xb5\x2f\xfd':
        raise ValueError('zstd-compressed saved layer is unsupported')
    digest = LayerDigest(blob)
    with tarfile.open(fileobj=digest, mode='r|') as layer:
        for member in layer:
            yield member, layer
    while digest.read(1 << 20):
        pass
    if 'sha256:' + digest.hash.hexdigest() != diff_id:
        raise ValueError('saved layer bytes differ from the image diff ID')


def collect_layer_control_python(docker, environment, base, derived, output, assertion):
    """Relocate the Python an original lower layer installed and a later layer deleted.

    For an image left with neither Python nor a package manager (zstd-decoder
    strips both). Only that layer's bytes are read, bound to the image's own
    diff ID; the copy is mounted read-only off PATH like any private prefix.
    """
    ownership = dependency_module()
    diff_ids = base['RootFS']['Layers']
    work = Path(tempfile.mkdtemp(prefix='control-layer-', dir=output))
    name = 'pi-control-check-' + uuid.uuid4().hex
    container = None
    try:
        archive = work / 'image.tar'
        with archive.open('xb') as saved:
            subprocess.run([docker, 'image', 'save', base['Id']], env=environment, stdout=saved,
                           stderr=subprocess.PIPE, timeout=1800, check=True)
        with tarfile.open(archive) as image:
            manifest = json.load(image.extractfile('manifest.json'))
            if len(manifest) != 1 or len(manifest[0]['Layers']) != len(diff_ids):
                raise ValueError('saved image layers differ from its RootFS')
            layers = list(zip(manifest[0]['Layers'], diff_ids))
            found = []
            for index, (path, diff_id) in enumerate(layers):
                names = {member.name for member, _ in saved_layer_members(image, path, diff_id) if member.isfile()}
                found += [(index, name[len('usr/bin/'):]) for name in names
                          if re.fullmatch(r'usr/bin/python3\.[0-9]+', name) and
                          'usr/lib/' + name[len('usr/bin/'):] + '/os.py' in names]
            if len(found) != 1:
                raise ValueError('control Python needs exactly one lower layer with an interpreter and its standard library')
            index, version = found[0]
            prefix, library = work / 'prefix', 'usr/lib/' + version + '/'
            for member, layer in saved_layer_members(image, *layers[index]):
                parts = PurePosixPath(member.name).parts
                if member.name == 'usr/bin/' + version:
                    target = prefix / 'bin' / version
                elif member.name.startswith(library) and not {'site-packages', 'dist-packages'} & set(parts):
                    target = prefix / 'lib' / member.name[len('usr/lib/'):]
                else:
                    continue
                if '..' in parts:
                    raise ValueError('control Python layer path escapes its prefix')
                target.parent.mkdir(parents=True, exist_ok=True)
                if member.isdir():
                    target.mkdir(exist_ok=True)
                elif member.isfile():
                    with layer.extractfile(member) as source, target.open('xb') as copy:
                        shutil.copyfileobj(source, copy)
                    target.chmod(member.mode & 0o755)
                elif member.issym() and not PurePosixPath(member.linkname).is_absolute() and '..' not in PurePosixPath(member.linkname).parts:
                    target.symlink_to(member.linkname)
                elif not member.issym():
                    raise ValueError('control Python layer member type unsupported')
                # An absolute link (sitecustomize.py into /etc) only serves site, which -S skips.
        relative = 'control-python/bin/' + version
        inventory = copy_control_prefix(prefix, output / 'control-python', 'bin/' + version)
        executable = output / relative
        declaration = dict(schema_version=1, source_image_id=base['Id'], source_executable='/usr/bin/' + version,
                           sha256=hashlib.sha256(executable.read_bytes()).hexdigest(), flags=['-S', '-B'],
                           source_layer=diff_ids[index])
        if assertion is not None and assertion != declaration:
            raise ValueError('explicit control Python assertion differs from the relocated layer bytes')
        # Prove the copy runs in the derived image before any row depends on it.
        program = ("import hashlib,json,os,pathlib,select,signal,socket,subprocess,sys,threading,time; "
                   "print(json.dumps(dict(prefix=sys.prefix)))")
        container = subprocess.check_output([docker, 'create', '--name', name, '--label', ownership.OWNER_LABEL+'='+name,
            '--read-only', '--network', 'none', '--mount',
            f"type=bind,src={(output / 'control-python').resolve()},dst=/opt/agentsfs-pi/control-python,readonly",
            '--entrypoint', '/opt/agentsfs-pi/' + relative, derived['Id'], '-S', '-B', '-c', program],
            env=environment, text=True, timeout=PREPARATION_TIMEOUT).strip()
        if re.fullmatch(r'[0-9a-f]{64}', container) is None:
            container = None
            raise ValueError('control Python check stopped-container identity differs')
        raw = subprocess.check_output([docker, 'start', '--attach', container], env=environment, timeout=PREPARATION_TIMEOUT)
        if json.loads(raw) != dict(prefix='/opt/agentsfs-pi/control-python'):
            raise ValueError('relocated control Python does not run from its private prefix')
        return dict(declaration=declaration, origin='image-layer', artifact=dict(path=relative,
            sha256=declaration['sha256'], bytes=executable.stat().st_size, mode=stat.S_IMODE(executable.stat().st_mode)),
            prefix_inventory=inventory)
    finally:
        primary = sys.exc_info()[1]
        cleanup = ownership.cleanup_container(docker, name, expected_id=container, environment=environment)
        (output / 'control-check-cleanup.json').write_text(json.dumps(cleanup, indent=2) + '\n')
        shutil.rmtree(work)
        if not cleanup['absent'] and primary is None:
            raise RuntimeError('control Python check owned-container cleanup unqualified')

def prepare_image(spec, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    output.chmod(0o700)
    sandbox = spec['sandbox']
    profile = temporary_profile(sandbox)
    if profile is None:
        raise ValueError('explicit temporary_state_profile required')
    dependency_reference = spec.get('execution_dependencies')
    dependencies = dependency_module() if dependency_reference is not None else None
    dependency_path, dependency_lock = dependencies.load(dependency_reference, profile['base_image_id']) if dependencies else (None, None)
    if dependencies:
        dependencies.reject_install_overlap(dependency_path, dependency_lock, sandbox.get('task_state_profile'))
    environment = child_environment(__import__('os').environ, spec)
    docker = spec.get('docker_bin', 'docker')
    def inspect(identity):
        return json.loads(subprocess.check_output([docker, 'image', 'inspect', identity],
                         env=environment, text=True, timeout=PREPARATION_TIMEOUT))[0]
    base = inspect(profile['base_image_id'])
    if base.get('Id') != profile['base_image_id']:
        raise ValueError('temporary profile base image identity differs')
    # Validation is shared with runtime admission, not task-name-dependent.
    control_declaration = None
    if spec.get('control_python') is not None:
        # Also support this helper's direct CLI from its trusted source folder.
        if str(HERE.parent) not in sys.path:
            sys.path.insert(0, str(HERE.parent))
        from temporary_state import control_python_declaration
        control_declaration = control_python_declaration(spec)
    common = spec.get('agent_filesystem_profile') is not None
    control_copy = (collect_control_python(docker, environment, control_declaration, base, output)
                    if control_declaration is not None and not common else None)
    config = base['Config']
    if config.get('OnBuild'):
        raise ValueError('base image ONBUILD actions would change derived task execution contract')
    volumes = config.get('Volumes') or {}
    if any(path == '/' or path in ('/tmp', '/var', '/var/tmp') or
           path.startswith('/tmp/') or path.startswith('/var/tmp/') for path in volumes):
        raise ValueError('base image volumes would hide temporary namespace provenance')
    if sandbox.get('task_state_profile'):
        state = collect_task_seed(docker, environment, sandbox, base, output)
        sandbox = dict(sandbox, task_state=state)
        profile = temporary_profile(sandbox)
    # BuildKit interprets FROM sha256:<image ID> as a registry repository/tag.
    # Pin a fresh local reference and prove it before/after the resolver runs.
    # --network=none restricts RUN; it does not restrict FROM metadata resolution.
    base_tag = 'agentsfs-temporary-base:' + uuid.uuid4().hex
    existing = subprocess.check_output([docker, 'image', 'ls', '--quiet', '--no-trunc',
                         '--filter', 'reference=' + base_tag], env=environment, text=True, timeout=PREPARATION_TIMEOUT)
    if existing.strip():
        raise ValueError('fresh owned temporary base tag already exists; refusing overwrite')
    subprocess.run([docker, 'tag', profile['base_image_id'], base_tag], env=environment,
                   capture_output=True, timeout=PREPARATION_TIMEOUT, check=True)
    before = inspect(base_tag)
    if before.get('Id') != base['Id'] or before.get('RootFS') != base.get('RootFS'):
        raise ValueError('owned temporary base tag does not reference the exact immutable base')
    tag_receipt = {'owned_local_tag': base_tag, 'base_image_id': base['Id'],
                   'tag_absent_before_creation': True, 'tag_verified_before_build': True}
    (output / 'base-tag.json').write_text(json.dumps(tag_receipt, indent=2) + '\n')
    dockerfile = profile_dockerfile(sandbox, config.get('User', ''), base_ref=base_tag)
    if dependencies:
        dockerfile = dockerfile.replace('\nUSER 0\n', '\nUSER 0\n' + dependencies.install_dockerfile(dependency_reference), 1)
    (output / 'Dockerfile').write_text(dockerfile)
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode='w') as archive:
        content = dockerfile.encode()
        info = tarfile.TarInfo('Dockerfile')
        info.size = len(content)
        info.mode = 0o600
        archive.addfile(info, io.BytesIO(content))
        if dependencies:
            for package in dependency_lock['packages']:
                source = dependency_path.parent / 'debs' / package['filename']
                member = tarfile.TarInfo('execution-debs/' + package['filename'])
                member.size, member.mode = package['bytes'], 0o600
                package_bytes = source.read_bytes()
                if len(package_bytes) != package['bytes'] or hashlib.sha256(package_bytes).hexdigest() != package['sha256']:
                    raise ValueError('execution dependency changed while sealing build context')
                archive.addfile(member, io.BytesIO(package_bytes))
    image_id_file = output / 'image-id'
    # BuildKit first unpacks the whole base image, which for a large image
    # can take minutes in the guest.
    with (output / 'build.log').open('wb') as log:
        subprocess.run([docker, 'build', '--network', 'none', '--pull=false', '--iidfile',
                        str(image_id_file), '-'], input=payload.getvalue(), env=environment,
                       stdout=log, stderr=subprocess.STDOUT, timeout=1800, check=True)
    image_id = image_id_file.read_text().strip()
    if re.fullmatch(r'sha256:[0-9a-f]{64}', image_id) is None:
        raise ValueError('derived image has no immutable Docker image ID')
    derived = inspect(image_id)
    after = inspect(base_tag)
    if after.get('Id') != base['Id'] or after.get('RootFS') != base.get('RootFS'):
        raise ValueError('owned temporary base tag changed during build')
    base_rootfs, derived_rootfs = base.get('RootFS', {}), derived.get('RootFS', {})
    base_layers, derived_layers = base_rootfs.get('Layers'), derived_rootfs.get('Layers')
    if (base_rootfs.get('Type') != 'layers' or derived_rootfs.get('Type') != 'layers' or
            not isinstance(base_layers, list) or not isinstance(derived_layers, list) or
            any(not isinstance(layer, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', layer) is None
                for layer in (*base_layers, *derived_layers)) or
            len(derived_layers) <= len(base_layers) or derived_layers[:len(base_layers)] != base_layers):
        raise ValueError('derived image RootFS does not retain the exact complete base layer prefix')
    qualified_sandbox = {**sandbox, 'image_id': image_id}
    proof = validate_image_profile(qualified_sandbox, derived)
    # USER 0 is Docker's empty USER effective identity, so normalize just that.
    unchanged = ('Env', 'Entrypoint', 'Cmd', 'WorkingDir', 'Volumes', 'Healthcheck',
                 'ExposedPorts', 'StopSignal', 'Shell')
    if any(config.get(key) != derived['Config'].get(key) for key in unchanged) or (
            (config.get('User') or '0') != (derived['Config'].get('User') or '0')):
        raise ValueError('derived image changed the base task execution contract')
    if common and spec.get('control_python_source') == 'image-layer':
        control_copy = collect_layer_control_python(docker, environment, base, derived, output, control_declaration)
    elif common:
        control_copy = collect_prepared_control_python(docker, environment, spec, derived, sandbox, output, control_declaration)
    receipt = {**proof, 'base_user': config.get('User', ''),
               'base_tag_provenance': {**tag_receipt, 'tag_verified_after_build': True},
               'rootfs_provenance': {'base_layers': base_layers, 'derived_layers': derived_layers,
                                    'complete_base_prefix_verified': True},
               'dockerfile_sha256': hashlib.sha256(dockerfile.encode()).hexdigest(),
               'base_execution_contract_preserved': True,
               'scoring_image_id': profile['base_image_id'],
               'seed_validation': ('original real root-owned 1777 /tmp and /var/tmp payload sealed in task-state archive'
                                   if sandbox.get('task_state') else
                                   'offline build checks empty real root-owned 1777 /tmp and /var/tmp; rejects payload'),
               'sandbox': qualified_sandbox}
    if sandbox.get('task_state'):
        receipt['task_state'] = sandbox['task_state']
    if control_copy is not None:
        receipt['control_python'] = control_copy
    if dependencies:
        receipt['execution_dependencies'] = dependencies.installed_receipt(image_id, dependency_reference, dependency_lock, output, docker=docker, environment=environment)
    path_values = [value.split('=', 1)[1] for value in config.get('Env', []) if value.startswith('PATH=')]
    if spec.get('workspace_bin') is not None:
        if len(path_values) != 1:
            raise ValueError('workspace bin needs one original image PATH')
        receipt['workspace_bin'] = dict(relative=spec['workspace_bin'], path=dependency_module().workspace_path(spec, path_values[0]), original_path=path_values[0], executable_seeded=False)
    (output / 'profile.json').write_text(json.dumps(receipt, indent=2) + '\n')
    for path in output.iterdir():
        if path.is_file():
            path.chmod(0o600)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('spec', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare_image(json.loads(args.spec.read_text()), args.output), indent=2))


if __name__ == '__main__':
    main()
