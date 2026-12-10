"""Source-bound preparation for every selected SWE Verified task.

The fixed official adapter owns Parquet/private-record/TestSpec discovery. This
component only consumes that result and the exact official local instance image.
It never installs a runtime, guesses a repository/image, or starts an agent.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import tempfile
import sys
import time
import uuid

from events import atomic_json
import task_preparation as common
from task_preparation import PREPARATION_TIMEOUT

SUITE = 'swe-bench-verified'


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def selected_task(root, identity):
    catalog = json.loads((Path(root) / 'benchmark/tasks/catalog.json').read_text())
    rows = [row for row in catalog['tasks'] if row['identity'] == identity and row['suite'] == SUITE]
    if len(rows) != 1:
        raise ValueError('SWE identity must exist exactly once in the pinned catalog')
    return rows[0]


def validate_execution_profile(profile):
    tasks = Path(__file__).resolve().parents[1] / 'tasks'
    if str(tasks) not in sys.path:
        sys.path.insert(0, str(tasks))
    from swe_adapter import validate_profile
    return copy.deepcopy(validate_profile(profile))


def preparation_environment():
    # Neither provider/auditor credentials nor caller Git/Python configuration
    # belong in original task-source preparation.
    return {key: value for key, value in os.environ.items()
            if key in ('PATH', 'LANG', 'LC_ALL', 'TMPDIR', 'SSL_CERT_FILE', 'SSL_CERT_DIR')}


def verified_interpreter(root, scorer_python=None):
    declared = scorer_python or os.environ.get('AGENTFS_SWE_SCORER_PYTHON')
    if not declared:
        raise RuntimeError('verified SWE 4.1 runtime missing: set AGENTFS_SWE_SCORER_PYTHON or prepare the owned SWE runtime with explicit --setup')
    path = Path(declared)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise RuntimeError('AGENTFS_SWE_SCORER_PYTHON must name an existing absolute executable; preparation never installs dependencies')
    tasks = Path(root) / 'benchmark/tasks'
    program = ('import sys,json;sys.path.insert(0,sys.argv[1]);'
               'from swe_adapter import official_modules,LOCK_PATH;from materialize import hash_file;'
               'lock,*_=official_modules();import pyarrow.parquet;import pyarrow;'
               'print(json.dumps(dict(executable=sys.executable,release=lock["release"],'
               'harness_lock_sha256=hash_file(LOCK_PATH),pyarrow_version=pyarrow.__version__)))')
    result = subprocess.run([str(path), '-I', '-B', '-X', 'pycache_prefix=/dev/null', '-c', program, str(tasks)], env=preparation_environment(),
                            text=True, capture_output=True, check=False, timeout=PREPARATION_TIMEOUT)
    if result.returncode:
        raise RuntimeError('provided SWE interpreter lacks verified locked SWE 4.1 sources/pyarrow; run explicit setup before preparation: ' + result.stderr[-2000:])
    receipt = json.loads(result.stdout)
    if receipt.get('release') != 'v4.1.0' or receipt.get('harness_lock_sha256') != digest(tasks / 'swe-harness-lock.json'):
        raise ValueError('verified SWE interpreter source identity differs')
    receipt.update(requested_executable=str(path), executable_sha256=digest(path))
    return str(path), receipt


def prepare_original_metadata(root, identity, output, profile, *, source_cache=None, scorer_python=None, setup=False, offline=False):
    interpreter, runtime = verified_interpreter(root, scorer_python)
    tasks = Path(root) / 'benchmark/tasks'
    # Networking is available only in explicit setup for the official
    # make_test_spec dependency-definition fetches. Normal preparation fails
    # closed if that fixed path needs a previously unprepared remote input.
    program = '''import json,socket,sys
sys.path.insert(0,sys.argv[1])
from swe_adapter import prepare
from materialize import acquire,CACHE,HERE

if sys.argv[6] != 'network-setup':
 def unavailable(*args, **kwargs):
  raise RuntimeError('official SWE public dependency definition missing locally; explicit online --setup required')
 socket.socket.connect=unavailable
 socket.create_connection=unavailable
kwargs={} if not sys.argv[5] else {'cache':sys.argv[5]}
if sys.argv[6] == 'network-setup':
 source=json.loads((HERE/'source-lock.json').read_text())['sources']['swe-bench-verified']['artifact']
 acquire(source,cache=sys.argv[5] or CACHE,offline=False)
result=prepare(sys.argv[2],sys.argv[3],json.loads(sys.argv[4]),**kwargs)
print(json.dumps(result,sort_keys=True))
'''
    result = subprocess.run([interpreter, '-I', '-B', '-X', 'pycache_prefix=/dev/null', '-c', program, str(tasks), identity, str(output),
                            json.dumps(profile), str(source_cache or ''),
                            'network-setup' if setup and not offline else 'offline'],
                            env=preparation_environment(), text=True, capture_output=True, check=False, timeout=300)
    if result.returncode:
        raise RuntimeError('dedicated original SWE preparation failed; no runtime installation or image acquisition attempted: ' + result.stderr[-4000:])
    metadata = json.loads(result.stdout)
    manifest = Path(metadata.get('task_manifest_path', ''))
    if (not manifest.is_file() or manifest.is_symlink() or not manifest.resolve().is_relative_to(Path(output).resolve()) or
            json.loads(manifest.read_text()) != metadata or metadata.get('identity') != identity):
        raise ValueError('dedicated original SWE manifest must exist before public validation')
    return metadata, runtime


def inspect_image(reference, *, timeout=PREPARATION_TIMEOUT):
    result = subprocess.run(['docker', 'image', 'inspect', reference], text=True, capture_output=True, check=True, timeout=timeout)
    rows = json.loads(result.stdout)
    if len(rows) != 1:
        raise ValueError('official local image identity is ambiguous')
    return rows[0]


def local_original_image(root, metadata, image_artifact=None, *, setup=False, offline=False):
    reference = metadata['official_image_reference']
    artifact_binding = None
    acquisition = None
    if image_artifact is not None:
        artifact = Path(image_artifact).resolve(strict=True)
        stager = common.component('pi_swe_original_image_metadata', Path(root) / 'benchmark/harness/vm-scripts/stage-task-image.py')
        artifact_binding = stager.read_metadata(artifact)
        required = {'identity': metadata['identity'], 'source_artifact_sha256': metadata['source_artifact_sha256'],
                    'swe_harness_lock_sha256': metadata['swe_harness_lock_sha256'], 'image_ref': reference,
                    'acquisition': 'official_swe_instance_image'}
        if any(artifact_binding.get(key) != value for key, value in required.items()):
            raise ValueError('SWE image artifact source/harness/official image reference differs')
        if setup:
            subprocess.run(['docker', 'image', 'load', '--input', str(artifact / 'image.tar.gz')],
                           text=True, capture_output=True, check=True, timeout=300, env=preparation_environment())
        image = inspect_image(artifact_binding['image_id'])
    else:
        # Only the exact official make_test_spec key may be acquired. Runtime
        # and offline setup inspect it without any pull, tag or build fallback.
        deadline = time.monotonic() + PREPARATION_TIMEOUT
        try:
            image = inspect_image(reference)
        except subprocess.CalledProcessError as error:
            diagnostic = (error.stderr or '').strip()
            missing = diagnostic in tuple(prefix + reference for prefix in (
                'No such image: ', 'Error: No such image: ', 'Error response from daemon: No such image: ',
                'No such object: ', 'Error: No such object: ', 'Error response from daemon: No such object: '))
            if not setup or offline or not missing:
                raise
            builder = common.component('pi_swe_official_image_builder', Path(root) / 'benchmark/harness/prepare-task-image.py')
            commands = []
            def remaining():
                value = deadline - time.monotonic()
                if value <= 0:
                    raise subprocess.TimeoutExpired(['docker', 'image', 'inspect', reference], PREPARATION_TIMEOUT)
                return value
            command = ['docker', 'pull', '--platform', 'linux/amd64', reference]
            commands.append(command)
            # Reuse the first-party owned process-group runner. The general
            # prebuilt helper treats every inspect failure as a cache miss;
            # this bridge permits acquisition only after Docker says missing.
            # A setup pull belongs to no trial: like the prebuilt pull it has
            # its own stall bound and records its duration (matplotlib's 10.6 GB
            # took over 300 s); the inspections keep their own bound.
            started = time.monotonic()
            builder.run(command, timeout=builder.PREBUILT_PULL_TIMEOUT_SEC, text=True, capture_output=True)
            pulled = time.monotonic()
            deadline = pulled + PREPARATION_TIMEOUT
            commands.append(['docker', 'image', 'inspect', reference])
            selected = inspect_image(reference, timeout=min(30, remaining()))
            identity = selected.get('Id', '')
            if not re.fullmatch(r'sha256:[0-9a-f]{64}', identity):
                raise ValueError('official SWE reference must resolve to an immutable image ID')
            commands.append(['docker', 'image', 'inspect', identity])
            image = inspect_image(identity, timeout=min(30, remaining()))
            if image.get('Id') != identity:
                raise ValueError('official SWE image immutable reinspection identity differs')
            acquisition = dict(policy='harness_owned_explicit_online_setup_exact_official_reference',
                timeout_sec=PREPARATION_TIMEOUT, pull_timeout_sec=builder.PREBUILT_PULL_TIMEOUT_SEC,
                pull_seconds=round(pulled - started, 3), source={key: metadata[key] for key in (
                    'identity', 'source_artifact_sha256', 'swe_harness_lock_sha256')},
                commands=commands, image_id=identity, image_config=copy.deepcopy(image.get('Config', {})),
                repo_digests=copy.deepcopy(image.get('RepoDigests', [])), formal_qualified=False,
                original_historical_tag_pin_proven=False)
    if (not re.fullmatch(r'sha256:[0-9a-f]{64}', image.get('Id', '')) or
            image.get('Os') != 'linux' or image.get('Architecture') != 'amd64'):
        raise ValueError('official SWE image must be an immutable local linux/amd64 image')
    workdir = image.get('Config', {}).get('WorkingDir')
    # A trailing separator preserves this known absolute WORKDIR. Do not
    # resolve symlinks, dot segments, relative paths or other directories.
    if not isinstance(workdir, str) or workdir.rstrip('/') != '/testbed':
        raise ValueError('official SWE image WORKDIR differs from original /testbed')
    if artifact_binding and image['Id'] != artifact_binding['image_id']:
        raise ValueError('local SWE image differs from source-bound artifact')
    return image, dict(official_reference=reference, image_id=image['Id'],
                       acquisition='source_bound_image_artifact' if artifact_binding else 'exact_official_local_reference',
                       artifact=artifact_binding, **({'setup_acquisition': acquisition} if acquisition else {}))


def collect_public_workdir(image, destination):
    """Copy only original WORKDIR from one owned stopped immutable container."""
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError('SWE public source destination exists')
    destination.mkdir(mode=0o700)
    name = 'pi-swe-source-' + uuid.uuid4().hex
    labels = {'agentsfs.swe_preparation': name}
    identifier = None
    try:
        result = subprocess.run(['docker', 'create', '--name', name, '--label', 'agentsfs.swe_preparation=' + name,
                                 '--network', 'none', '--entrypoint', '/bin/true', image['Id']],
                                text=True, capture_output=True, check=True, timeout=PREPARATION_TIMEOUT)
        identifier = result.stdout.strip()
        if not re.fullmatch(r'[0-9a-f]{64}', identifier):
            identifier = None
            raise ValueError('owned stopped SWE collector container identity differs')
        # Copy the WORKDIR itself with numeric archive ownership, as the generic
        # image stager does. A contents-only copy leaves our private 0700 root.
        from workspace_metadata import root_metadata, check_root
        with tempfile.TemporaryDirectory(prefix='.swe-workdir-stage-', dir=destination.parent) as staging:
            subprocess.run(['docker', 'cp', '-a', identifier + ':/testbed', staging],
                           text=True, capture_output=True, check=True, timeout=PREPARATION_TIMEOUT)
            original = Path(staging) / 'testbed'
            attributes = root_metadata(original)
            destination.rmdir()
            original.rename(destination)
            check_root(destination, attributes)
    finally:
        cleanup = common.cleanup_owned_container(name, labels, container_id=identifier)
        atomic_json(destination.parent / 'source-container-cleanup.json', cleanup)
    from temporary_state import validate_copied_workspace_symlinks
    return validate_copied_workspace_symlinks(destination, '/testbed')


def patch_paths(patch):
    """Old and new paths named by a git diff."""
    return {path for match in re.finditer(r'^diff --git a/(.+?) b/(.+)$', patch or '', re.M) for path in match.groups()}


def canonicalize_public_source(workspace, base_commit, protected_paths=()):
    """Verify source semantics and canonicalize only this newly owned copy.

    The official image build ends with a "SWE-bench" commit on the pinned base.
    It is usually empty; when its pre-install steps edited files (astropy pins
    setuptools in pyproject.toml), that commit is the state official agents
    start from and is kept as the canonical head, provided its only parent is
    the base and it touches no gold or test path. Preserve every public workdir
    file (including ignored caches) and record ignored content hashes.
    Repository hooks, config includes, filters and fsmonitor are never executed.
    """
    workspace = Path(workspace).resolve(strict=True)
    gitdir = workspace / '.git'
    if not re.fullmatch('[0-9a-f]{40}', base_commit or ''):
        raise ValueError('pinned SWE base object must be a full Git object identity')
    if gitdir.is_symlink() or not gitdir.is_dir() or any(path.is_symlink() for path in gitdir.rglob('*')):
        raise ValueError('SWE source requires local Git metadata without external symlinks')
    environment = {key: value for key, value in preparation_environment().items() if not key.startswith('GIT_')}
    environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT='0', GIT_OPTIONAL_LOCKS='0', GIT_NO_REPLACE_OBJECTS='1')
    def git_command(git_dir, work_tree):
        return ['git', '--no-replace-objects', '--git-dir=' + str(git_dir), '--work-tree=' + str(work_tree),
                '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-c', 'core.attributesFile=/dev/null']
    def run_git(git_dir, work_tree, *args, check=True):
        return subprocess.run(git_command(git_dir, work_tree) + list(args), env=environment,
                              capture_output=True, check=check, timeout=PREPARATION_TIMEOUT)
    def local_metadata(git_dir):
        for relative in ('commondir', 'gitdir', 'objects/info/alternates', 'objects/info/http-alternates'):
            path = git_dir / relative
            if path.exists() and path.read_bytes().strip():
                raise ValueError('SWE source Git metadata has external object/worktree dependencies')
        grafts = git_dir / 'info/grafts'
        if grafts.exists() and grafts.read_bytes().strip():
            raise ValueError('SWE source Git graft metadata reinterprets original history')
    def sanitize_config(path, keep):
        # Minimal config plus the data keys matching keep; no command-valued
        # setting (filter, fsmonitor, include, submodule update) survives.
        kept = subprocess.run(['git', 'config', '--file', str(path), '-z', '--get-regexp', keep], env=environment,
                              capture_output=True, timeout=PREPARATION_TIMEOUT).stdout.split(b'\0') if path.is_file() else []
        path.write_text('[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tfilemode = true\n\tlogallrefupdates = false\n')
        for item in filter(None, kept):
            key, _, value = item.partition(b'\n')
            subprocess.run(['git', 'config', '--file', str(path), '--add', os.fsdecode(key), os.fsdecode(value)],
                           env=environment, capture_output=True, check=True, timeout=PREPARATION_TIMEOUT)
    def replacement_refs(git_dir, work_tree):
        # Replacement refs survive config sanitation and can also be packed.
        # Reject both forms so later ordinary worker/scorer Git sees the same graph.
        if run_git(git_dir, work_tree, 'for-each-ref', '--format=%(refname)', 'refs/replace/').stdout.strip():
            raise ValueError('SWE source Git replacement refs reinterpret pinned objects')
    local_metadata(gitdir)
    config = gitdir / 'config'
    config_hash = digest(config) if config.is_file() else None
    # A submodule's url and active flag are what `git submodule status` reads as
    # initialized; astropy's ah_bootstrap runs `git submodule update --init` otherwise.
    sanitize_config(config, r'^submodule\..*\.(url|active)$')
    def probe(*args, check=True):
        return run_git(gitdir, workspace, *args, check=check)
    replacement_refs(gitdir, workspace)
    if probe('cat-file', '-e', base_commit + '^{commit}', check=False).returncode:
        raise ValueError('pinned SWE base object is absent from original image source')
    head = probe('rev-parse', 'HEAD').stdout.decode().strip()
    tree = probe('rev-parse', 'HEAD^{tree}').stdout.decode().strip()
    base_tree = probe('rev-parse', base_commit + '^{tree}').stdout.decode().strip()
    canonical, setup = base_commit, None
    if tree != base_tree:
        parents = probe('rev-list', '--parents', '-n', '1', 'HEAD').stdout.decode().split()
        author = probe('log', '-1', '--format=%an <%ae>%x00%B', 'HEAD').stdout.decode().strip()
        if parents != [head, base_commit] or author != 'SWE-bench <setup@swebench.com>\0SWE-bench':
            raise ValueError('original SWE source tree differs from pinned base and is not the official setup commit')
        # Raw records alternate ":old_mode new_mode old_blob new_blob status" and a path.
        fields = probe('diff-tree', '--no-commit-id', '--no-renames', '-r', '-z', base_commit, head).stdout.split(b'\0')
        content, modes = [], 0
        for record, name in zip(fields[0::2], fields[1::2]):
            old_mode, new_mode, old_blob, new_blob, _ = record.decode().lstrip(':').split(' ')
            if old_blob != new_blob:
                content.append(os.fsdecode(name))
            elif old_mode != new_mode:
                modes += 1
        # chmod -R in the official build can change modes only; content must stay off gold and test paths.
        if set(content) & set(protected_paths):
            raise ValueError('official SWE setup commit touches a gold or test path')
        canonical, setup = head, dict(commit=head, content_changed_paths=sorted(content), mode_only_changes=modes)
    status = probe('status', '--porcelain=v1', '--untracked-files=all').stdout
    clean = not status and all(probe(*args, check=False).returncode == 0 for args in (
        ('diff', '--cached', '--quiet', '--no-ext-diff', '--no-textconv', 'HEAD', '--'),
        ('diff', '--quiet', '--no-ext-diff', '--no-textconv', 'HEAD', '--')))
    if not clean:
        raise ValueError('original SWE index/worktree/untracked state is not clean')
    # Git status/diff honor inherited assume-unchanged and skip-worktree flags.
    # Compare actual bytes and executable/symlink modes with raw pinned blobs,
    # independently of that index and of attributes/filter/eol transformations.
    converted, submodules = [], []
    def verify_tracked(git_dir, work_tree, commit, prefix=''):
        tracked = run_git(git_dir, work_tree, 'ls-tree', '-r', '-z', commit).stdout
        info_attributes = git_dir / 'info/attributes'
        def checkout_conversion(relative, path):
            # The pinned tree's own .gitattributes (astropy: eol=crlf) converts some
            # files on checkout. Accept only Git's built-in conversion of the pinned
            # blob under the sanitized config, which configures no filter drivers.
            if info_attributes.exists() and info_attributes.read_bytes().strip():
                return False
            # cat-file reads worktree attributes only from inside the work tree.
            expected = subprocess.run(git_command(git_dir, work_tree) + ['cat-file', '--filters', commit + ':' + relative],
                                      env=environment, cwd=work_tree, capture_output=True, timeout=PREPARATION_TIMEOUT)
            return expected.returncode == 0 and path.read_bytes() == expected.stdout
        count = 0
        for entry in tracked.split(b'\0'):
            if not entry:continue
            header, raw_name = entry.split(b'\t', 1)
            mode, kind, expected = header.split(b' ')
            relative = os.fsdecode(raw_name)
            path = work_tree / relative
            if (Path(relative).is_absolute() or '..' in Path(relative).parts or
                    any(parent.is_symlink() for parent in path.parents if parent != workspace and workspace in parent.parents)):
                raise ValueError('pinned SWE tracked path has an invalid or symlinked parent')
            try:
                actual = path.lstat()
            except FileNotFoundError as error:
                raise ValueError('pinned SWE tracked file is missing from actual worktree') from error
            if mode == b'160000' and kind == b'commit' and stat.S_ISDIR(actual.st_mode):
                # An initialized submodule (astropy-7671: astropy_helpers) is checked
                # out at its gitlink commit from metadata under this repository's modules/.
                link = path / '.git'
                target = (link.read_bytes() if link.is_file() and not link.is_symlink() else b'').strip()
                module = (path / os.fsdecode(target[len(b'gitdir: '):])).resolve() if target.startswith(b'gitdir: ') else None
                if module is None or not module.is_dir() or (git_dir / 'modules').resolve() not in module.parents:
                    raise ValueError('pinned SWE submodule is not checked out from local Git metadata')
                local_metadata(module)
                sanitize_config(module / 'config', r'^core\.worktree$')
                replacement_refs(module, path)
                if run_git(module, path, 'rev-parse', 'HEAD').stdout.strip() != expected:
                    raise ValueError('pinned SWE submodule HEAD differs from its gitlink')
                submodules.append((module, path, prefix + relative, expected.decode()))
                count += verify_tracked(module, path, expected.decode(), prefix + relative + '/')
                continue
            blob = hashlib.sha1()
            if mode == b'120000' and stat.S_ISLNK(actual.st_mode):
                content = os.fsencode(os.readlink(path))
                blob.update(b'blob ' + str(len(content)).encode() + b'\0' + content)
            elif mode in (b'100644', b'100755') and kind == b'blob' and stat.S_ISREG(actual.st_mode):
                actual_mode = b'100755' if actual.st_mode & 0o111 else b'100644'
                if actual_mode != mode:
                    raise ValueError('pinned SWE tracked executable mode differs from actual worktree')
                blob.update(b'blob ' + str(actual.st_size).encode() + b'\0')
                with path.open('rb') as content:
                    for block in iter(lambda: content.read(1024 * 1024), b''):
                        blob.update(block)
            else:
                raise ValueError('pinned SWE tracked file kind/mode is absent or unsupported')
            if blob.hexdigest().encode() != expected:
                if not (stat.S_ISREG(actual.st_mode) and checkout_conversion(relative, path)):
                    raise ValueError('pinned SWE tracked bytes differ from actual worktree')
                converted.append(prefix + relative)
            count += 1
        return count
    tracked_count = verify_tracked(gitdir, workspace, canonical)
    inventory = []
    for git_dir, work_tree, prefix in [(gitdir, workspace, ''), *((m, p, r + '/') for m, p, r, _ in submodules)]:
        ignored = run_git(git_dir, work_tree, 'ls-files', '--others', '--ignored', '--exclude-standard', '-z').stdout
        for raw in ignored.split(b'\0'):
            if not raw:continue
            relative = os.fsdecode(raw); path = work_tree / relative
            if path.is_symlink():
                inventory.append(dict(path=prefix + relative, symlink=os.readlink(path)))
            elif path.is_file():
                inventory.append(dict(path=prefix + relative, sha256=digest(path), bytes=path.stat().st_size))
            else:
                raise ValueError('unsupported ignored public SWE image payload')
    # Publish a fresh index from raw pinned objects: no inherited sparse,
    # assume-unchanged, skip-worktree, split-index or fsmonitor flags survive.
    for git_dir, work_tree, commit in [(gitdir, workspace, canonical), *((m, p, c) for m, p, _, c in submodules)]:
        with tempfile.TemporaryDirectory(prefix='swe-canonical-index-', dir=git_dir) as directory:
            index = Path(directory) / 'index'
            subprocess.run(git_command(git_dir, work_tree) + ['read-tree', commit],
                           env={**environment, 'GIT_INDEX_FILE': str(index)},
                           capture_output=True, check=True, timeout=PREPARATION_TIMEOUT)
            os.replace(index, git_dir / 'index')
    # Equal raw tree/bytes and a fresh index make HEAD canonicalization metadata only.
    probe('update-ref', '--no-deref', 'HEAD', canonical)
    if probe('rev-parse', 'HEAD').stdout.decode().strip() != canonical or probe('status', '--porcelain=v1', '--untracked-files=all').stdout:
        raise ValueError('owned SWE source canonicalization did not preserve clean pinned base')
    return dict(original_head=head, original_head_equal=head == base_commit, original_tree=tree,
                pinned_base_commit=base_commit, pinned_base_tree=base_tree, canonical_head=canonical,
                official_setup_commit=setup,
                source_tree_verified=True, index_worktree_untracked_clean=True, original_git_config_sha256=config_hash,
                owned_git_config_sanitized=True, ignored_public_image_files=inventory,
                git_replacements_disabled=True, replacement_refs_absent=True, grafts_absent=True,
                raw_tracked_bytes_and_modes_verified=tracked_count, checkout_converted_paths=converted,
                submodules=[dict(path=relative, commit=commit) for _, _, relative, commit in submodules],
                canonical_index_rebuilt_from_pinned_base=True,
                policy='pinned base object, or its official SWE-bench setup commit off no gold/test path, + exact tree '
                       '+ clean index/worktree/untracked; preserve complete public image WORKDIR')


def prepare_swe_task(root, *, suite, task, template, output, image_artifact=None, offline=False,
                     source_cache=None, setup=False, scorer_python=None):
    if Path(output).is_symlink():
        raise FileExistsError('task preparation output must not be a symlink')
    root, output = Path(root).resolve(), Path(output).resolve()
    if output.exists():
        raise FileExistsError('task preparation output exists; retained evidence is never overwritten')
    if suite != SUITE or not isinstance(task, str) or not task or ':' in task:
        raise ValueError('explicit original SWE suite/task identity required')
    identity = suite + ':' + task
    row = selected_task(root, identity)
    spec = copy.deepcopy(template)
    if spec.get('identity') not in (None, identity) or any(spec.get(key) for key in ('workspace', 'task_document', 'task_manifest')):
        raise ValueError('SWE suite/task requires an unbound model template')
    for key in ('public_task_hooks', 'public_task_patterns'):
        spec.pop(key, None)
    profile = validate_execution_profile(spec.get('execution_profile'))
    spec['execution_profile'] = profile
    if spec.get('evaluation', {}).get('spec_sha256'):
        raise ValueError('frozen task specs cannot be prepared again; prepare before freezing a new plan')
    # The common entry performs explicit runtime setup; direct component calls
    # still inspect the retained receipt before trusting a supplied interpreter.
    spec['identity'] = identity
    common.bind_original_grader_runtime(root, spec)
    bound_python = spec['original_grader_runtime']['python']
    if scorer_python is not None and str(scorer_python) != bound_python:
        raise ValueError('SWE preparation interpreter differs from verified original grader runtime receipt')
    # A missing interpreter fails before creating output or touching Docker.
    interpreter, runtime = verified_interpreter(root, bound_python)
    output.mkdir(parents=True, mode=0o700)
    metadata, runtime = prepare_original_metadata(root, identity, output / 'original', profile,
        source_cache=source_cache, scorer_python=interpreter, setup=setup, offline=offline)
    tasks = root / 'benchmark/tasks'
    if str(tasks) not in sys.path:sys.path.insert(0, str(tasks))
    from scoring_contract import require_supported_scoring, validate_public_execution_source, load_runner_contract, resolve_execution_contract
    require_supported_scoring(metadata, allow_swe=True)
    public = validate_public_execution_source(metadata)
    image, image_binding = local_original_image(root, metadata, image_artifact, setup=setup, offline=offline)
    source = output / 'source'
    symlinks = collect_public_workdir(image, source)
    from workspace_metadata import root_metadata
    workspace_metadata = dict(schema_version=1, image_id=image['Id'], workdir='/testbed', **root_metadata(source))
    # Guest preparation runs without pyarrow; the scorer keeps the Parquet check.
    from swe_adapter import private_record
    official = private_record(metadata)
    baseline = canonicalize_public_source(source, row['base_commit'],
        protected_paths=patch_paths(official['patch']) | patch_paths(official['test_patch']))
    metadata.update(image_reference=metadata['official_image_reference'], image_digest=image['Id'], image_local_verified=True,
                    runtime_status='prepared_original_components_native_unqualified', public_source_baseline=baseline)
    metadata['execution_gates'] = [gate for gate in metadata.get('execution_gates', [])
                                   if gate != 'local_immutable_image_and_base_commit_not_validated']
    atomic_json(metadata['task_manifest_path'], metadata)
    # Bind the image/profile only after the dedicated final manifest is saved.
    public = validate_public_execution_source(metadata)
    contract = resolve_execution_contract(public, image, load_runner_contract(suite), profile=profile)
    spec.update(identity=identity, workspace=str(source), task_document=str(Path(metadata['public_dir']) / 'instruction.md'),
                task_manifest=metadata['task_manifest_path'], image=image['Id'], verifier_image=image['Id'], workdir='/testbed',
                verifier_network=profile['network'], execution_contract=contract, workspace_metadata=workspace_metadata,
                task_identity=dict(suite=suite, task_id=task, source_version=metadata['source_version'],
                                   source_artifact_sha256=metadata['source_artifact_sha256']))
    mapped = common.execution_policy(spec, image)
    resources = common.resource_gate(mapped['declared_resources'], output)
    if resources != mapped['resources']:
        raise ValueError('SWE resource planning differs from source-bound explicit profile')
    spec['resources'] = resources
    security_path = output / 'runtime-security-reference.json'
    reference = common.capture_runtime_reference(mapped, image['Id'], security_path)
    spec['runtime_security_reference'] = dict(path=str(security_path), sha256=digest(security_path))
    spec['execution_capabilities'] = common.execution_capability_rows(spec, mapped, reference)
    spec.setdefault('temporary_state_profile', dict(id='workspace-temp-alias-v1', backing_root='.agentsfs-tmp', base_image_id=image['Id']))
    spec.setdefault('task_state_profile', dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state'))
    hook = common.public_contract(identity, hooks_root=root / 'benchmark/harness/vm-scripts/task-hooks.d')
    if hook:
        hook_path = output / 'public-task-contract.json'
        atomic_json(hook_path, hook); hook_path.chmod(0o600)
        spec['environment'] = {**spec.get('environment', {}), **hook['sandbox_env']}
        spec['public_task_hooks'] = dict(artifact=str(hook_path), sha256=digest(hook_path))
        spec['public_task_patterns'] = hook['goal_command_patterns']
    from temporary_state import prepare_spec
    spec = prepare_spec(root, spec, output / 'managed-state', setup=setup)
    receipt = dict(identity=identity, original_task_manifest_sha256=digest(spec['task_manifest']),
                   original_instruction_sha256=digest(spec['task_document']), original_image=image_binding,
                   public_source=baseline, public_symlinks=symlinks, workspace_metadata=spec['workspace_metadata'], swe_runtime=runtime,
                   original_grader_runtime=spec['original_grader_runtime'],
                   execution_contract=contract, resources=resources,
                   runtime_security_reference=spec['runtime_security_reference'],
                   execution_capabilities=spec['execution_capabilities'],
                   temporary_image_receipt=spec['temporary_image_receipt'],
                   formal_qualified=False, qualification='prepared original components only; no model, original scoring or native qualification')
    atomic_json(output / 'spec.json', spec)
    atomic_json(output / 'preparation-receipt.json', receipt)
    return spec
