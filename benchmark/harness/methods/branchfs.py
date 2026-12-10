"""Patched BranchFS built from its submodule with the repair series applied."""
from __future__ import annotations

import fcntl
import fnmatch
from functools import partial
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

from .external_fs import ExternalFS, kernel_identity
from .mount_references import mount_holders
from workspace_metadata import apply_root_metadata, root_metadata

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts'))
try:
    from patch_series import prepare_source, series_paths
finally:
    sys.path.pop(0)


SYSTEM = 'branchfs'
BASE_COMMIT = 'a4b6592d31aacb4d2f94d0c80f43d47d38063fa9'


def _metadata_adapter(original):
    class MetadataAdapter(original):
        # Since 0012 a busy mount is refused with EBUSY and stays mounted and served.
        unmount_busy_bound_s = 120
        unmount_retry_interval_s = 1.0
        unmount_record = None

        def _run(self, argv):
            # The adapter's own close() unmounts through _run; only that call is retried.
            if len(argv) < 2 or argv[1] != 'unmount':
                return super()._run(argv)
            record = self.unmount_record or (lambda name, **data: None)
            started, attempt = time.monotonic(), 0
            while True:
                attempt += 1
                try:
                    result = super()._run(argv)
                except subprocess.CalledProcessError as error:
                    if '(os error 16)' not in (error.stderr or ''):
                        raise
                    elapsed = time.monotonic() - started
                    final = elapsed + self.unmount_retry_interval_s > self.unmount_busy_bound_s
                    holders = mount_holders(self.workspace) if attempt == 1 or final else None
                    record('branchfs-unmount-busy', attempt=attempt, elapsed_s=round(elapsed, 3),
                           **({} if holders is None else dict(holders=holders)))
                    if final:
                        names = ', '.join('%s(%d)' % (row['comm'], row['pid']) for row in holders) or 'none found'
                        raise RuntimeError('BranchFS mount stayed busy after %d unmount attempts in %.0f s; holders: %s'
                                           % (attempt, elapsed, names)) from error
                    time.sleep(self.unmount_retry_interval_s)
                    continue
                if attempt > 1:
                    record('branchfs-unmount-completed', attempts=attempt,
                           elapsed_s=round(time.monotonic() - started, 3))
                return result

        def _child(self, parent):
            wanted = self._pending_workspace_root_metadata
            child = super()._child(parent)
            if child == parent or self._current() != child:
                raise RuntimeError('BranchFS selected child differs before root metadata')
            apply_root_metadata(self.workspace, wanted)
            if self._current() != child:
                raise RuntimeError('BranchFS selected child changed during root metadata')
            return child
    return MetadataAdapter


def task_oracle(oracle):
    """Bind the existing native root namespace exclusions to the task view."""
    return partial(oracle, excludes=BranchFS.oracle_excludes)


def _publish(path, configuration):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, prefix=path.name+'-', delete=False) as stream:
        json.dump(configuration, stream, indent=2)
        stream.write('\n')
    os.replace(stream.name, path)


def inspect_setup(root):
    """Read the successful current paths; never build or inspect binary identity."""
    cache = Path(root).resolve()/'benchmark/.cache/pi-native/branchfs'
    path = cache/'current.json'
    try:
        if path.is_symlink():
            raise ValueError('current configuration is indirect')
        result = json.loads(path.read_text())
        if not isinstance(result, dict) or result.get('ready') is not True:
            raise ValueError('setup did not finish')
        build, source = Path(result['build_dir']), Path(result['source'])
        binary = build/'release/branchfs'
        if (source != Path(root).resolve()/'baseline/branchfs' or build != source/'target' or
                result.get('branchfs_bin') != str(binary) or
                not isinstance(result.get('patched'), list) or not result['patched']):
            raise ValueError('invalid setup paths')
        if not (source/'Cargo.toml').is_file() or not binary.is_file() or not os.access(binary,os.X_OK):
            raise ValueError('prepared source or executable unavailable')
        return result
    except (OSError,ValueError,KeyError,TypeError) as error:
        return dict(ready=False,reason='BranchFS requires successful setup: '+str(error))


def setup(root, offline=False):
    if platform.system() != 'Linux':
        raise RuntimeError('BranchFS native setup requires Linux FUSE; no fallback')
    root = Path(root).resolve()
    cache = root/'benchmark/.cache/pi-native/branchfs'
    cache.mkdir(parents=True,exist_ok=True)
    with (cache/'.setup.lock').open('a') as lease:
        fcntl.flock(lease,fcntl.LOCK_EX)
        # The patched submodule is built in place; Cargo's ignored target/ holds the output.
        source = root/'baseline/branchfs'
        build = source/'target'
        result = dict(ready=False,source=str(source),build_dir=str(build),
                      branchfs_bin=str(build/'release/branchfs'),patched=[],source_policy='patched')
        # A failed rebuild leaves the selection not-ready; it never falls back to an earlier build.
        current = cache/'current.json'
        _publish(current,result)
        patches = root/'patches/branchfs'
        result['source_tree'] = prepare_source(source,BASE_COMMIT,patches)
        result['patched'] = [path.name for path in series_paths(patches)]
        cargo = shutil.which('cargo')
        if not cargo:
            raise RuntimeError('BranchFS setup requires an existing Cargo toolchain; no global install')
        argv = [cargo,'build','--release','--locked','--manifest-path',str(source/'Cargo.toml')]
        if offline:
            argv.append('--offline')
        build.mkdir(exist_ok=True)
        with (build/'agentsfs-build.log').open('ab') as output:
            subprocess.run(argv,env=dict(os.environ,CARGO_HOME=str(cache/'cargo-home')),
                           check=True,stdout=output,stderr=subprocess.STDOUT)
        binary = Path(result['branchfs_bin'])
        if not binary.is_file() or not os.access(binary,os.X_OK):
            raise RuntimeError('BranchFS build did not produce an executable')
        result['ready'] = True
        _publish(current,result)
        return result


class BranchFS(ExternalFS):
    system = 'branchfs'
    scope = 'repaired BranchFS filesystem; online daemon lifetime; public Pi session paired externally'
    native_label = 'repaired BranchFS'
    oracle_excludes = ('@*', '.branchfs_ctl')
    # The adapter's bound on each command and daemon request (prepare), saves included.
    native_command_timeout_s = 600
    boundary_save_bound_s = native_command_timeout_s + 30

    def submission_root_excludes(self):
        """Literal native entries at this mounted root, never recursive patterns."""
        return sorted(path.name for path in self.workspace.iterdir()
                      if path.name.startswith('@') or path.name == '.branchfs_ctl')

    @property
    def receipt(self):
        return self.setup_receipt

    def inspect_native_setup(self):
        return inspect_setup(self.root)

    def prepare(self, source_tree):
        conflicts = sorted(path.name for path in Path(source_tree).iterdir()
                           if any(fnmatch.fnmatchcase(path.name, pattern) for pattern in self.oracle_excludes))
        if conflicts:
            raise RuntimeError('BranchFS input conflicts with reserved root namespace: ' + ', '.join(conflicts))
        receipt = self.inspect_native_setup()
        if not receipt['ready']:
            raise RuntimeError('BranchFS setup required before trial')
        if self.setup_receipt and self.setup_receipt.get('branchfs_bin') != receipt['branchfs_bin']:
            raise RuntimeError('selected BranchFS executable path differs from current setup')
        self.setup_receipt = receipt
        path = self.root / 'baseline/harness/adapters_branch_context.py'
        spec = importlib.util.spec_from_file_location('pi_original_branch_adapter', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        # Seed, store and mount live in the trial output on the row's work disk,
        # beside the other methods' native stores. Upstream canonicalizes the
        # store before forming <store>/daemon.sock, so a root whose socket
        # would not fit sockaddr_un fails here rather than moving elsewhere.
        native = Path(tempfile.mkdtemp(prefix='pi-branch-', dir=self.output)).resolve()
        if len(os.fsencode(native / 'store' / 'daemon.sock')) > 107:
            raise RuntimeError('BranchFS daemon socket path exceeds sockaddr_un: ' + str(native))
        # Staging, daemon start and mount are preparation; their time grows with the
        # workspace (W4b's two built projects exceeded the adapter's 120 s command
        # and 30 s readiness defaults), so both bounds are generous here.
        config = {'branchfs_bin': receipt['branchfs_bin'], 'allow_other': True,
                  'startup_timeout_s': 600, 'timeout_s': self.native_command_timeout_s}
        resources = getattr(self.events, 'resources', None)
        cgroup = resources.owned_domain('native_daemon') if resources else None
        if cgroup:
            config['controller_cgroup_path'] = cgroup  # The adapter's own exec-in-cgroup launch.
        self.adapter = _metadata_adapter(module.BranchFS)(config, native)
        self.adapter.unmount_record = self.emit
        from events import atomic_json
        atomic_json(self.output / 'native-root.json', dict(root=str(native), retained=True, source_setup=receipt))
        try:
            self.workspace = self.adapter.prepare(Path(source_tree))
            from events import atomic_json
            atomic_json(self.output / 'native-root.json', dict(root=str(native), retained=True, source_setup=receipt,
                       root_device=native.stat().st_dev, oracle_excludes=list(self.oracle_excludes)))
            from collection import ResourceCollector
            execution = getattr(self, 'measurement_execution', None)
            options = ({'enabled': execution['collection_enabled'],
                        'interval_seconds': execution['resource_sampling_interval_s']} if execution else {})
            self.resources = ResourceCollector(self.adapter._process.pid, callback=lambda sample:
                self.events.emit('resource-sample', process_role=self.native_label + ' daemon', sample=sample)
                if self.events else None, **options).start()
            self.start_proxy()
            self.emit('external-native-ready', native_root=str(native), setup=receipt, kernel_identity=kernel_identity(), scope=self.scope)
            return self.workspace
        except Exception as error:
            try:
                self.close()
            except Exception as cleanup:
                raise RuntimeError(str(error) + '; BranchFS preparation cleanup also failed: ' + str(cleanup)) from error
            raise

    def _save(self, identifier):
        self.adapter._pending_workspace_root_metadata = root_metadata(self.workspace)
        try:
            return self.adapter.save(identifier)
        finally:
            self.adapter._pending_workspace_root_metadata = None

    def _restore(self, identifier):
        self.adapter._pending_workspace_root_metadata = self.points[identifier]['workspace_root_metadata']
        try:
            return self.adapter.restore(identifier)
        finally:
            self.adapter._pending_workspace_root_metadata = None

    def inspect(self):
        native = self.adapter.inspect()
        native.pop('process', None)  # Public collector binds PID starttime; legacy sample does not.
        return dict(system=self.system, scope=self.scope, setup=self.setup_receipt, native=native, kernel_identity=kernel_identity(),
                    daemon_resources=self.resources.summary() if hasattr(self, 'resources') else None,
                    checkpoints=self.points, fenced=self.fenced, history_policy='saved parents never written; create children only; no commit/abort',
                    native_qualified=False)

    def storage_layout(self):
        return dict(logical_roots=[self.workspace],task_roots=[self.workspace],allocated_roots=self.adapter.storage_paths,
            logical_root_excludes=self.oracle_excludes,isolated_domain=True,current_view_allocation_real=False,
            comparison_kind='retained-vs-current-view-reference',
            current_view_allocation_basis='BranchFS FUSE st_blocks synthesized from file length; reference only',
            purpose_groups={'task_state.project':dict(current=[self.workspace]),
                'native_checkpoint_payload.filesystem':dict(retained=self.adapter.storage_paths,
                    scope='seed/branch native backing union, including inseparable directory metadata'),
                'native_metadata.current':dict(current=[self.adapter.storage_paths[-1]/'base_path'],
                    retained=[self.adapter.storage_paths[-1]/'base_path']),
                'native_metadata.history':dict(retained=[path for root in self.adapter.storage_paths for path in root.glob('branches/*/tombstones')],
                    retained_status='not_yet_created')},
            scope='native seed and store union; current mounted branch excludes only virtual history/control aliases',
            shared_dependencies='immutable image/Pi/build artifacts excluded consistently')

    def storage_inventory(self):
        # Final analysis only: inspect enumerates real branch ancestry/backing.
        if getattr(self, 'measurement_execution', None) or getattr(self, 'bounded_inspection', False):
            # Byte accounting belongs to the shared boundary sampler, not inspect().
            entries = self.adapter._request({'cmd': 'list'})['data']
        else:
            entries = self.adapter.inspect().get('branches', [])
        branches = {row['name']:row for row in entries}
        result = []
        for identifier,point in self.points.items():
            receipt = point['native']
            branch = self.adapter.snapshots.get(identifier)
            root = self.adapter.store/'branches'/str(branch)
            result.append(dict(checkpoint_id=identifier,parent_id=branches.get(branch,{}).get('parent'),
                completion_status='completed',retention_state='retained' if branch in branches and root.is_dir() else 'unavailable',
                backing_references=[str(root)],native_receipt=receipt,
                native_branch=branches.get(branch),
                size_semantics='branch backing components only; inherited/shared references are not additive snapshot sizes'))
        return result

    def close(self):
        errors = []
        def resources():
            if hasattr(self, 'resources'):
                from events import atomic_json
                atomic_json(self.output / 'branchfs-resources.json', self.resources.stop())
        for action in (self.close_proxy, lambda: self.adapter.close() if hasattr(self, 'adapter') else None, resources,
                       self.seal_records):
            try:
                action()
            except Exception as error:
                errors.append(str(error))
        if errors:
            raise RuntimeError('BranchFS cleanup failed: ' + '; '.join(errors))
