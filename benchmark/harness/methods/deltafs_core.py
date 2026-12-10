"""First-party DeltaFS CLI; no kernel or source changes."""
from __future__ import annotations
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess

from .external_fs import ExternalFS

LABEL = 'DeltaFS-core'


def setup(root, offline=False):
    if platform.system() != 'Linux':
        raise RuntimeError('DeltaFS-core requires actual Linux OverlayFS ioctls; no fallback')
    root = Path(root).resolve()
    from runtime_setup import verify_sources
    verify_sources(root)
    core = root / 'baseline/deltafs/deltafs_core.py'
    if core.is_symlink() or not core.is_file() or not os.access(core, os.R_OK):
        raise RuntimeError('DeltaFS-core CLI unavailable: ' + str(core))
    for tool in ('python3', 'mount', 'umount', 'cp'):
        if not shutil.which(tool):
            raise RuntimeError('DeltaFS-core requires existing executable: ' + tool)
    return dict(ready=True, label=LABEL, core=str(core), source_policy='first-party existing CLI unchanged',
                scope='online filesystem layers only; no process/open-FD/crash recovery',
                global_install=False, native_qualified=False, offline=bool(offline))


def inspect_setup(root):
    # No install/build exists: read-only fixed-source/tool prerequisites only.
    return setup(root, offline=True)


class DeltaFSCore(ExternalFS):
    system = 'deltafs-core'
    scope = LABEL + '; online filesystem plus externally paired public Pi session'
    oracle_excludes = ()

    def prepare(self, source_tree):
        receipt = inspect_setup(self.root)
        self.setup_receipt = receipt
        self.native_root = self.output / 'native'
        self.workspace = self.native_root / 'mnt'
        try:
            self._cli('init', '--source', str(Path(source_tree).resolve()))
            self.start_proxy()
            self.emit('external-native-ready', setup=receipt, scope=self.scope)
            return self.workspace
        except Exception as error:
            try:
                self.close()
            except Exception as cleanup:
                raise RuntimeError(str(error) + '; DeltaFS preparation cleanup also failed: ' + str(cleanup)) from error
            raise

    def _cli(self, *args):
        if args == ('inspect',) and (getattr(self, 'measurement_execution', None) or getattr(self, 'bounded_inspection', False)):
            args = ('inspect', '--metadata-only')
        core = Path(self.setup_receipt['core'])
        if core.is_symlink() or not core.is_file() or not os.access(core, os.R_OK):
            raise RuntimeError('DeltaFS-core CLI unavailable: ' + str(core))
        # inspect prints every checkpoint's whole lower chain (2.4 MB at depth
        # 200): its record keeps the size and digest.
        return json.loads(self.command(['python3', self.setup_receipt['core'], '--root', str(self.native_root), *args],
                                       record_stdout=args[0] != 'inspect'))

    @staticmethod
    def _published(output, keys):
        """Take from a save or restore output the published state it reports
        as inspect shows it. No inspect process follows: that process
        (48-61 ms a save on W4c depth, mostly interpreter start) was the
        harness's, inside the method's save service time. A missing key is
        not None."""
        missing = object()
        return [output.pop(key, missing) for key in keys]

    def _save(self, identifier):
        result = self._cli('save', identifier)
        record, view, pending = self._published(result, ('record', 'view', 'pending'))
        if (pending is not None or not isinstance(record, dict) or not isinstance(view, dict) or
                record.get('id') != identifier or result.get('checkpoint') != identifier or
                record.get('generation') != result.get('kernel_generation') or
                view.get('generation') != record.get('generation') or view.get('root_metadata') != record.get('root_metadata') or
                not isinstance(view.get('lowers'), list) or view['lowers'][:1] != [record.get('upper')]):
            raise RuntimeError('DeltaFS-core save lacks committed generation/layers or remains fenced')
        return dict(result=result, generation=view, pending=pending)

    def _restore(self, identifier):
        # elapsed_ns: the restore command's wall time, its process from start
        # to exit, as RegenFS's duration_ns times its managed restore command.
        # The harness then writes the command record and the timeline: that
        # is not the method's. The CLI's own operation_ns leaves out the
        # interpreter start and the state lock.
        result = self._cli('restore', identifier)
        elapsed = self.last_command['exited_monotonic_ns'] - self.last_command['started_monotonic_ns']
        upper, lowers, pending = self._published(result, ('upper', 'lowers', 'pending'))
        if pending is not None:
            raise RuntimeError('DeltaFS-core restore remains fenced')
        if not isinstance(upper, str) or not isinstance(lowers, list) or result.get('checkpoint') != identifier:
            raise RuntimeError('DeltaFS-core restore lacks its published layers')
        return dict(result=result, elapsed_ns=elapsed, upper=upper, lowers=lowers, pending=pending)

    def inspect(self):
        return dict(system=self.system, label=LABEL, scope=self.scope, setup=self.setup_receipt,
                    native=self._cli('inspect'), checkpoints=self.points, fenced=self.fenced,
                    no_gc=True, exclusive_extent_bytes=None, native_qualified=False)

    def storage_layout(self):
        # The CLI's metadata: current state and the checkpoint log it publishes.
        metadata = [self.native_root/'state.json', self.native_root/'checkpoints.jsonl']
        return dict(logical_roots=[self.workspace],task_roots=[self.workspace],
            allocated_roots=[self.native_root/'lower',self.native_root/'layers',*metadata],
            isolated_domain=True,comparison_kind='retained-vs-current-view-reference',
            purpose_groups={'task_state.project':dict(current=[self.workspace]),
                'native_checkpoint_payload.filesystem':dict(retained=[self.native_root/'lower',self.native_root/'layers']),
                'native_metadata.current':dict(current=list(metadata),retained=list(metadata)),
                'native_metadata.history':dict(retained_status='not_applicable')},
            scope='effective merged OverlayFS view; owned lower/layers/state union, including abandoned retained writable layers',
            shared_dependencies='immutable task image/Pi/build excluded consistently')

    def storage_inventory(self):
        inspected = self._cli('inspect')
        return [dict(checkpoint_id=identifier,generation=point.get('generation'),parent_id=None,
            completion_status='completed',
            retention_state='retained',backing_references=point.get('lowers',[]),native_receipt=point,
            size_semantics='native referenced lower chain; shared layers deduplicate within each observation, never sum across checkpoints')
            for identifier,point in inspected.get('checkpoints',{}).items()]

    def close(self):
        errors = []
        for action in (self.close_proxy, lambda: self._cli('unmount') if hasattr(self, 'workspace') and os.path.ismount(self.workspace) else None,
                       self.seal_records):
            try:
                action()
            except Exception as error:
                errors.append(str(error))
        if errors:
            raise RuntimeError('DeltaFS-core cleanup failed: ' + '; '.join(errors))
