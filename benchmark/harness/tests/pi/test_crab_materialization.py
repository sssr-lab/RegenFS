"""Real native copy semantics for image-provided temporary aliases; no daemon."""
from __future__ import annotations

import ast
import copy
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "benchmark/harness"))
from methods.crab_task import (image_materialization_metadata, CrabTaskWorker,
                              TEMPORARY_OBSERVER, apply_temporary_mount)

IMAGE = "sha256:" + "a" * 64
PROFILE = dict(id="workspace-temp-alias-v1", backing_root=".agentsfs-tmp", base_image_id="sha256:" + "b" * 64)


def native_materializer():
    """Compile the exact pinned native method, avoiding unrelated Linux imports.

    Only its telemetry sink is inert. mkdir/copytree/copy2 are the actual stdlib
    calls in the unchanged upstream source, executed on fresh owned temp trees.
    """
    path = ROOT / "baseline/crab/crab/runtime/runc.py"
    tree = ast.parse(path.read_text())
    method = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
                  and node.name == "_materialize_rootfs")
    namespace = dict(Path=Path, shutil=shutil,
                     start_operation=lambda *args, **kwargs: SimpleNamespace(finish=lambda **kw: None))
    code = ast.Module(body=[ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0),
                            copy.deepcopy(method)], type_ignores=[])
    exec(compile(ast.fix_missing_locations(code), str(path), "exec"), namespace)
    owner = SimpleNamespace(_telemetry=None, _prepare_launch_attributes=lambda **kwargs: {})
    return lambda destination, metadata: namespace["_materialize_rootfs"](owner, destination, metadata)


class CrabImageMaterialization(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.cache = self.root / "cache"
        self.image = self.cache / IMAGE.removeprefix("sha256:") / "rootfs"
        self.image.mkdir(parents=True)
        for name in ("app", "var", "run", "dev/shm"):
            (self.image / name).mkdir(parents=True, exist_ok=True)
        (self.image / "tmp").symlink_to("app/.agentsfs-tmp/tmp")
        (self.image / "var/tmp").symlink_to("../app/.agentsfs-tmp/var-tmp")
        self.source = self.root / "public"
        for name in ("tmp", "var-tmp"):
            path = self.source / ".agentsfs-tmp" / name
            path.mkdir(parents=True)
            path.chmod(0o1777)
        (self.source / "instruction.txt").write_text("public task\n")
        self.metadata = dict(rootfs_init_dirs=["work", "tmp", "proc", "dev", "dev/shm", "run", "var"],
                             rootfs_copy_paths=[dict(source=str(self.image), destination="/"),
                                                dict(source=str(self.source), destination="/app")],
                             original_native_policy="unchanged")

    def prepare(self, **overrides):
        arguments = dict(image=IMAGE, image_cache_root=self.cache, workdir="/app", temporary_profile=PROFILE)
        arguments.update(overrides)
        return image_materialization_metadata(self.metadata, **arguments)

    def test_image_root_scaffold_preserves_mode_and_top_level_links_without_cache_mutation(self):
        self.image.chmod(0o700)
        (self.image/'usr/bin').mkdir(parents=True)
        (self.image/'usr/bin/tool').write_text('public tool')
        (self.image/'bin').symlink_to('usr/bin')
        (self.image/'broken').symlink_to('absent-target')
        (self.image/'public-file').write_text('public file')
        # The image WORKDIR has its own copy of the project, with a link the
        # workspace also has, and a file the workspace does not have.
        (self.image/'app/image-only').write_text('stale image file')
        (self.image/'app/HomebrewFormula').symlink_to('pkg/brew')
        (self.source/'HomebrewFormula').symlink_to('pkg/brew')
        parent=self.root/'private';parent.mkdir(mode=0o700)
        original=copy.deepcopy(self.metadata)
        entries=[entry for entry in self.image.iterdir() if not entry.is_symlink() and entry.name != 'app']
        for mode in (0o755,0o775):
            reference=dict(schema_version=2,image=IMAGE,image_root_metadata=dict(uid=0,gid=0,mode=mode),
                reference=dict(removed=True),daemon=dict(OSType='linux'))
            scaffold=parent/('root-'+str(mode))
            with self.root_ownership(),patch('os.geteuid',return_value=0),patch('os.getegid',return_value=0):
                metadata,receipt=self.prepare(root_reference=reference,root_scaffold=scaffold)
                target=self.root/('native-'+str(mode));native_materializer()(target,metadata)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode),mode)
            self.assertEqual(stat.S_IMODE(self.image.stat().st_mode),0o700)
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode),0o700)
            self.assertTrue(all(path.is_symlink() for path in scaffold.iterdir()))
            for name in ('bin','broken','tmp'):
                self.assertTrue((target/name).is_symlink())
                self.assertEqual(os.readlink(target/name),os.readlink(self.image/name))
            copies=metadata['rootfs_copy_paths']
            self.assertEqual(copies[0],dict(source=str(scaffold),destination='/'))
            self.assertEqual(copies[1:1+len(entries)],[dict(source=str(entry),destination='/'+entry.name) for entry in entries])
            self.assertEqual(copies[1+len(entries):],original['rootfs_copy_paths'][1:])
            self.assertEqual((target/'public-file').read_text(),'public file')
            # /app is exactly the workspace, as under the other methods' bind mount.
            self.assertFalse((target/'app/image-only').exists())
            self.assertEqual(os.readlink(target/'app/HomebrewFormula'),'pkg/brew')
            self.assertEqual((target/'app/instruction.txt').read_text(),'public task\n')
            self.assertEqual(receipt['image_workdir_replaced_by_workspace'],'/app')
            self.assertEqual(self.metadata,original)
            self.assertEqual(receipt['image_root_metadata'],reference['image_root_metadata'])

    def test_root_scaffold_owner_reference_or_setting_failure_returns_no_plan(self):
        parent=self.root/'private';parent.mkdir(mode=0o700)
        reference=dict(schema_version=2,image=IMAGE,image_root_metadata=dict(uid=0,gid=0,mode=0o755),
            reference=dict(removed=True),daemon=dict(OSType='linux'))
        for field,value in (('image','sha256:'+'f'*64),('image_root_metadata',dict(uid=1001,gid=0,mode=0o755)),('reference',dict(removed=False))):
            invalid=dict(reference,**{field:value});scaffold=parent/field
            with self.root_ownership(),patch('os.geteuid',return_value=0),patch('os.getegid',return_value=0):
                with self.assertRaises(ValueError):self.prepare(root_reference=invalid,root_scaffold=scaffold)
            self.assertFalse(scaffold.exists())
        with self.root_ownership(),patch('os.geteuid',return_value=1001),patch('os.getegid',return_value=0):
            with self.assertRaises(ValueError):self.prepare(root_reference=reference,root_scaffold=parent/'wrong-daemon')
        self.assertFalse((parent/'wrong-daemon').exists())
        with self.root_ownership(),patch('os.geteuid',return_value=0),patch('os.getegid',return_value=0),patch.object(Path,'chmod',side_effect=PermissionError('fixture denied')):
            with self.assertRaises(PermissionError):self.prepare(root_reference=reference,root_scaffold=parent/'setting-failed')
        self.assertEqual(stat.S_IMODE(parent.stat().st_mode),0o700)

    def test_original_materializer_reproduces_collision_then_preserves_image_links_after_filter(self):
        materialize = native_materializer()
        original = copy.deepcopy(self.metadata)
        with self.assertRaises(shutil.Error) as raised:
            materialize(self.root / "before", self.metadata)
        self.assertIn("File exists", str(raised.exception))
        filtered, receipt = self.prepare()
        materialize(self.root / "after", filtered)
        self.assertEqual(self.metadata, original)
        self.assertEqual(filtered["rootfs_copy_paths"], original["rootfs_copy_paths"])
        self.assertEqual(filtered["original_native_policy"], "unchanged")
        self.assertEqual(filtered["rootfs_init_dirs"], [name for name in original["rootfs_init_dirs"] if name != "tmp"])
        self.assertEqual(receipt["skipped_image_alias_init_dirs"], [
            dict(path="/tmp", literal_target="app/.agentsfs-tmp/tmp", target="/app/.agentsfs-tmp/tmp")])
        for alias, target in (("tmp", "app/.agentsfs-tmp/tmp"), ("var/tmp", "../app/.agentsfs-tmp/var-tmp")):
            self.assertEqual(os.readlink(self.root / "after" / alias), target)
            self.assertTrue((self.root / "after" / alias).is_dir())
        self.assertEqual((self.root / "after/app/instruction.txt").read_text(), "public task\n")
        self.assertEqual((self.root / "after/app/.agentsfs-tmp/tmp").stat().st_mode & 0o7777, 0o1777)

    def test_home_alias_uses_original_native_copy_and_session_stays_outside_home(self):
        (self.image / 'root').symlink_to('app/.agentsfs-state/home')
        self.metadata['rootfs_init_dirs'].append('root')
        home = self.source / '.agentsfs-state/home'; home.mkdir(parents=True); home.chmod(0o700)
        (home / '.cache').mkdir(); (home / '.cache/public').write_text('cached tool')
        state = dict(roots=[dict(path='/root', relative='.agentsfs-state/home')])
        filtered, receipt = self.prepare(task_state=state)
        native_materializer()(self.root / 'after', filtered)
        self.assertEqual((self.root / 'after/root/.cache/public').read_text(), 'cached tool')
        self.assertEqual(receipt['skipped_image_alias_init_dirs'][-1]['path'], '/root')
        worker = object.__new__(CrabTaskWorker); worker.rootfs = self.root / 'after'
        self.assertEqual(worker.session_path({'path': '/pi-session/state.jsonl'}), self.root / 'after/pi-session/state.jsonl')
        with self.assertRaises(RuntimeError):
            worker.session_path({'path': '/root/agentsfs-pi-session/state.jsonl'})

    def test_normal_directories_and_missing_init_directories_are_unchanged_without_profile(self):
        (self.image / "tmp").unlink()
        (self.image / "tmp").mkdir()
        (self.image / "var/tmp").unlink()
        (self.image / "var/tmp").mkdir()
        filtered, receipt = self.prepare(temporary_profile=None)
        self.assertEqual(filtered, self.metadata)
        self.assertEqual(receipt["skipped_image_alias_init_dirs"], [])
        native_materializer()(self.root / "normal", filtered)
        self.assertTrue((self.root / "normal/proc").is_dir())

    def test_absolute_image_alias_keeps_exact_literal_target(self):
        (self.image / "tmp").unlink()
        (self.image / "tmp").symlink_to("/app/.agentsfs-tmp/tmp")
        _, receipt = self.prepare()
        self.assertEqual(receipt["skipped_image_alias_init_dirs"][0]["literal_target"], "/app/.agentsfs-tmp/tmp")

    def test_unregistered_or_wrong_alias_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "declared temporary alias"):
            self.prepare(temporary_profile=None)
        for target in ("../../outside", "/etc", "app/.agentsfs-tmp/var-tmp"):
            with self.subTest(target=target):
                (self.image / "tmp").unlink()
                (self.image / "tmp").symlink_to(target)
                with self.assertRaisesRegex(ValueError, "declared temporary alias"):
                    self.prepare()

    def test_unsafe_init_paths_fail_before_native_materialization(self):
        for relative in ("../outside", "/tmp", "tmp/../app", "var//tmp", "", "."):
            with self.subTest(relative=relative):
                self.metadata["rootfs_init_dirs"] = [relative]
                with self.assertRaisesRegex(ValueError, "normalized relative"):
                    self.prepare()
        self.metadata["rootfs_init_dirs"] = ["tmp/child"]
        with self.assertRaisesRegex(ValueError, "confined real directory"):
            self.prepare()

    def test_wrong_cache_image_and_symlinked_workdir_or_backing_are_rejected(self):
        self.metadata["rootfs_copy_paths"][0]["source"] = str(self.source)
        with self.assertRaisesRegex(ValueError, "immutable image cache"):
            self.prepare()
        self.metadata["rootfs_copy_paths"][0]["source"] = str(self.image)
        for relative in ("app/.agentsfs-tmp", "app"):
            with self.subTest(relative=relative):
                path = self.image / relative
                if path.exists():
                    path.rmdir()
                path.symlink_to(self.source, target_is_directory=True)
                with self.assertRaisesRegex(ValueError, "confined real directory"):
                    self.prepare()
                path.unlink()
        with self.assertRaisesRegex(ValueError, "immutable image identity"):
            self.prepare(image="mutable:tag")

    def live_worker(self):
        filtered, _ = self.prepare()
        native_materializer()(self.root / "live", filtered)
        worker = object.__new__(CrabTaskWorker)
        worker.rootfs, worker.workdir = self.root / "host-rootfs", "/app"
        worker.rootfs.mkdir()
        worker.workspace = worker.rootfs / "app"
        worker.temporary_profile = PROFILE
        worker.events = SimpleNamespace(emit=lambda *args, **kwargs: None)
        namespace = {"__name__": "observer_contract_test"}
        exec(compile(TEMPORARY_OBSERVER, "<native-temporary-observer>", "exec"), namespace)
        mountinfo = self.root / "live/proc/self/mountinfo"
        mountinfo.parent.mkdir(parents=True)
        mountinfo.write_text("10 1 0:10 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n"
                            "11 1 0:11 / /dev/shm rw,nosuid,nodev,noexec - tmpfs shm rw\n")
        def run(*, argv, cwd, timeout, capture_output, check):
            self.assertEqual(argv[:3], ["python3", "-c", TEMPORARY_OBSERVER])
            self.assertEqual((cwd, timeout, capture_output, check), ("/app", 10, True, True))
            proof = namespace["observe"](json.loads(argv[3]), root=self.root / "live")
            return SimpleNamespace(stdout=json.dumps(proof))
        worker.bridge = SimpleNamespace(sandbox=SimpleNamespace(commands=SimpleNamespace(run=run)))
        return worker

    def root_ownership(self):
        real_stat = Path.stat
        def root_owned(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            # Local developer ownership differs from the production root-owned
            # seed. Only UID/GID are normalized; real type/mode/link IO is used.
            fields = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
            return SimpleNamespace(**dict(fields, st_uid=0, st_gid=0))
        return patch.multiple(Path, stat=root_owned,
            lstat=lambda path: root_owned(path, follow_symlinks=False))

    def test_live_validation_uses_namespace_not_nonempty_hidden_image_run(self):
        worker = self.live_worker()
        (worker.rootfs / "run/lock").mkdir(parents=True)
        with self.root_ownership():
            proof = worker.validate_temporary()
            self.assertEqual(proof["aliases"][0]["literal_target"], "app/.agentsfs-tmp/tmp")
        self.assertTrue((worker.rootfs / "run/lock").is_dir())
        self.assertEqual(proof["mounts"]["/run"]["filesystem"], "tmpfs")

    def test_empty_host_rootfs_cannot_hide_live_run_or_shm_payload(self):
        worker = self.live_worker()
        for name in ("run", "dev/shm"):
            path = self.root / "live" / name / "payload"
            path.write_text("must not be ignored")
            with self.subTest(name=name), self.root_ownership():
                with self.assertRaisesRegex(RuntimeError, "uncheckpointed temporary payload"):
                    worker.validate_temporary()
            path.unlink()

    def test_live_observer_records_only_empty_root_mount_bookkeeping(self):
        worker = self.live_worker()
        mount = self.root/'live/run/mount'; mount.mkdir(mode=0o755); mount.chmod(0o755)
        original_lstat = Path.lstat
        def root_mount_metadata(path):
            info = original_lstat(path)
            if path == mount:
                return SimpleNamespace(**{**{key: getattr(info, key) for key in dir(info) if key.startswith('st_')},
                    # Match Linux tmpfs link-count semantics on a macOS fixture.
                    'st_uid': 0, 'st_gid': 0, 'st_nlink': 2 if not stat.S_ISLNK(info.st_mode) else info.st_nlink})
            return info
        with self.root_ownership(), patch.object(Path, 'lstat', root_mount_metadata):
            proof = worker.validate_temporary()
            ignored = proof['ignored_empty_runtime_bookkeeping']
            self.assertEqual(len(ignored), 1)
            self.assertEqual(ignored[0]['path'], '/run/mount')
            self.assertEqual((ignored[0]['uid'], ignored[0]['gid'], ignored[0]['mode']), (0, 0, 0o755))
            self.assertTrue(mount.is_dir())
            (mount/'utab').write_text('not disposable')
            with self.assertRaisesRegex(RuntimeError, 'uncheckpointed temporary payload.*utab'):
                worker.validate_temporary()
            (mount/'utab').unlink()
            mount.rmdir(); mount.symlink_to(self.root/'live/run', target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, 'uncheckpointed temporary payload.*symlink'):
                worker.validate_temporary()

    def test_live_backing_symlink_and_missing_tmpfs_are_rejected(self):
        worker = self.live_worker()
        with self.root_ownership():
            backing = self.root / "live/app/.agentsfs-tmp"
            shutil.move(str(backing), str(backing.parent / "moved"))
            backing.symlink_to("moved", target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, "confined real directory"):
                worker.validate_temporary()
            backing.unlink()
            shutil.move(str(backing.parent / "moved"), str(backing))
            (self.root / "live/proc/self/mountinfo").write_text("")
            with self.assertRaisesRegex(RuntimeError, "actual tmpfs"):
                worker.validate_temporary()

    def test_declared_profile_adds_only_run_tmpfs_and_nonprofile_is_unchanged(self):
        config = dict(mounts=[dict(destination="/dev/shm", type="tmpfs", source="shm", options=["mode=1777"])])
        original = copy.deepcopy(config)
        apply_temporary_mount(config, None)
        self.assertEqual(config, original)
        apply_temporary_mount(config, PROFILE)
        self.assertEqual(config["mounts"][:-1], original["mounts"])
        self.assertEqual(config["mounts"][-1], dict(destination="/run", type="tmpfs", source="tmpfs",
                                                   options=["nosuid", "nodev", "noexec", "mode=755"]))
        self.assertFalse(any(item["destination"] in ("/tmp", "/var/tmp") for item in config["mounts"]))
        with self.assertRaisesRegex(ValueError, "existing override"):
            apply_temporary_mount(config, PROFILE)
        worker = object.__new__(CrabTaskWorker)
        worker.temporary_profile = None
        self.assertIsNone(worker.validate_temporary())


if __name__ == "__main__":
    unittest.main()
