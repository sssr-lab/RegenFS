#!/usr/bin/env python3
import importlib.util
import json
import os
import io
import stat
from types import SimpleNamespace
from contextlib import redirect_stdout
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "agentfs-managed.py"
SPEC = importlib.util.spec_from_file_location("agentfs_managed", SCRIPT)
agentfs_managed = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(agentfs_managed)
CONTROLLER = Path(__file__).resolve().parents[2] / "benchmark/harness/vm-scripts/agentfs-sidecar-controller.py"


class FakeSidecar:
    """The two controller calls of a dynamic restore, recorded in order."""

    def __init__(self, events, *, routes=(), begin=None, recover=None):
        self.events, self.routes = events, list(routes)
        self.begin, self.recover = begin, recover

    def begin_restore(self, generation):
        self.events.append(("restore-begin", generation))
        if self.begin:
            self.begin()
        return {"committed_routes": self.routes}

    def recover_mount(self, mount, generation=None):
        self.events.append(("recover", mount, generation))
        if self.recover:
            self.recover()
        return {"recovered": True}


class AgentFSManagedTests(unittest.TestCase):
    def test_workspace_setup_normalizes_persistent_observe_and_dynamic_modes(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "setup-workspace.sh"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            mount = fake_bin / "mount"
            mount.write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$MOUNT_LOG\"\n",
                encoding="utf-8",
            )
            mount.chmod(0o755)
            umount = fake_bin / "umount"
            umount.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            umount.chmod(0o755)

            for mode in ("persistent", "observe", "dynamic"):
                with self.subTest(mode=mode):
                    base = root / mode / "base"
                    mnt = root / mode / "mnt"
                    mount_log = root / mode / "mount.log"
                    mount_log.parent.mkdir(parents=True)
                    env = os.environ.copy()
                    env.update({
                        "AGENTFS_BASE": str(base),
                        "AGENTFS_MNT": str(mnt),
                        "AGENTFS_DYNAMIC_POLICY_MODE": mode,
                        "AGENTFS_ENABLE_SIDECAR": "0",
                        "MOUNT_LOG": str(mount_log),
                        "PATH": f"{fake_bin}:{env['PATH']}",
                    })
                    env.pop("AGENTFS_CLASSIFY", None)
                    result = subprocess.run(
                        ["bash", str(script)], env=env, text=True,
                        capture_output=True, check=False,
                    )

                    self.assertEqual(result.returncode, 0, result.stderr)
                    options = mount_log.read_text(encoding="utf-8")
                    self.assertEqual("sidecar=" in options, mode != "persistent")
                    self.assertIn(
                        f"Dynamic sidecar policy mode: {mode}", result.stdout
                    )

    def test_workspace_setup_rejects_unknown_dynamic_policy_mode(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "setup-workspace.sh"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = os.environ.copy()
            env.update({
                "AGENTFS_BASE": str(root / "base"),
                "AGENTFS_MNT": str(root / "mnt"),
                "AGENTFS_DYNAMIC_POLICY_MODE": "maybe",
            })
            result = subprocess.run(
                ["bash", str(script)], env=env, text=True,
                capture_output=True, check=False,
            )

            self.assertEqual(result.returncode, 2)
            self.assertIn("persistent, observe, or dynamic", result.stderr)

    def test_safe_plan_emits_only_template_contracts(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "project"
            base = Path(td) / "base"
            (root / "frontend").mkdir(parents=True)
            (root / "frontend" / "package.json").write_text("{}", encoding="utf-8")
            (root / "frontend" / "package-lock.json").write_text("{}", encoding="utf-8")
            (root / "frontend" / "dist").mkdir()
            (root / "backend").mkdir()
            (root / "backend" / "requirements.txt").write_text("flask\n", encoding="utf-8")

            rc = agentfs_managed.main([
                "--base", str(base),
                "plan",
                "--root", str(root),
                "--mode", "safe",
            ])
            self.assertEqual(rc, 0)
            plan = json.loads((base / ".agentfs" / "plan.json").read_text(encoding="utf-8"))
            outputs = sorted(
                output
                for contract in plan["contracts"]
                for output in contract["outputs"]
            )
            self.assertEqual(outputs, ["backend/.venv", "frontend/node_modules"])
            self.assertIn("frontend/node_modules:reproducible", plan["classify"])
            self.assertNotIn("frontend/dist:reproducible", plan["classify"])
            for contract in plan["contracts"]:
                self.assertTrue(contract["proof"].startswith("safe-template:"))
                self.assertIn("id", contract)
                self.assertIn("order", contract)
                self.assertNotIn("inputs", contract)
                self.assertNotIn("assumptions", contract)
            orders = {
                output: contract["order"]
                for contract in plan["contracts"]
                for output in contract["outputs"]
            }
            self.assertEqual(orders["backend/.venv"], 10)
            self.assertEqual(orders["frontend/node_modules"], 10)

    def test_aggressive_uses_preserve_list_and_default_disposable(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "project"
            base = Path(td) / "base"
            (root / "frontend").mkdir(parents=True)
            (root / "frontend" / "package.json").write_text("{}", encoding="utf-8")
            (root / "frontend" / "package-lock.json").write_text("{}", encoding="utf-8")
            preserve = base / ".agentfs" / "preserve.json"
            preserve.parent.mkdir(parents=True)
            preserve.write_text(json.dumps({
                "v": 1,
                "preserve": ["src/**", "frontend/package.json"],
            }), encoding="utf-8")

            rc = agentfs_managed.main([
                "--base", str(base),
                "plan",
                "--root", str(root),
                "--mode", "aggressive",
                "--task-id", "demo-task",
                "--task-prompt", "build the feature",
            ])
            self.assertEqual(rc, 0)
            plan = json.loads((base / ".agentfs" / "plan.json").read_text(encoding="utf-8"))
            outputs = [
                output
                for contract in plan["contracts"]
                for output in contract["outputs"]
            ]
            self.assertEqual(outputs, ["frontend/node_modules"])
            self.assertIn("**:reproducible", plan["classify"])
            self.assertIn("src/**:persistent", plan["classify"])
            self.assertIn("frontend/package.json:persistent", plan["classify"])
            self.assertNotIn("**/dist:reproducible", plan["classify"])
            self.assertEqual(plan["aggressive"]["semantics"], "task-resumability")
            self.assertIn("src/**", plan["aggressive"]["preserve"])
            self.assertEqual(plan["task"]["id"], "demo-task")
            self.assertEqual(plan["task"]["original_prompt"], "build the feature")
            self.assertIn("resume", plan)
            self.assertFalse(plan["resume"]["records_prompt_timeline"])

    def test_pnpm_workspace_emits_package_outputs_and_builds(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "project"
            base = Path(td) / "base"
            (root / "app").mkdir(parents=True)
            (root / "api").mkdir()
            (root / "packages" / "shared").mkdir(parents=True)
            (root / "package.json").write_text(json.dumps({
                "private": True,
                "scripts": {"build": "pnpm --recursive run build"},
            }), encoding="utf-8")
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
            (root / "pnpm-workspace.yaml").write_text(
                "packages:\n  - app\n  - api\n  - packages/*\n",
                encoding="utf-8",
            )
            (root / "app" / "package.json").write_text(json.dumps({
                "name": "@example/app",
                "main": "dist/index.html",
                "scripts": {"build": "vite build"},
                "files": ["dist"],
            }), encoding="utf-8")
            (root / "app" / "vite.config.ts").write_text("export default {}\n", encoding="utf-8")
            (root / "api" / "package.json").write_text(json.dumps({
                "name": "@example/api",
                "main": "dist/index.js",
                "scripts": {"build": "tsc -p tsconfig.json"},
                "files": ["dist"],
            }), encoding="utf-8")
            (root / "packages" / "shared" / "package.json").write_text(json.dumps({
                "name": "@example/shared",
                "scripts": {"test": "vitest run"},
            }), encoding="utf-8")

            rc = agentfs_managed.main([
                "--base", str(base),
                "plan",
                "--root", str(root),
                "--mode", "safe",
            ])
            self.assertEqual(rc, 0)
            plan = json.loads((base / ".agentfs" / "plan.json").read_text(encoding="utf-8"))
            by_id = {contract["id"]: contract for contract in plan["contracts"]}

            install = by_id["workspace-pnpm-install"]
            self.assertEqual(install["proof"], "safe-template:pnpm-install")
            self.assertEqual(install["order"], 10)
            self.assertEqual(install["actions"], [{"cwd": ".", "run": "pnpm install --frozen-lockfile"}])
            self.assertEqual(install["outputs"], [
                "node_modules",
                "api/node_modules",
                "app/node_modules",
                "packages/shared/node_modules",
            ])

            self.assertEqual(by_id["app/dist"]["proof"], "safe-template:web-build")
            self.assertEqual(by_id["app/dist"]["order"], 30)
            self.assertEqual(by_id["app/dist"]["actions"], [{"cwd": "app", "run": "pnpm run build"}])
            self.assertEqual(by_id["api/dist"]["proof"], "safe-template:web-build")
            self.assertNotIn("packages/shared/dist:reproducible", plan["classify"])
            self.assertIn("api/node_modules:reproducible", plan["classify"])
            self.assertIn("app/dist:reproducible", plan["classify"])

    def test_large_workspace_classify_is_compressed(self):
        contracts = [
            {
                "id": "workspace-pnpm-install",
                "outputs": [
                    "node_modules",
                    "api/node_modules",
                    "app/node_modules",
                    "sdk/node_modules",
                    "packages/a/node_modules",
                    "packages/b/node_modules",
                    "tests/e2e/node_modules",
                    "tests/unit/node_modules",
                ],
                "actions": [{"cwd": ".", "run": "pnpm install --frozen-lockfile"}],
                "proof": "safe-template:pnpm-install",
            },
            {
                "id": "packages/a/dist",
                "outputs": ["packages/a/dist"],
                "actions": [{"cwd": "packages/a", "run": "pnpm run build"}],
                "proof": "safe-template:web-build",
            },
            {
                "id": "packages/b/dist",
                "outputs": ["packages/b/dist"],
                "actions": [{"cwd": "packages/b", "run": "pnpm run build"}],
                "proof": "safe-template:web-build",
            },
        ]

        classify = agentfs_managed.build_classify(contracts, "safe")
        rules = set(classify.split(";"))
        self.assertIn("packages/*/node_modules:reproducible", classify)
        self.assertIn("tests/*/node_modules:reproducible", classify)
        self.assertIn("packages/*/dist:reproducible", classify)
        self.assertNotIn("packages/a/dist:reproducible", classify)
        self.assertNotIn("packages/a/node_modules:reproducible", classify)
        self.assertNotIn("*/node_modules:reproducible", rules)
        self.assertIn("node_modules:reproducible", classify)
        self.assertIn("api/node_modules:reproducible", classify)

    def test_restore_contracts_filter_and_dedupe(self):
        with tempfile.TemporaryDirectory() as td:
            replay = Path(td) / "mnt" / ".agentfs" / "replay"
            replay.mkdir(parents=True)
            (replay / "000001.json").write_text(json.dumps({
                "v": 1,
                "contracts": [
                    {
                        "outputs": ["frontend/node_modules"],
                        "actions": [{"cwd": "frontend", "run": "npm ci"}],
                        "proof": "safe-template:npm-ci",
                    },
                    {
                        "outputs": ["frontend/dist"],
                        "actions": [{"cwd": "frontend", "run": "npm run build"}],
                        "proof": "heuristic:dist",
                    },
                ],
            }), encoding="utf-8")
            (replay / "000002.json").write_text(json.dumps({
                "v": 1,
                "contracts": [
                    {
                        "outputs": ["frontend/node_modules"],
                        "actions": [{"cwd": "frontend", "run": "npm ci --ignore-scripts"}],
                        "proof": "safe-template:npm-ci",
                    }
                ],
            }), encoding="utf-8")

            contracts = agentfs_managed.merged_contracts_for_restore(replay, "safe")
            self.assertEqual(len(contracts), 1)
            self.assertEqual(contracts[0]["outputs"], ["frontend/node_modules"])
            self.assertEqual(contracts[0]["actions"][0]["run"], "npm ci --ignore-scripts")
            self.assertEqual(contracts[0]["order"], 10)

    def test_restore_plan_uses_present_state_and_order(self):
        with tempfile.TemporaryDirectory() as td:
            mnt = Path(td) / "mnt"
            restore = mnt / ".agentfs" / "restore"
            restore.mkdir(parents=True)
            (restore / "000001.json").write_text(json.dumps({
                "v": 1,
                "contracts": [
                    {
                        "id": "frontend/dist",
                        "outputs": ["frontend/dist"],
                        "actions": [{"cwd": "frontend", "run": "npm run build"}],
                        "proof": "declared-contract:web-build",
                        "order": 30,
                    },
                    {
                        "id": "frontend/node_modules",
                        "outputs": ["frontend/node_modules"],
                        "actions": [{"cwd": "frontend", "run": "npm ci"}],
                        "proof": "safe-template:npm-ci",
                        "order": 10,
                    },
                    {
                        "id": "build",
                        "outputs": ["build"],
                        "actions": [{"cwd": ".", "run": "make"}],
                        "proof": "safe-template:make-build",
                        "order": 30,
                    },
                ],
                "outputs": [
                    {"path": "frontend/dist", "contract": "frontend/dist", "present": True},
                    {"path": "frontend/node_modules", "contract": "frontend/node_modules", "present": True},
                    {"path": "build", "contract": "build", "present": False},
                ],
            }), encoding="utf-8")

            outputs, contracts = agentfs_managed.restore_plan_for_mode(mnt, "safe")
            self.assertEqual(
                [output["path"] for output in outputs],
                ["frontend/dist", "frontend/node_modules", "build"],
            )
            self.assertEqual(
                [contract["id"] for contract in contracts],
                ["frontend/node_modules", "frontend/dist"],
            )

    def test_materialization_outputs_scan_presence(self):
        with tempfile.TemporaryDirectory() as td:
            mnt = Path(td) / "mnt"
            (mnt / "frontend" / "node_modules").mkdir(parents=True)
            contracts = [
                {
                    "id": "frontend/node_modules",
                    "outputs": ["frontend/node_modules"],
                    "actions": [{"cwd": "frontend", "run": "npm ci"}],
                    "proof": "safe-template:npm-ci",
                    "order": 10,
                },
                {
                    "id": "build",
                    "outputs": ["build"],
                    "actions": [{"cwd": ".", "run": "make"}],
                    "proof": "safe-template:make-build",
                    "order": 30,
                },
            ]

            outputs = agentfs_managed.materialization_outputs(mnt, contracts)
            self.assertEqual(outputs, [
                {
                    "path": "frontend/node_modules",
                    "contract": "frontend/node_modules",
                    "present": True,
                },
                {
                    "path": "build",
                    "contract": "build",
                    "present": False,
                },
            ])

    def test_rejects_unsafe_relative_paths(self):
        with self.assertRaises(agentfs_managed.AgentFSError):
            agentfs_managed.normalize_contract({
                "outputs": ["../escape"],
                "actions": [{"cwd": ".", "run": "true"}],
                "proof": "safe-template:test",
            })

    def test_rejects_unsafe_preserve_patterns(self):
        with self.assertRaises(agentfs_managed.AgentFSError):
            agentfs_managed.unique_preserve_patterns(["../escape"])
        with self.assertRaises(agentfs_managed.AgentFSError):
            agentfs_managed.unique_preserve_patterns(["README.*"])

    def test_clean_sidecar_root_removes_contents_only(self):
        with tempfile.TemporaryDirectory() as td:
            sidecar = Path(td) / "sidecar"
            (sidecar / "build" / "out").mkdir(parents=True)
            (sidecar / "build" / "out" / "x.o").write_text("object", encoding="utf-8")
            (sidecar / "cache.txt").write_text("cache", encoding="utf-8")

            stats = agentfs_managed.clean_sidecar_root(sidecar)
            self.assertEqual(stats["removed_entries"], 2)
            self.assertTrue(sidecar.is_dir())
            self.assertEqual(list(sidecar.iterdir()), [])

    def restore_metadata_fixture(self, directory, mode=0o775):
        root = Path(directory); base = root/'base'; mnt = root/'mnt'; mnt.mkdir(); mnt.chmod(0o711)
        for path in (base/'upper',base/'u3',base/'sidecar'): path.mkdir(parents=True)
        (base/'upper').chmod(0o755); target=base/'u3'; target.chmod(mode)
        pointer=base/'.agentfs-state'; pointer.write_text(str(base/'upper')+'\n')
        controller=root/'controller.py'; controller.write_text('# public controller fixture')
        metrics=root/'metrics.json'
        event=dict(generation=5,hot_success=True,executor='resident',frozen_upper_path=str(target))
        metrics.write_text(json.dumps(dict(checkpoint_events=[event])))
        args=SimpleNamespace(base=str(base),mnt=str(mnt),state=None,mode='safe',target_gen='5',restore_bin='agentfs-restore')
        env=dict(AGENTFS_METRICS_FILE=str(metrics),AGENTFS_DYNAMIC_POLICY='1',
                 AGENTFS_SIDECAR_CONTROLLER=str(controller),AGENTFS_SIDECAR_CONTROLLER_STATE=str(root/'controller-state'))
        return base,mnt,target,metrics,pointer,event,args,env

    def test_restore_writes_its_marks_for_its_caller_with_no_fsync_and_cannot_fail_for_them(self):
        # Plan D16: the parts of a restore. Timing only.
        with tempfile.TemporaryDirectory() as directory:
            base,mnt,target,metrics,pointer,event,args,env=self.restore_metadata_fixture(directory,0o755)
            path=Path(directory)/'marks.json'; args.timeline_file=str(path)
            sidecar=FakeSidecar([]); sidecar.take_costs=lambda:dict(fsyncs=1,steps={})
            with mock.patch.dict(os.environ,env,clear=True), \
                 mock.patch.object(agentfs_managed,'open_sidecar_controller',return_value=sidecar), \
                 mock.patch.object(agentfs_managed,'run_checked',return_value=SimpleNamespace(stdout='8\n')), redirect_stdout(io.StringIO()):
                self.assertEqual(agentfs_managed.cmd_restore(args),0)
            document=json.loads(path.read_text())
            self.assertEqual([name for name,_ in document['marks']],['entered','prepared','controller_opened','restore_begun',
                'layers_switched','state_written','sidecar_cleaned','recovered','contracts_replayed'])
            times=[at for _,at in document['marks']]
            self.assertEqual(times,sorted(times))
            self.assertEqual(sorted(document['costs']),['controller_opened','recovered','restore_begun'])
            with mock.patch.object(os,'fsync',side_effect=AssertionError('a timing write must not fsync')):
                agentfs_managed.write_restore_timeline(str(path),[['entered',1]],{})
            agentfs_managed.write_restore_timeline(str(Path(directory)/'no/such/marks.json'),[],{})
            agentfs_managed.write_restore_timeline(None,[],{})

    def test_bound_restore_preserves_target_root_before_intent_under_private_umask(self):
        for mode in (0o755,0o775,0o700):
            with self.subTest(mode=oct(mode)), tempfile.TemporaryDirectory() as directory:
                base,mnt,target,metrics,pointer,event,args,env=self.restore_metadata_fixture(directory,mode)
                expected=target.stat(); calls=[]
                def preserved():
                    actual=(base/'r1').stat()
                    self.assertEqual((actual.st_uid,actual.st_gid,stat.S_IMODE(actual.st_mode)),
                                     (expected.st_uid,expected.st_gid,mode))
                def run(argv,**kwargs):
                    calls.append(argv); preserved()
                    if argv[0]=='agentfs-restore':
                        self.assertEqual(Path(argv[3]),base/'r1')
                        return SimpleNamespace(stdout='8\n')
                    raise AssertionError(argv)
                sidecar=FakeSidecar(calls,begin=preserved,recover=preserved)
                old=os.umask(0o077)
                try:
                    with mock.patch.dict(os.environ,env,clear=True), \
                         mock.patch.object(agentfs_managed,'open_sidecar_controller',return_value=sidecar), \
                         mock.patch.object(agentfs_managed,'run_checked',side_effect=run), redirect_stdout(io.StringIO()):
                        self.assertEqual(agentfs_managed.cmd_restore(args),0)
                finally:os.umask(old)
                self.assertEqual(calls[0],('restore-begin',5));self.assertEqual(calls[1][0],'agentfs-restore')
                self.assertEqual(pointer.read_text(),str(base/'r1')+'\n')
                self.assertEqual(stat.S_IMODE(mnt.stat().st_mode),0o711)
                self.assertEqual(stat.S_IMODE((base/'upper').stat().st_mode),0o755)
                self.assertEqual(stat.S_IMODE(Path(directory).stat().st_mode),0o700)

    def test_bound_restore_forwards_target_owner_then_special_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            base,mnt,target,metrics,pointer,event,args,env=self.restore_metadata_fixture(directory)
            real_lstat=Path.lstat; operations=[]
            def lstat(path,*a,**kw):
                if path==target:return SimpleNamespace(st_mode=stat.S_IFDIR|0o2775,st_uid=123,st_gid=456)
                return real_lstat(path,*a,**kw)
            def begin():
                self.assertEqual(operations,[('owner',base/'r1',123,456),('mode',base/'r1',0o2775)])
                raise RuntimeError('stop before native restore')
            def run(argv,**kwargs):
                raise AssertionError(argv)
            with mock.patch.dict(os.environ,env,clear=True), mock.patch.object(Path,'lstat',lstat), \
                 mock.patch.object(agentfs_managed,'open_sidecar_controller',return_value=FakeSidecar([],begin=begin)), \
                 mock.patch.object(agentfs_managed.os,'chown',side_effect=lambda p,u,g:operations.append(('owner',p,u,g))), \
                 mock.patch.object(agentfs_managed.os,'chmod',side_effect=lambda p,m:operations.append(('mode',p,m))), \
                 mock.patch.object(agentfs_managed,'run_checked',side_effect=run), \
                 self.assertRaisesRegex(RuntimeError,'stop before native'):
                agentfs_managed.cmd_restore(args)
            self.assertEqual(pointer.read_text(),str(base/'upper')+'\n')

    def test_bound_restore_rejects_bad_target_before_intent_or_pair_creation(self):
        for mutation in ('missing','duplicate','malformed','wrong-executor','failed','foreign','parent','symlink','file'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as directory:
                base,mnt,target,metrics,pointer,event,args,env=self.restore_metadata_fixture(directory)
                events=[event]
                if mutation=='missing':events=[]
                elif mutation=='duplicate':events=[event,event]
                elif mutation=='malformed':event.pop('frozen_upper_path')
                elif mutation=='wrong-executor':event['executor']='other'
                elif mutation=='failed':event['hot_success']=False
                elif mutation=='foreign':event['frozen_upper_path']=str(mnt)
                elif mutation=='parent':event['frozen_upper_path']=str(base)+'/..'
                elif mutation=='symlink':target.rmdir();target.symlink_to(mnt,target_is_directory=True)
                else:target.rmdir();target.write_text('not a directory')
                metrics.write_text(json.dumps(dict(checkpoint_events=events)))
                with mock.patch.dict(os.environ,env,clear=True), mock.patch.object(agentfs_managed,'run_checked') as run, \
                     mock.patch.object(agentfs_managed,'open_sidecar_controller') as opened, \
                     self.assertRaises(agentfs_managed.AgentFSError):
                    agentfs_managed.cmd_restore(args)
                run.assert_not_called();opened.assert_not_called();self.assertFalse((base/'r1').exists());self.assertFalse((base/'rw1').exists())
                self.assertEqual(pointer.read_text(),str(base/'upper')+'\n')

    def test_resident_restore_reads_its_target_from_the_metrics_journal(self):
        #  an owner journals each save's metrics (metrics.jsonl) and
        # writes metrics.json whole at its close; an owner that did not close
        # leaves the newer checkpoints in the journal only.
        with tempfile.TemporaryDirectory() as directory:
            base,mnt,target,metrics,pointer,event,args,env=self.restore_metadata_fixture(directory)
            earlier=dict(event,generation=4,index=1)
            metrics.write_text(json.dumps(dict(checkpoint_events=[earlier]),indent=2)+'\n')
            journal=metrics.with_suffix('.jsonl')
            journal.write_text(json.dumps(dict(event,index=2))+'\n'+json.dumps(dict(event,generation=6,index=3))[:30])
            self.assertEqual(agentfs_managed.resident_restore_event(metrics,5)['frozen_upper_path'],str(target))
            self.assertEqual(agentfs_managed.resident_restore_event(metrics,4)['index'],1)
            with self.assertRaisesRegex(agentfs_managed.AgentFSError,'one exact target'):
                agentfs_managed.resident_restore_event(metrics,6)  # its append was torn
            # A whole write that already holds the journaled save counts it once.
            metrics.write_text(json.dumps(dict(checkpoint_events=[earlier,dict(event,index=2)]),indent=2)+'\n')
            self.assertEqual(agentfs_managed.resident_restore_event(metrics,5)['index'],2)
            journal.write_text(json.dumps(dict(event,generation=7,index=4))+'\n')
            with self.assertRaisesRegex(agentfs_managed.AgentFSError,'skips a checkpoint'):
                agentfs_managed.resident_restore_event(metrics,7)
            # A journal that spans owners restarted by restores, never sealed:
            # metrics.json is still the row's first, empty document.
            metrics.write_text('{}\n')
            journal.write_text(''.join(json.dumps(dict(event,generation=g,index=i,frozen_upper_path=str(target)))+'\n'
                                       for i,g in enumerate((2,3,5,6),1)))
            self.assertEqual([agentfs_managed.resident_restore_event(metrics,g)['index'] for g in (2,5,6)],[1,3,4])

    def test_bound_restore_attribute_failure_cleans_only_fresh_pair_before_intent(self):
        for operation in ('chown','chmod'):
            with self.subTest(operation=operation),tempfile.TemporaryDirectory() as directory:
                base,mnt,target,metrics,pointer,event,args,env=self.restore_metadata_fixture(directory)
                with mock.patch.dict(os.environ,env,clear=True), mock.patch.object(agentfs_managed.os,operation,side_effect=PermissionError('target metadata')), \
                     mock.patch.object(agentfs_managed,'run_checked') as run, \
                     mock.patch.object(agentfs_managed,'open_sidecar_controller') as opened, \
                     self.assertRaisesRegex(PermissionError,'target metadata'):
                    agentfs_managed.cmd_restore(args)
                run.assert_not_called();opened.assert_not_called();self.assertFalse((base/'r1').exists());self.assertFalse((base/'rw1').exists())
                self.assertTrue(target.is_dir());self.assertTrue((base/'upper').is_dir())
                self.assertEqual(pointer.read_text(),str(base/'upper')+'\n')

    def test_restore_route_payload_preserves_pin_and_omits_remove(self):
        routes = [
            {"operation": "add", "scope": "subtree", "owner": "sidecar", "path": "build"},
            {"operation": "pin", "scope": "file", "owner": "upper", "path": "build/keep"},
            {"operation": "remove", "scope": "file", "owner": "upper", "path": "removed"},
        ]
        payload = agentfs_managed.restore_route_payload({"committed_routes": routes})
        self.assertEqual(len(payload), 544)
        decoded = list(struct.iter_unpack("=IIII256s", payload))
        self.assertEqual([item[:4] for item in decoded], [(1, 2, 6, 0), (3, 1, 11, 0)])
        self.assertEqual([item[4].rstrip(b"\0") for item in decoded], [b"build", b"build/keep"])

    def test_restore_route_payload_rejects_a_missing_or_invalid_snapshot(self):
        route = {"operation": "add", "scope": "subtree", "owner": "upper", "path": "build"}
        for manifest in ({}, {"committed_routes": None}, {"committed_routes": [route]}):
            with self.subTest(manifest=manifest), self.assertRaises(agentfs_managed.AgentFSError):
                agentfs_managed.restore_route_payload(manifest)

    def test_dynamic_restore_cleans_sidecar_then_recovers_target_generation(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            mnt = Path(td) / "mnt"
            controller = Path(td) / "controller.py"
            controller_state = Path(td) / "controller-state"
            for path in (base / "upper", base / "sidecar", mnt, controller_state):
                path.mkdir(parents=True, exist_ok=True)
            controller.write_text("# controller\n", encoding="utf-8")
            (base / ".agentfs-state").write_text(
                str(base / "upper") + "\n", encoding="utf-8"
            )
            receipts = base / ".agentfs" / "generations"
            receipts.mkdir(parents=True)
            (receipts / "5.json").write_text(json.dumps({
                "generation": 5, "frozen_upper_path": str(base / "upper"),
            }))
            events = []

            def run_checked(argv, **_kwargs):
                if argv[0] == "agentfs-restore":
                    events.append("persistent-restore")
                    self.assertEqual(Path(argv[argv.index("--routes-file") + 1]).read_bytes(), b"")
                    return mock.Mock(stdout="8\n")
                raise AssertionError(argv)

            def clean(_path):
                events.append("sidecar-clean")
                return {"removed_entries": 1}

            env = {
                "AGENTFS_DYNAMIC_POLICY": "1",
                "AGENTFS_SIDECAR_CONTROLLER": str(controller),
                "AGENTFS_SIDECAR_CONTROLLER_STATE": str(controller_state),
            }
            sidecar = FakeSidecar(events)
            with mock.patch.dict(os.environ, env, clear=False), \
                    mock.patch.object(agentfs_managed, "open_sidecar_controller",
                                      return_value=sidecar) as opened, \
                    mock.patch.object(agentfs_managed, "run_checked", side_effect=run_checked), \
                    mock.patch.object(agentfs_managed, "clean_sidecar_root", side_effect=clean):
                rc = agentfs_managed.main([
                    "--base", str(base), "--mnt", str(mnt), "restore",
                    "--target-gen", "5", "--restore-bin", "agentfs-restore",
                ])

            self.assertEqual(rc, 0)
            opened.assert_called_once_with(str(controller), str(controller_state))
            self.assertEqual(events, [("restore-begin", 5), "persistent-restore",
                                      "sidecar-clean", ("recover", str(mnt), 5)])

    def test_dynamic_restore_stops_before_recovery_when_sidecar_cleanup_fails(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            mnt = Path(td) / "mnt"
            controller = Path(td) / "controller.py"
            controller_state = Path(td) / "controller-state"
            for path in (base / "upper", base / "sidecar", mnt, controller_state):
                path.mkdir(parents=True, exist_ok=True)
            controller.write_text("# controller\n", encoding="utf-8")
            (base / ".agentfs-state").write_text(
                str(base / "upper") + "\n", encoding="utf-8"
            )
            receipts = base / ".agentfs" / "generations"
            receipts.mkdir(parents=True)
            (receipts / "5.json").write_text(json.dumps({
                "generation": 5, "frozen_upper_path": str(base / "upper"),
            }))
            calls = []

            def run_checked(argv, **_kwargs):
                calls.append(argv)
                return mock.Mock(stdout="8\n")

            env = {
                "AGENTFS_DYNAMIC_POLICY": "1",
                "AGENTFS_SIDECAR_CONTROLLER": str(controller),
                "AGENTFS_SIDECAR_CONTROLLER_STATE": str(controller_state),
            }
            with mock.patch.dict(os.environ, env, clear=False), \
                    mock.patch.object(agentfs_managed, "open_sidecar_controller",
                                      return_value=FakeSidecar(calls)), \
                    mock.patch.object(agentfs_managed, "run_checked", side_effect=run_checked), \
                    mock.patch.object(agentfs_managed, "clean_sidecar_root",
                                      side_effect=agentfs_managed.AgentFSError("cleanup failed")):
                rc = agentfs_managed.main([
                    "--base", str(base), "--mnt", str(mnt), "restore",
                    "--target-gen", "5", "--restore-bin", "agentfs-restore",
                ])

            self.assertEqual(rc, 1)
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0], ("restore-begin", 5))
            self.assertEqual(calls[1][0], "agentfs-restore")

    def test_dynamic_restore_stops_before_replay_when_policy_recovery_fails(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            mnt = Path(td) / "mnt"
            controller = Path(td) / "controller.py"
            controller_state = Path(td) / "controller-state"
            for path in (base / "upper", base / "sidecar", mnt, controller_state):
                path.mkdir(parents=True, exist_ok=True)
            controller.write_text("# controller\n", encoding="utf-8")
            (base / ".agentfs-state").write_text(
                str(base / "upper") + "\n", encoding="utf-8"
            )
            receipts = base / ".agentfs" / "generations"
            receipts.mkdir(parents=True)
            (receipts / "5.json").write_text(json.dumps({
                "generation": 5, "frozen_upper_path": str(base / "upper"),
            }))
            calls = []

            def run_checked(argv, **_kwargs):
                calls.append(argv)
                if argv[0] == "agentfs-restore":
                    return mock.Mock(stdout="8\n")
                raise AssertionError(argv)

            def recover():
                raise RuntimeError("policy recovery failed")

            env = {
                "AGENTFS_DYNAMIC_POLICY": "1",
                "AGENTFS_SIDECAR_CONTROLLER": str(controller),
                "AGENTFS_SIDECAR_CONTROLLER_STATE": str(controller_state),
            }
            with mock.patch.dict(os.environ, env, clear=False), \
                    mock.patch.object(agentfs_managed, "open_sidecar_controller",
                                      return_value=FakeSidecar(calls, recover=recover)), \
                    mock.patch.object(agentfs_managed, "run_checked", side_effect=run_checked), \
                    mock.patch.object(agentfs_managed, "execute_action") as replay:
                rc = agentfs_managed.main([
                    "--base", str(base), "--mnt", str(mnt), "restore",
                    "--target-gen", "5", "--restore-bin", "agentfs-restore",
                ])

            self.assertEqual(rc, 1)
            self.assertEqual(len(calls), 3)
            replay.assert_not_called()

    def test_dynamic_restore_refuses_missing_controller_before_persistent_restore(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            mnt = Path(td) / "mnt"
            (base / "upper").mkdir(parents=True)
            mnt.mkdir()
            (base / ".agentfs-state").write_text(
                str(base / "upper") + "\n", encoding="utf-8"
            )
            with mock.patch.dict(os.environ, {
                    "AGENTFS_DYNAMIC_POLICY": "1",
                    "AGENTFS_SIDECAR_CONTROLLER": "",
                    "AGENTFS_SIDECAR_CONTROLLER_STATE": "",
                }, clear=False), mock.patch.object(
                    agentfs_managed, "run_checked"
                ) as run, mock.patch.object(agentfs_managed, "open_sidecar_controller") as opened:
                rc = agentfs_managed.main([
                    "--base", str(base), "--mnt", str(mnt), "restore",
                    "--target-gen", "5", "--restore-bin", "agentfs-restore",
                ])

            self.assertEqual(rc, 1)
            run.assert_not_called()
            opened.assert_not_called()

    def test_dynamic_restore_runs_both_controller_calls_in_process(self):
        """The real controller, fake native tools: no controller child process."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base, mnt, state, tools = root / "base", root / "mnt", root / "state", root / "bin"
            for path in (base / "upper", base / "u3", base / "sidecar", mnt, state / "generations", tools):
                path.mkdir(parents=True)
            (base / ".agentfs-state").write_text(str(base / "upper") + "\n")
            (base / "sidecar" / "stale.o").write_text("discarded branch")
            metrics = root / "metrics.json"
            metrics.write_text(json.dumps(dict(checkpoint_events=[dict(
                generation=5, hot_success=True, executor="resident", frozen_upper_path=str(base / "u3"))])))
            route = dict(operation="add", owner="sidecar", path="build",
                         request_id="00000000000000aa", scope="subtree")
            (state / "generations" / "5.json").write_text(json.dumps(dict(
                v=3, generation=5, session_id=91, policy_epoch=2, confirmed_cursor=0,
                committed_routes=[route])))
            policy = tools / "agentfs-policy"
            policy.write_text("#!/usr/bin/env python3\n" + "\n".join([
                "import json, sys",
                "argv = sys.argv[1:]",
                "if argv[0] == 'status':",
                "    print(json.dumps(dict(session_id=91, policy_epoch=0, nr_rules=0, recovery_required=1)))",
                "else:",
                "    manifest = json.load(open(argv[argv.index('--manifest') + 1]))",
                "    routes = manifest['committed_routes']",
                "    print(json.dumps(dict(session_id=91, policy_epoch=manifest['epoch'] + 1, nr_rules=len(routes),",
                "        results=[dict(path=r['path'], result='installed', physical_owner=r['owner']) for r in routes])))",
            ]) + "\n")
            restore = tools / "agentfs-restore"
            restore.write_text("#!/bin/sh\nwc -c < \"$6\" > \"$(dirname \"$0\")/routes-bytes\"\necho 8\n")
            for tool in (policy, restore):
                tool.chmod(0o755)
            env = dict(AGENTFS_DYNAMIC_POLICY="1", AGENTFS_SIDECAR_CONTROLLER=str(CONTROLLER),
                       AGENTFS_SIDECAR_CONTROLLER_STATE=str(state), AGENTFS_METRICS_FILE=str(metrics),
                       AGENTFS_POLICY_TOOL=str(policy), AGENTFS_MNT=str(mnt))
            children, real_run = [], subprocess.run

            def run(argv, *args, **kwargs):
                children.append([str(item) for item in argv])
                return real_run(argv, *args, **kwargs)
            with mock.patch.dict(os.environ, env), mock.patch.object(subprocess, "run", side_effect=run), \
                    redirect_stdout(io.StringIO()) as out:
                rc = agentfs_managed.main(["--base", str(base), "--mnt", str(mnt), "restore",
                                           "--target-gen", "5", "--restore-bin", str(restore)])
            self.assertEqual((rc, out.getvalue()), (0, "8\n"))
            self.assertEqual([Path(argv[0]).name for argv in children],
                             ["agentfs-restore", "agentfs-policy", "agentfs-policy"])
            self.assertEqual([argv[1] for argv in children[1:]], ["status", "recover"])
            self.assertEqual((tools / "routes-bytes").read_text().strip(), "272")  # One ADD record.
            journal = [json.loads(line)["event"] for line in (state / "controller.journal").read_text().splitlines()]
            self.assertEqual(journal, ["restore-begin", "routing-recovery"])
            saved = json.loads((state / "controller.json").read_text())
            self.assertIsNone(saved["pending_restore_generation"])
            self.assertFalse(saved["recovery_required"])
            self.assertEqual((saved["epoch"], saved["session_id"]), (3, 91))
            self.assertEqual(list((base / "sidecar").iterdir()), [])
            self.assertEqual(sorted(path.name for path in state.iterdir()),
                             ["controller.journal", "controller.json", "generations"])

    def test_resume_prompt_contains_task_and_replayed_contracts(self):
        prompt = agentfs_managed.render_resume_prompt({
            "task": {
                "id": "task-1",
                "summary": "finish checkout",
                "original_prompt": "make the checkout page work",
            },
            "preserve": ["src/**", "package.json"],
            "safe_contracts_replayed": [
                {"id": "frontend/node_modules", "outputs": ["frontend/node_modules"]},
            ],
        })
        self.assertIn("task-1", prompt)
        self.assertIn("make the checkout page work", prompt)
        self.assertIn("src/**", prompt)
        self.assertIn("frontend/node_modules", prompt)
        self.assertIn("regenerate", prompt)


if __name__ == "__main__":
    unittest.main()
