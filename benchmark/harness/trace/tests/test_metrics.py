import json
from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

TRACE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TRACE))
from resource_metrics import ResourceSampler, cgroup_pids, exec_in_cgroup, minimal_paths, read_processes, sampling_interval
from storage_metrics import StorageSampler, collect_tree, collect_zfs, ZFS_PROPERTIES


class LinuxFixtures(unittest.TestCase):
    def test_sampling_cadence_default_and_invalid_values(self):
        self.assertEqual(0.25, ResourceSampler({"task": {}}).interval_sec)
        for value in (0.05, 0.25, 1, 60):
            self.assertEqual(float(value), sampling_interval(value))
        for value in (True, False, None, "0.25", 0, -1, 60.01, float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "resource_sampling_interval_s"):
                ResourceSampler({"task": {}}, interval_sec=value)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.proc = self.root / "proc"
        self.proc.mkdir()
        (self.proc / "uptime").write_text("10.00 0.00\n")
        self.cg = self.root / "cgroup"
        self.cg.mkdir()

    def process(self, pid, parent=1, cpu=10, rss=2, birth=500):
        directory = self.proc / str(pid)
        directory.mkdir(exist_ok=True)
        fields = ["S", str(parent)] + ["0"] * 20
        fields[11], fields[12], fields[19], fields[21] = str(cpu), "0", str(birth), str(rss)
        (directory / "stat").write_text(f"{pid} (name (with) spaces) " + " ".join(fields))

    def group(self, name, pids=(), cpu=1000, memory=4096, peak=8192):
        directory = self.cg / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "cgroup.procs").write_text("\n".join(map(str, pids)))
        (directory / "cpu.stat").write_text(f"usage_usec {cpu}\nuser_usec {cpu}\nsystem_usec 0\n")
        (directory / "memory.current").write_text(str(memory))
        (directory / "memory.peak").write_text(str(peak))
        return directory

    def sampler(self, scopes, **kwargs):
        s = ResourceSampler(scopes, proc_root=self.proc, cgroup_root=self.cg,
                            clock_ticks=100, page_size=4096, interval_sec=60, **kwargs)
        s.begin()
        self.addCleanup(s.end)
        return s

    def test_native_cpu_split_uses_same_read_and_preserves_total(self):
        self.process(101)
        group = self.group("split", [101])
        (group / "cpu.stat").write_text("usage_usec 1000\nuser_usec 600\nsystem_usec 400\n")
        sampler = self.sampler({"task": {"root_pids": [101], "cgroup_paths": [group], "isolated": True}})
        (group / "cpu.stat").write_text("usage_usec 11000\nuser_usec 6600\nsystem_usec 4400\n")
        original = Path.read_text; reads = 0
        def observed(path, *args, **kwargs):
            nonlocal reads
            if path == group / "cpu.stat": reads += 1
            return original(path, *args, **kwargs)
        with patch.object(Path, "read_text", observed):
            row = sampler.event("same_native_sample")["scopes"]["task"]
        self.assertEqual(reads, 1)
        self.assertEqual(row["cgroup_cpu_seconds"]["value"], .01)
        self.assertEqual(row["cgroup_cpu_user_seconds"]["value"], .006)
        self.assertEqual(row["cgroup_cpu_system_seconds"]["value"], .004)

    def test_missing_regressed_or_inconsistent_split_is_not_a_zero_or_total_regression(self):
        for kind in ("missing", "regressed", "inconsistent"):
            with self.subTest(kind=kind):
                self.process(101)
                group = self.group("split-" + kind, [101])
                sampler = self.sampler({"task": {"cgroup_paths": [group], "isolated": True}})
                content = ("usage_usec 2000\n" if kind == "missing" else
                           "usage_usec 2000\nuser_usec 500\nsystem_usec 0\n" if kind == "regressed" else
                           "usage_usec 2000\nuser_usec 2500\nsystem_usec 0\n")
                (group / "cpu.stat").write_text(content)
                row = sampler.end()["scopes"]["task"]
                self.assertEqual(row["cgroup_cpu_seconds"]["value"], .001)
                self.assertIsNone(row["cgroup_cpu_user_seconds"]["value"])

    def test_owned_split_lifetime_freezes_birth_bound_values_and_missing_stays_unknown(self):
        sampler = self.sampler({"task": {}})
        record, group = self.container(sampler)
        (group / "cpu.stat").write_text("usage_usec 5000\nuser_usec 3000\nsystem_usec 2000\n")
        self.assertEqual(self.register(sampler, record)["status"], "ok")
        (group / "cpu.stat").write_text("usage_usec 18000\nuser_usec 10000\nsystem_usec 8000\n")
        self.assertEqual(sampler.finalize_owned_container(record["Id"])["completion"], "final_sample_preserved")
        shutil.rmtree(group)
        row = sampler.end()["scopes"]["task"]["owned_container_lifetime"]
        self.assertEqual(row["cpu_user_seconds"]["value"], .01)
        self.assertEqual(row["cpu_system_seconds"]["value"], .008)
        self.assertEqual(row["cpu_seconds"]["value"], .018)

    def test_process_parse_tree_overlap_and_instrumentation_exact_pid(self):
        self.process(101, parent=os.getpid(), rss=3)
        self.process(102, parent=101, rss=5)
        self.process(103, parent=101, rss=100)
        rows, errors = read_processes(self.proc)
        self.assertFalse(errors)
        self.assertEqual(rows[101]["ticks"], 10)
        s = self.sampler({"openclaw": {"root_pids": [101]}, "task": {"root_pids": [102]}}, exclude_pids=[103])
        self.process(101, parent=os.getpid(), cpu=20, rss=4)
        self.process(102, parent=101, cpu=40, rss=6)
        data = s.end()["scopes"]
        self.assertEqual(data["combined"]["observed_pids"], [101, 102])
        self.assertEqual(data["combined"]["sampled_process_cpu_seconds"]["value"], .4)
        self.assertEqual(data["combined"]["sampled_peak_process_rss_bytes"]["value"], 10 * 4096)
        self.assertEqual(data["task"]["sampled_process_cpu_seconds"]["value"], .3)
        self.assertEqual(data["combined"]["cgroup_cpu_seconds"]["status"], "unavailable")

    def test_proc_stat_esrch_exit_is_tolerated_but_permission_failure_invalidates(self):
        self.process(101)
        self.process(102, parent=101)
        sampler = self.sampler({"task": {"root_pids": [101]}})
        original_read = Path.read_text
        for error, expected_status in ((ProcessLookupError(3, "No such process"), "ok"),
                                       (PermissionError(13, "Permission denied"), "unavailable")):
            def raced_stat(path, *args, **kwargs):
                if path == self.proc / "102" / "stat":
                    raise error
                return original_read(path, *args, **kwargs)
            with self.subTest(error=type(error).__name__), patch.object(Path, "read_text", raced_stat):
                rows, errors = read_processes(self.proc, [101, 102])
                self.assertEqual({101}, set(rows))
                self.assertEqual(expected_status == "unavailable", bool(errors))
                report = sampler.event("raced_process_exit")
                for name in ("task", "combined"):
                    self.assertEqual(expected_status, report["scopes"][name]["sampled_process_cpu_seconds"]["status"])
                    self.assertEqual(expected_status, report["scopes"][name]["sampled_peak_process_rss_bytes"]["status"])

    def test_cgroup_child_retirement_restarts_full_membership_and_keeps_rss_available(self):
        self.process(101)
        self.process(202, parent=101)
        self.process(303, parent=101)
        self.process(404, parent=101, rss=3)
        group = self.group("task", [101])
        self.group("task/retained", [202])
        retired = self.group("task/retired", [303])
        sampler = self.sampler({"task": {"root_pids": [101], "cgroup_paths": [group], "isolated": True}})
        original_read = Path.read_text
        root_reads = 0
        def retired_membership(path, *args, **kwargs):
            nonlocal root_reads
            if path == group / "cgroup.procs":
                root_reads += 1
            if path == retired / "cgroup.procs":
                shutil.rmtree(retired)
                shutil.rmtree(self.proc / "303")
                (group / "cgroup.procs").write_text("101\n404\n")
                raise FileNotFoundError(2, "retired", str(path))
            return original_read(path, *args, **kwargs)
        with patch.object(Path, "read_text", retired_membership):
            report = sampler.event("native_child_retired")
        self.assertGreaterEqual(root_reads, 2)
        task = report["scopes"]["task"]
        self.assertEqual([101, 202, 404], task["observed_pids"])
        self.assertEqual("ok", task["sampled_peak_process_rss_bytes"]["status"])
        self.assertEqual("ok", task["cgroup_cpu_seconds"]["status"])
        self.assertEqual({101, 202, 404}, cgroup_pids(group))

    def test_cgroup_persistent_child_disappearance_bounded_and_permission_hard_failure(self):
        group = self.group("task", [101])
        child = self.group("task/child", [202])
        actual_walk, actual_lstat = os.walk, Path.lstat
        for error, attempts in ((FileNotFoundError(2, "gone", str(child)), 3),
                                (ProcessLookupError(3, "gone", str(child)), 3),
                                (PermissionError(13, "denied", str(child)), 1)):
            walks = 0
            def unstable_walk(path, *args, **kwargs):
                nonlocal walks
                walks += 1
                yield str(group), ["child"], []
                kwargs["onerror"](error)
            child_observations = 0
            def proved_gone(path, *args, **kwargs):
                nonlocal child_observations
                if path == child:
                    child_observations += 1
                    if child_observations % 2 == 0 and not isinstance(error, PermissionError):
                        raise error
                return actual_lstat(path, *args, **kwargs)
            with self.subTest(error=type(error).__name__), \
                 patch("resource_metrics.os.walk", unstable_walk), patch.object(Path, "lstat", proved_gone):
                with self.assertRaises((OSError, ValueError)):
                    cgroup_pids(group)
            self.assertEqual(attempts, walks)

    def test_cgroup_root_replacement_during_child_retirement_never_retries(self):
        group = self.group("task", [101])
        child = self.group("task/child", [202])
        original_read = Path.read_text
        root_reads = 0
        def replaced_parent(path, *args, **kwargs):
            nonlocal root_reads
            if path == group / "cgroup.procs":
                root_reads += 1
            if path == child / "cgroup.procs":
                group.rename(self.cg / "old-task")
                self.group("task", [999])
                raise FileNotFoundError(2, "retired", str(path))
            return original_read(path, *args, **kwargs)
        with patch.object(Path, "read_text", replaced_parent), self.assertRaisesRegex(ValueError, "root replaced"):
            cgroup_pids(group)
        self.assertEqual(1, root_reads)

    def test_cgroup_native_membership_file_missing_or_unreadable_stays_unavailable(self):
        self.process(101)
        self.process(202, parent=101)
        group = self.group("task", [101])
        child = self.group("task/child", [202])
        sampler = self.sampler({"task": {"root_pids": [101], "cgroup_paths": [group], "isolated": True}})
        (child / "cgroup.procs").unlink()
        report = sampler.event("native_membership_missing")
        self.assertEqual("unavailable", report["scopes"]["task"]["sampled_peak_process_rss_bytes"]["status"])
        self.assertEqual("unavailable", report["scopes"]["task"]["cgroup_cpu_seconds"]["status"])
        (child / "cgroup.procs").write_text("202")
        original_read = Path.read_text
        def denied_membership(path, *args, **kwargs):
            if path == child / "cgroup.procs":
                raise PermissionError(13, "denied", str(path))
            return original_read(path, *args, **kwargs)
        with patch.object(Path, "read_text", denied_membership), self.assertRaises(PermissionError):
            cgroup_pids(group)
        (group / "cgroup.procs").unlink()
        with self.assertRaises(FileNotFoundError):
            cgroup_pids(group)

    def test_short_lived_cpu_cgroup_ancestor_dedup_and_cache_peak(self):
        self.process(101)
        parent = self.group("run", [101], cpu=1000, peak=12000)
        child = self.group("run/task", [], cpu=500, peak=10000)
        s = self.sampler({"openclaw": {"root_pids": [101], "cgroup_paths": [parent], "isolated": True},
                          "task": {"cgroup_paths": [child], "isolated": True}})
        self.group("run", [101], cpu=11000, peak=25000)
        self.group("run/task", [], cpu=8500, peak=22000)
        data = s.end()["scopes"]
        self.assertEqual(data["combined"]["cgroup_cpu_seconds"]["value"], .01)
        self.assertEqual(data["task"]["cgroup_cpu_seconds"]["value"], .008)
        self.assertEqual(list(data["combined"]["cgroups"]), [str(parent)])
        self.assertEqual(data["combined"]["cgroups"][str(parent)]["memory_peak_bytes"]["value"], 25000)
        self.assertEqual(data["combined"]["sampled_peak_process_rss_bytes"]["value"], 8192)

    def test_shared_ancestor_with_instrumentation_is_not_separable(self):
        parent = self.group("run", [], cpu=1000)
        excluded = self.group("run/metrics", [103])
        self.process(103)
        s = self.sampler({"task": {"cgroup_paths": [parent], "isolated": True}}, exclude_cgroup_paths=[excluded])
        result = s.end()["scopes"]["task"]
        self.assertEqual(result["cgroup_cpu_seconds"]["status"], "unavailable")
        self.assertIn("instrumentation", result["cgroup_cpu_seconds"]["reason"])
        self.assertIsNone(result["cgroups"][str(parent)]["memory_peak_bytes"]["value"])

    def test_own_cgroup_discovered_as_contamination(self):
        parent = self.group("run", [])
        directory = self.proc / str(os.getpid())
        directory.mkdir()
        (directory / "cgroup").write_text("0::/run/metrics\n")
        s = self.sampler({"task": {"cgroup_paths": [parent], "isolated": True}})
        self.assertEqual(s.end()["scopes"]["task"]["cgroup_cpu_seconds"]["status"], "unavailable")

    def test_new_child_reparenting_pid_reuse_and_cpu_regression(self):
        self.process(101)
        s = self.sampler({"task": {"root_pids": [101]}})
        self.process(102, parent=101, birth=1100, cpu=10)
        s.event("fork")
        self.process(102, parent=1, birth=1100, cpu=20)
        s.event("reparent")
        self.process(101, birth=2000, cpu=1000)  # unrelated recycled root
        result = s.end()["scopes"]["task"]
        self.assertEqual(result["sampled_process_cpu_seconds"]["value"], .1)
        self.assertEqual(result["observed_pids"], [102])

    def test_dynamic_scope_preserves_exited_usage_and_missing_initial_counter(self):
        self.process(101)
        s = self.sampler({"openclaw": {"root_pids": [101]}, "task": {}})
        self.assertEqual(s.events[0]["scopes"]["task"]["sampled_process_rss_bytes"]["status"], "unavailable")
        self.process(101, cpu=30)
        s.event("round1")
        (self.proc / "101" / "stat").unlink()
        self.process(201, cpu=100, birth=1200)
        group = self.group("late", [201], cpu=5000)
        s.update_scopes({"openclaw": {"root_pids": [201]}, "task": {"cgroup_paths": [group], "isolated": True}})
        self.process(201, cpu=120, birth=1200)
        result = s.end()["scopes"]
        self.assertGreaterEqual(result["openclaw"]["sampled_process_cpu_seconds"]["value"], .4)
        self.assertEqual(result["task"]["cgroup_cpu_seconds"]["status"], "unavailable")

    def test_missing_malformed_nonisolated_and_regressing_are_unknown(self):
        for isolated in (False, True):
            with self.subTest(isolated=isolated):
                group = self.group("case" + str(isolated))
                if isolated:
                    (group / "memory.peak").unlink()
                s = self.sampler({"task": {"cgroup_paths": [group], "isolated": isolated}})
                self.group(group.name, cpu=1)
                report = s.end()["scopes"]["task"]
                self.assertIsNone(report["cgroup_cpu_seconds"]["value"])
                self.assertIsNone(report["cgroups"][str(group)]["memory_peak_bytes"]["value"])
        self.process(999)
        (self.proc / "999" / "stat").write_text("invalid")
        s = self.sampler({"task": {"root_pids": [999]}})
        self.assertIsNone(s.end()["scopes"]["task"]["sampled_process_rss_bytes"]["value"])

    def test_missing_proc_root_and_empty_scope_never_green_zero(self):
        s = ResourceSampler({"task": {}}, proc_root=self.root / "missing", interval_sec=60)
        s.begin()
        result = s.end()
        for name in ("task", "combined"):
            self.assertIsNone(result["scopes"][name]["sampled_peak_process_rss_bytes"]["value"])
        json.dumps(result, allow_nan=False)

    def test_fresh_domain_registration_measures_zero_before_short_lived_work(self):
        s = self.sampler({"task": {}})
        native_mkdir = Path.mkdir
        def fake_cgroup_mkdir(path, *args, **kwargs):
            native_mkdir(path, *args, **kwargs)
            if path.name.startswith("trace-metrics-"):
                (path / "cgroup.procs").write_text("")
                (path / "cpu.stat").write_text("usage_usec 0\n")
                (path / "memory.current").write_text("0")
                (path / "memory.peak").write_text("0")
        with patch.object(Path, "mkdir", fake_cgroup_mkdir):
            group = s.create_cgroup_scope("task", self.cg)
        self.process(101)
        (group / "cgroup.procs").write_text("101")
        s.update_scopes({"task": {"root_pids": [101]}})
        self.assertTrue(s.scopes["task"]["isolated"])
        (group / "cpu.stat").write_text("usage_usec 17000\n")
        (group / "memory.peak").write_text("32768")
        result = s.end()["scopes"]["task"]
        self.assertEqual(result["cgroup_cpu_seconds"]["value"], .017)
        self.assertIn("measured zero", result["cgroups"][str(group)]["origin"])
        self.assertEqual(result["cgroups"][str(group)]["memory_peak_bytes"]["value"], 32768)

    def test_fresh_domain_rejects_nonzero_unproven_origin(self):
        s = self.sampler({"task": {}})
        native_mkdir = Path.mkdir
        def contaminated_mkdir(path, *args, **kwargs):
            native_mkdir(path, *args, **kwargs)
            (path / "cgroup.procs").write_text("")
            (path / "cpu.stat").write_text("usage_usec 40\n")
        with patch.object(Path, "mkdir", contaminated_mkdir), self.assertRaises(RuntimeError):
            s.create_cgroup_scope("task", self.cg)
        self.assertIsNone(s.end()["scopes"]["task"]["cgroup_cpu_seconds"]["value"])

    def test_exec_wrapper_attaches_before_exec_and_preserves_argv(self):
        group = self.group("exec")
        command = ["/bin/program", "literal $value & text"]
        def assert_exec(program, args, env):
            self.assertEqual((group / "cgroup.procs").read_text(), str(os.getpid()))
            self.assertEqual(args, command)
            self.assertEqual(program, command[0])
        with patch("resource_metrics.os.execvpe", side_effect=assert_exec) as execute:
            exec_in_cgroup(group, command)
        execute.assert_called_once()

    def test_cgroup_identity_change_invalidates_complete_counters(self):
        group = self.group("replace", [])
        s = self.sampler({"task": {"cgroup_paths": [group], "isolated": True}})
        group.rename(self.cg / "old")
        self.group("replace", [])
        result = s.end()["scopes"]["task"]
        self.assertIsNone(result["cgroup_cpu_seconds"]["value"])
        self.assertIn("replaced", result["cgroup_cpu_seconds"]["reason"])

    def container(self, sampler, *, container_id="a" * 64, pid=201, created_ns=None, session="session-one"):
        self.process(pid, birth=1200)
        group = self.group("system.slice/docker-" + container_id + ".scope", [pid], cpu=5000, peak=32000)
        (self.proc / str(pid) / "cgroup").write_text("0::/" + str(group.relative_to(self.cg)) + "\n")
        ns = sampler.started_wall_ns if created_ns is None else created_ns
        stamp = datetime.fromtimestamp(ns // 1_000_000_000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        record = {"Id": container_id, "Created": stamp + f".{ns % 1_000_000_000:09d}Z",
                  "Config": {"Labels": {"openclaw.sessionKey": session}}, "State": {"Pid": pid}}
        return record, group

    def register(self, sampler, record, **kwargs):
        return sampler.register_owned_container("task", record, "session-one",
                                                matching_container_ids=kwargs.get("ids", [record["Id"]]))

    def test_owned_lifetime_nonzero_initial_counter_covers_before_discovery(self):
        s = self.sampler({"task": {}})
        record, group = self.container(s)
        (group / 'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=2 wios=3\n')
        proof = self.register(s, record)
        self.assertEqual(proof["status"], "ok")
        self.assertEqual(proof["cgroup_identity"], [group.stat().st_dev, group.stat().st_ino])
        self.group(str(group.relative_to(self.cg)), [201], cpu=17000, peak=65000)
        (group / 'io.stat').write_text('8:0 rbytes=170 wbytes=350 rios=4 wios=6\n')
        result = s.end()["scopes"]["task"]
        owned = result["owned_container_lifetime"]
        self.assertEqual(owned["cpu_seconds"]["value"], .017)  # Includes .005 before discovery.
        self.assertEqual(owned["memory_peak_bytes"]["value"], 65000)
        self.assertEqual({field: owned['block_io'][field]['value'] for field in ('rbytes', 'wbytes', 'rios', 'wios')},
                         dict(rbytes=170, wbytes=350, rios=4, wios=6))
        self.assertEqual(owned['containers'][record['Id']]['block_io']['devices_initial'], {})
        self.assertIsNone(result['cgroup_block_io']['wbytes']['value'])
        self.assertEqual(result["cgroups"][str(group)]["sampled_interval_cpu_seconds"]["value"], .012)
        self.assertIsNone(result["cgroup_cpu_seconds"]["value"])
        self.assertEqual(owned["containers"][record["Id"]]["completion"], "final_sample_preserved")
        json.dumps(s.end(), allow_nan=False)

    def test_empty_io_samples_do_not_become_measured_zero_or_poison_later_device_counters(self):
        from resource_metrics import block_io_counter_reason
        self.assertIsNone(block_io_counter_reason({}, {}))
        for case in ('empty', 'zero', 'new-device'):
            with self.subTest(case=case):
                group = self.group('empty-io-'+case, [])
                path = group/'io.stat'
                path.write_text('8:0 rbytes=0 wbytes=0 rios=0 wios=0\n' if case == 'zero' else '')
                sampler = self.sampler({'task': {'cgroup_paths': [group], 'isolated': True}})
                sampler.event('empty-again')
                if case == 'new-device':
                    path.write_text('8:0 rbytes=0 wbytes=50 rios=0 wios=1\n')
                result = sampler.end()['scopes']['task']
                io = result['cgroups'][str(group)]['block_io']
                self.assertEqual(io['wbytes']['value'], None if case == 'empty' else 50 if case == 'new-device' else 0)
                self.assertEqual(io['wbytes']['status'], 'unavailable' if case == 'empty' else 'ok')
                self.assertEqual(result['cgroup_block_io']['wbytes'], io['wbytes'])
                self.assertEqual(result['cgroup_cpu_seconds']['status'], 'ok')
                self.assertEqual(result['cgroups'][str(group)]['memory_peak_bytes']['value'], 8192)
                if case == 'empty':
                    self.assertEqual(io['devices_initial'], {})
                    self.assertEqual(io['devices_final'], {})
                    self.assertIn('no attributed', io['wbytes']['reason'])

    def test_isolated_cgroup_pid_sampling_never_traverses_full_proc(self):
        self.process(201)
        self.process(202, parent=201)
        group = self.group("isolated", [201, 202])
        with patch.object(Path, "iterdir", side_effect=AssertionError("full proc scan")):
            s = self.sampler({"task": {"root_pids": [201], "cgroup_paths": [group], "isolated": True}})
            self.process(202, parent=201, cpu=30)
            s.event("tool_end")
            result = s.end()
        self.assertEqual(result["scopes"]["task"]["observed_pids"], [201, 202])
        self.assertEqual(result["scopes"]["task"]["sampled_process_cpu_seconds"]["value"], .2)
        self.assertEqual(result["sampling"]["global_proc_sample_count"], 0)
        self.assertEqual(result["sampling"]["scoped_pid_sample_count"], result["sampling"]["sample_count"])
        self.assertGreater(result["sampling"]["collector_sampling_cpu_ns"], 0)

    def test_root_only_and_uncovered_retained_children_keep_global_discovery(self):
        self.process(201)
        self.process(202, parent=201)
        group = self.group("isolated", [201, 202])
        s = self.sampler({"task": {"root_pids": [201], "cgroup_paths": [group], "isolated": True}})
        self.group("isolated", [201])  # Known child moved out; retain PID-tree accounting.
        self.process(202, parent=1, cpu=20)
        self.process(203, parent=202)
        result = s.end()
        self.assertGreater(result["sampling"]["global_proc_sample_count"], 0)
        self.assertEqual(result["scopes"]["task"]["observed_pids"], [201, 202, 203])
        root_only = self.sampler({"task": {"root_pids": [201]}}).end()
        self.assertEqual(root_only["sampling"]["scoped_pid_sample_count"], 0)
        self.assertEqual(root_only["sampling"]["global_proc_sample_count"], root_only["sampling"]["sample_count"])

    def test_owned_registration_uses_pid_identity_reads_without_full_proc(self):
        with patch.object(Path, "iterdir", side_effect=AssertionError("full proc scan")):
            s = self.sampler({"task": {}})
            record, _ = self.container(s)
            self.assertEqual(self.register(s, record)["status"], "ok")
            result = s.end()
        self.assertEqual(result["sampling"]["global_proc_sample_count"], 0)
        self.assertEqual(result["scopes"]["task"]["owned_container_lifetime"]["cpu_seconds"]["value"], .005)

    def test_missing_cgroup_membership_never_publishes_bounded_green_total(self):
        self.process(201)
        group = self.group("missing", [201])
        s = self.sampler({"task": {"root_pids": [201], "cgroup_paths": [group], "isolated": True}})
        (group / "cgroup.procs").unlink()
        result = s.end()
        self.assertGreater(result["sampling"]["global_proc_sample_count"], 0)
        self.assertIsNone(result["scopes"]["task"]["sampled_process_rss_bytes"]["value"])
        self.assertIsNone(result["scopes"]["task"]["cgroup_cpu_seconds"]["value"])

    def test_owned_lifetime_older_created_wrong_session_or_ambiguous_unknown(self):
        for case in ("older", "wrong-session", "ambiguous", "duplicate-discovery", "future", "missing-created"):
            with self.subTest(case=case):
                s = self.sampler({"task": {}})
                record, group = self.container(s)
                ids = [record["Id"]]
                if case == "older":
                    record, group = self.container(s, created_ns=s.started_wall_ns - 1)
                elif case == "wrong-session":
                    record["Config"]["Labels"]["openclaw.sessionKey"] = "other"
                elif case == "future":
                    record, group = self.container(s, created_ns=s.started_wall_ns + 10**12)
                elif case == "missing-created":
                    record.pop("Created")
                else:
                    ids.append("b" * 64 if case == "ambiguous" else record["Id"])
                (group / 'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=2 wios=3\n')
                proof = self.register(s, record, ids=ids)
                self.assertEqual(proof["status"], "unavailable")
                result = s.end()["scopes"]["task"]["owned_container_lifetime"]
                self.assertIsNone(result["cpu_seconds"]["value"])
                self.assertIsNone(result["memory_peak_bytes"]["value"])
                self.assertIsNone(result['block_io']['wbytes']['value'])

    def test_owned_lifetime_io_errors_stay_unavailable_without_invalidating_cpu(self):
        for corruption in ('missing-at-registration', 'malformed-at-registration', 'regression', 'device-disappears'):
            with self.subTest(corruption=corruption):
                s = self.sampler({'task': {}})
                record, group = self.container(s)
                path = group / 'io.stat'
                if corruption != 'missing-at-registration':
                    path.write_text('malformed\n' if corruption == 'malformed-at-registration' else
                                    '8:0 rbytes=100 wbytes=200 rios=2 wios=3\n')
                self.assertEqual(self.register(s, record)['status'], 'ok')
                path.write_text('8:0 rbytes=99 wbytes=350 rios=4 wios=6\n' if corruption == 'regression' else
                                '' if corruption == 'device-disappears' else
                                '8:0 rbytes=170 wbytes=350 rios=4 wios=6\n')
                result = s.end()['scopes']['task']['owned_container_lifetime']
                self.assertEqual(result['cpu_seconds']['value'], .005)
                self.assertEqual(result['containers'][record['Id']]['completion'], 'final_sample_preserved')
                self.assertIsNone(result['block_io']['wbytes']['value'])

    def test_owned_lifetime_requires_actual_full_id_root_and_live_init(self):
        for path in ("/system.slice/docker-aaaa.scope", "/shared/" + "a" * 64 + "/child", "/shared/work", None):
            with self.subTest(path=path):
                s = self.sampler({"task": {}})
                record, _ = self.container(s)
                actual = self.proc / "201" / "cgroup"
                if path is None:
                    actual.unlink()
                else:
                    actual.write_text("0::" + path + "\n")
                self.assertEqual(self.register(s, record)["status"], "unavailable")
                self.assertIsNone(s.end()["scopes"]["task"]["owned_container_lifetime"]["cpu_seconds"]["value"])

    def test_owned_lifetime_excluded_instrumentation_is_unknown(self):
        for exclusion in ("pid", "pid-without-stat", "child-domain", "own-cgroup"):
            with self.subTest(exclusion=exclusion):
                s = self.sampler({"task": {}}, exclude_pids=[301])
                record, group = self.container(s)
                (group / 'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=2 wios=3\n')
                self.process(301)
                if exclusion in ("pid", "pid-without-stat"):
                    self.group(str(group.relative_to(self.cg)), [201, 301])
                    if exclusion == "pid-without-stat":
                        (self.proc / "301" / "stat").unlink()
                elif exclusion == "child-domain":
                    child = self.group(str(group.relative_to(self.cg)) + "/metrics", [301])
                    s.exclude_cgroups.add(child)
                else:
                    directory = self.proc / str(os.getpid())
                    directory.mkdir(exist_ok=True)
                    (directory / "cgroup").write_text("0::/" + str(group.relative_to(self.cg)) + "\n")
                proof = self.register(s, record)
                self.assertIn("instrumentation", proof["reason"])
                result = s.end()["scopes"]["task"]["owned_container_lifetime"]
                self.assertIsNone(result["cpu_seconds"]["value"])
                self.assertIsNone(result['block_io']['wbytes']['value'])

    def test_owned_lifetime_repeated_registration_cannot_refresh_origin(self):
        s = self.sampler({"task": {}})
        record, _ = self.container(s)
        self.assertEqual(self.register(s, record)["status"], "ok")
        self.assertEqual(self.register(s, record)["status"], "unavailable")
        result = s.end()["scopes"]["task"]["owned_container_lifetime"]
        self.assertIsNone(result["cpu_seconds"]["value"])
        self.assertIn("repeated", result["cpu_seconds"]["reason"])

    def test_owned_lifetime_replaced_inode_and_counter_reset_unknown(self):
        for corruption in ("inode", "cpu-reset", "peak-reset", "instrumentation-arrived"):
            with self.subTest(corruption=corruption):
                s = self.sampler({"task": {}}, exclude_pids=[301])
                record, group = self.container(s)
                (group / 'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=2 wios=3\n')
                self.register(s, record)
                if corruption == "inode":
                    group.rename(self.cg / ("old-" + corruption))
                    self.group(str(group.relative_to(self.cg)), [201])
                elif corruption == "instrumentation-arrived":
                    self.process(301)
                    (group / "cgroup.procs").write_text("201\n301\n")
                else:
                    (group / ("cpu.stat" if corruption == "cpu-reset" else "memory.peak")).write_text(
                        "usage_usec 1\n" if corruption == "cpu-reset" else "1")
                result = s.end()["scopes"]["task"]["owned_container_lifetime"]
                self.assertIsNone(result["cpu_seconds"]["value"])
                self.assertIsNone(result['block_io']['wbytes']['value'])
                self.assertEqual(result["containers"][record["Id"]]["completion"], "incomplete")

    def test_owned_lifetime_init_move_or_pid_reuse_unknown(self):
        for change in ("move", "reuse"):
            with self.subTest(change=change):
                s = self.sampler({"task": {}})
                record, _ = self.container(s)
                self.register(s, record)
                if change == "move":
                    (self.proc / "201" / "cgroup").write_text("0::/outside\n")
                else:
                    self.process(201, birth=1300)
                result = s.end()["scopes"]["task"]["owned_container_lifetime"]
                self.assertIsNone(result["cpu_seconds"]["value"])

    def test_owned_lifetime_final_sample_survives_removal(self):
        s = self.sampler({"task": {}})
        record, group = self.container(s)
        (group / 'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=2 wios=3\n')
        self.register(s, record)
        self.group(str(group.relative_to(self.cg)), [], cpu=24000, peak=64000)
        (group / 'io.stat').write_text('8:0 rbytes=170 wbytes=350 rios=4 wios=6\n')
        final = s.finalize_owned_container(record["Id"])
        self.assertEqual(final["completion"], "final_sample_preserved")
        shutil.rmtree(group)
        s.event("removed")
        result = s.end()["scopes"]["task"]["owned_container_lifetime"]
        self.assertEqual(result["cpu_seconds"]["value"], .024)
        self.assertEqual(result["memory_peak_bytes"]["value"], 64000)
        self.assertEqual(result['block_io']['wbytes']['value'], 350)

    def test_owned_same_id_restart_keeps_separate_full_io_lifetimes(self):
        s = self.sampler({'task': {}})
        record, group = self.container(s)
        record['State']['Running'] = True
        record['Mounts'] = []
        (group / 'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=2 wios=3\n')
        proof = self.register(s, record)
        (group / 'io.stat').write_text('8:0 rbytes=170 wbytes=350 rios=4 wios=6\n')
        s.finalize_owned_container(record['Id'])
        shutil.rmtree(self.proc / '201')
        (group / 'cgroup.procs').write_text('')
        stopped = dict(record, State=dict(Pid=0, Running=False))
        permit = s.permit_owned_restart(record, stopped, dict(passed=True, drained=True,
            container_id=record['Id'], init_pid=201, init_start_ticks=1200,
            cgroup_identity=proof['cgroup_identity']))
        group.rename(self.cg / 'stopped-incarnation')
        restarted, group = self.container(s, pid=202)
        restarted['Created'] = record['Created']
        restarted['Mounts'] = []
        restarted['State']['Running'] = True
        (group / 'io.stat').write_text('8:0 rbytes=30 wbytes=40 rios=1 wios=2\n')
        s.register_restarted_container('task', restarted, 'session-one', permit, matching_container_ids=[record['Id']])
        (group / 'io.stat').write_text('8:0 rbytes=70 wbytes=90 rios=3 wios=4\n')
        result = s.end()['scopes']['task']['owned_container_lifetime']
        self.assertEqual(result['incarnation_count'], 2)
        self.assertEqual(result['block_io']['wbytes']['value'], 440)
        self.assertEqual(sorted(row['block_io']['wbytes']['value'] for row in result['containers'].values()), [90, 350])

    def test_owned_lifetime_disappeared_before_final_retains_evidence_incomplete(self):
        s = self.sampler({"task": {}})
        record, group = self.container(s)
        self.register(s, record)
        shutil.rmtree(group)
        result = s.end()["scopes"]["task"]["owned_container_lifetime"]
        self.assertIsNone(result["cpu_seconds"]["value"])
        retained = result["containers"][record["Id"]]
        self.assertEqual(retained["completion"], "incomplete")
        self.assertEqual(retained["last_observed_native_counters"]["cpu_usage_usec"], 5000)
        self.assertIn("incomplete", retained["cpu_seconds"]["reason"])

    def test_owned_final_read_replacement_between_identity_and_counters_unknown(self):
        s = self.sampler({"task": {}})
        record, group = self.container(s)
        self.register(s, record)
        native_read = Path.read_text
        replaced = []
        def replace_during_read(path, *args, **kwargs):
            result = native_read(path, *args, **kwargs)
            if path == group / "cpu.stat" and not replaced:
                group.rename(self.cg / "prior-incarnation")
                self.group(str(group.relative_to(self.cg)), [201], cpu=6000, peak=64000)
                replaced.append(True)
            return result
        with patch.object(Path, "read_text", replace_during_read):
            final = s.finalize_owned_container(record["Id"])
        self.assertEqual(final["completion"], "incomplete")
        result = s.end()["scopes"]["task"]["owned_container_lifetime"]
        self.assertIsNone(result["cpu_seconds"]["value"])
        self.assertIn("replaced", result["cpu_seconds"]["reason"])

    def test_owned_lifetime_successive_incarnations_add_cpu_keep_peaks_separate(self):
        s = self.sampler({"task": {}})
        first, group = self.container(s)
        self.register(s, first)
        s.finalize_owned_container(first["Id"])
        shutil.rmtree(group)
        second, _ = self.container(s, container_id="b" * 64, pid=202)
        self.register(s, second)
        scopes = s.end()["scopes"]
        for scope in ("task", "combined"):
            result = scopes[scope]["owned_container_lifetime"]
            self.assertEqual(result["cpu_seconds"]["value"], .01)
            self.assertIsNone(result["memory_peak_bytes"]["value"])
            self.assertEqual(len(result["containers"]), 2)
            self.assertTrue(all(r["memory_peak_bytes"]["value"] == 32000 for r in result["containers"].values()))

    def test_unproven_late_domain_has_interval_delta_without_owned_lifetime(self):
        s = self.sampler({"task": {}})
        group = self.group("late", [], cpu=10000)
        (group / 'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=2 wios=3\n')
        s.update_scopes({"task": {"cgroup_paths": [group], "isolated": True}})
        self.group("late", [], cpu=18000)
        result = s.end()["scopes"]["task"]
        self.assertEqual(result["cgroups"][str(group)]["sampled_interval_cpu_seconds"]["value"], .008)
        self.assertIsNone(result["cgroup_cpu_seconds"]["value"])
        self.assertIsNone(result["owned_container_lifetime"]["cpu_seconds"]["value"])
        self.assertIsNone(result['cgroup_block_io']['wbytes']['value'])
        self.assertIsNone(result['owned_container_lifetime']['block_io']['wbytes']['value'])


class StorageTests(unittest.TestCase):
    def test_external_mount_lookup_builds_once_not_per_inode_times_mounts(self):
        import storage_metrics
        operations={'mountpoint_reads':0}
        class Row(dict):
            def __getitem__(self,key):
                if key=='mountpoint':operations['mountpoint_reads']+=1
                return super().__getitem__(key)
        rows=[Row(mount_id='1',mountpoint='/',source='/dev/root')]
        rows.extend(Row(mount_id=str(i+2),mountpoint='/unrelated/mount/'+str(i),source='pool/other') for i in range(128))
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve()
            for i in range(24):(root/str(i)).write_bytes(b'x')
            with patch.object(storage_metrics,'_mount_table',return_value=rows):
                result=collect_tree([root],mount_roots=[root])
            self.assertEqual(result['logical_content_bytes']['value'],24)
            self.assertEqual(result['errors'],[])
            # Includes index setup and both relevant-table consistency checks.
            # Reject the original per-inode scan; no elapsed-time assertion.
            self.assertLessEqual(operations['mountpoint_reads'],9*len(rows))

    def test_mount_identity_longest_ancestor_stable_ties_match_original(self):
        from storage_metrics import mount_identity,_absolute
        rows=[dict(mountpoint='/',mount_id='root'),dict(mountpoint='/a',mount_id='ancestor'),
            dict(mountpoint='/a/b',mount_id='first'),dict(mountpoint='/a//b',mount_id='same-point-later'),
            dict(mountpoint='/ab',mount_id='sibling')]
        def original(raw,mounts):
            path=_absolute(raw)
            matches=[row for row in mounts if path==Path(row['mountpoint']) or Path(row['mountpoint']) in path.parents]
            return max(matches,key=lambda row:len(Path(row['mountpoint']).parts)) if matches else None
        for raw in ('/','/a','/a/b','/a/b/c','/a/../a/b/c','/ab/c','/another'):
            for mounts in (rows,list(reversed(rows)),[],rows[1:]):
                with self.subTest(path=raw,mounts=mounts):self.assertIs(mount_identity(raw,mounts=mounts),original(raw,mounts))

    def test_external_mount_guards_and_reference_accounting_are_preserved(self):
        import storage_metrics
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();nested=root/'nested';nested.mkdir()
            (root/'data').write_bytes(b'abc');os.link(root/'data',nested/'hardlink')
            (root/'alias').symlink_to(nested,target_is_directory=True)
            rows=[dict(mount_id='1',mountpoint='/',source='/dev/root')]
            options=dict(mount_roots=[root],reference_groups={'all':[root]},include_inode_membership=False)
            with patch.object(storage_metrics,'_mount_table',return_value=rows):
                result=collect_tree([root,nested],**options)
            self.assertEqual(result['logical_content_bytes']['value'],6)
            expected=[root,nested,root/'data',root/'alias']
            self.assertEqual(result['inode_allocated_bytes']['value'],sum(path.lstat().st_blocks*512 for path in expected))
            self.assertEqual(result['reference_groups']['all']['logical_content_bytes']['value'],6)
            with patch.object(storage_metrics,'_mount_table',return_value=rows):
                excluded=collect_tree([root],excluded_devices=[root.stat().st_dev],mount_roots=[root])
            self.assertEqual(excluded['unique_inodes']['value'],0)
            nested_rows=[*rows,dict(mount_id='2',mountpoint=str(nested),source='pool/native')]
            with patch.object(storage_metrics,'_mount_table',return_value=nested_rows):
                pruned=collect_tree([root],excluded_mount_sources=['pool/native'],**options)
            self.assertEqual(pruned['logical_content_bytes']['value'],3)
            with patch.object(storage_metrics,'_mount_table',return_value=nested_rows):
                unknown=collect_tree([root],**options)
            self.assertIsNone(unknown['inode_allocated_bytes']['value'])
            self.assertTrue(any('unrecognized nested mount' in error for error in unknown['errors']))
            with patch.object(storage_metrics,'_mount_table',side_effect=[rows,nested_rows]):
                changed=collect_tree([root],**options)
            self.assertIsNone(changed['logical_content_bytes']['value'])
            self.assertIn('external native mount membership changed during boundary walk',changed['errors'])

    def test_exclusion_lookup_matches_original_lexical_path_relations(self):
        from types import SimpleNamespace
        import stat
        from storage_metrics import _absolute
        cases=[('/a/b/file',[]),('/a/b/file',['/a/b/file']),('/a/b/file',['/a']),
            ('/a/b/file',['/']),('/a/b/file',['/a/b/files']),('/a/b/file',['/a/bb']),
            ('/a/b/../b/file',['/a/./b']),('relative/a/file',['relative/a']),
            ('relative/a/file',['relative/ab']),('./relative/a/file',['./relative/a/file']),
            ('/a/link/../file',['/a/file']),('/a/link/file',['/other/target'])]
        info=SimpleNamespace(st_dev=1,st_ino=2,st_mode=stat.S_IFREG|0o644,st_size=7,st_blocks=1)
        for raw,excluded in cases:
            with self.subTest(path=raw,excluded=excluded),patch.object(Path,'lstat',return_value=info):
                path=_absolute(raw);excludes={_absolute(item) for item in excluded}
                old=any(path==item or item in path.parents for item in excludes)
                result=collect_tree([raw],exclude_paths=excluded)
                self.assertEqual(result['logical_content_bytes']['value'],0 if old else 7)
                self.assertEqual(result['unique_inodes']['value'],0 if old else 1)
                self.assertEqual(result['errors'],[])
        from unittest.mock import PropertyMock
        with patch.object(Path,'lstat',return_value=info),patch.object(Path,'parents',new_callable=PropertyMock,
                side_effect=AssertionError('empty excludes must not construct ancestors')):
            self.assertEqual(collect_tree(['/a/file'])['logical_content_bytes']['value'],7)

    def test_large_disjoint_excludes_use_hash_membership_not_pairwise_path_comparisons(self):
        import storage_metrics
        operations=dict(equal=0,hash=0)
        class CountedPath(type(Path())):
            def __eq__(self,other):
                operations['equal']+=1
                return super().__eq__(other)
            def __hash__(self):
                operations['hash']+=1
                return super().__hash__()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'candidate';root.mkdir()
            for index in range(12):(root/str(index)).write_bytes(b'x')
            excludes=[Path(directory)/'cas'/str(index) for index in range(2048)]
            with patch.object(storage_metrics,'_absolute',side_effect=lambda path:CountedPath(os.path.abspath(path))):
                result=collect_tree([root],exclude_paths=excludes)
            self.assertEqual(result['logical_content_bytes']['value'],12)
            # Count actual equality/hash primitives in the real walk, including
            # exclusion-set construction. This deterministic bound admits O(E+D*F)
            # work and rejects the old E*F comparisons; no wall-clock threshold.
            depth=len(root.parts)+1;visited=13
            self.assertLessEqual(operations['equal'],visited*depth)
            self.assertLessEqual(operations['hash'],len(excludes)+visited*(depth+12))

    def test_exclusion_optimization_preserves_prune_root_patterns_and_link_accounting(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'keep').mkdir();(root/'skip').mkdir();(root/'pruned').mkdir()
            (root/'keep/data').write_bytes(b'abc');os.link(root/'keep/data',root/'keep/hardlink')
            (root/'keep/@nested').write_bytes(b'z')
            (root/'skip/data').write_bytes(b'excluded');(root/'pruned/data').write_bytes(b'pruned')
            (root/'@root').write_bytes(b'root pattern');(root/'alias').symlink_to(root/'skip',target_is_directory=True)
            result=collect_tree([root],exclude_paths=[root/'skip',root/'skip/data'],
                prune_paths=[root/'pruned'],root_excludes=['@*'])
            observed=[root,root/'keep',root/'keep/data',root/'keep/@nested',root/'alias']
            self.assertEqual(result['logical_content_bytes']['value'],7)
            self.assertEqual(result['inode_allocated_bytes']['value'],sum(path.lstat().st_blocks*512 for path in observed))
            self.assertEqual(result['unique_inodes']['value'],len(observed))
            # Explicit roots retain the existing prune exemption.
            self.assertEqual(collect_tree([root/'pruned'],prune_paths=[root/'pruned'])['logical_content_bytes']['value'],6)

    def partitions(self, root):
        base, controller, scope = root / "base", root / "controller", root / "scope"
        for path in (base / "lower", base / "upper", base / "sidecar", controller, scope): path.mkdir(parents=True)
        pointer = base / ".agentfs-state"; pointer.write_text(str(base / "upper") + "\n")
        return {"roots": {"base": [base], "controller": [controller], "scope_control": [scope]},
                "active_upper_pointer": pointer}

    def test_native_partitions_share_scan_and_track_actual_active_upper_transition(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); declaration = self.partitions(root)
            base = declaration["roots"]["base"][0]
            (base / "upper/file").write_bytes(b"old frozen" * 1024)
            sampler = StorageSampler([base], [base, root / "controller", root / "scope"],
                                     storage_partitions=declaration, isolated_domain=True)
            before = sampler.begin()["allocated_domain"]["native_partitions"]
            self.assertEqual(before["subsets"]["frozen_layers_bytes"]["value"], 0)
            (base / "u1").mkdir(); (base / "u1/large-active").write_bytes(b"x" * 65536)
            declaration["active_upper_pointer"].write_text(str(base / "u1") + "\n")
            after = sampler.end()["final"]["allocated_domain"]
            partitions = after["native_partitions"]
            expected = collect_tree([base / "upper"])["inode_allocated_bytes"]["value"]
            self.assertEqual(partitions["subsets"]["frozen_layers_bytes"]["value"], expected)
            self.assertEqual(partitions["active_upper_proof"]["path"], str(base / "u1"))
            self.assertTrue(partitions["active_upper_proof"]["qualified"])
            self.assertEqual(sum(part["inode_allocated_bytes"]["value"] for part in partitions["components"].values()),
                             after["inode_allocated_bytes"]["value"])

    def test_cross_partition_hardlink_invalidates_only_decomposition_not_union(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); declaration = self.partitions(root)
            base = declaration["roots"]["base"][0]
            (base / "upper/data").write_bytes(b"x" * 8192)
            os.link(base / "upper/data", root / "controller/shared")
            roots = [base, root / "controller", root / "scope"]
            ordinary = collect_tree(roots)
            result = collect_tree(roots, storage_partitions=declaration)
            self.assertEqual(result["inode_allocated_bytes"], ordinary["inode_allocated_bytes"])
            self.assertFalse(result["native_partitions"]["additive_safe"])
            self.assertIsNone(result["native_partitions"]["components"]["base"]["inode_allocated_bytes"]["value"])
            self.assertEqual(result["native_partitions"]["shared_inode_count"]["value"], 1)

    def contradicting(self, aliases, extra_blocks=8):
        """Path.lstat reporting more blocks for each alias than its first sighting."""
        from types import SimpleNamespace
        actual = Path.lstat
        def lstat(path):
            info = actual(path)
            if path not in aliases:
                return info
            fields = {name:getattr(info,name) for name in dir(info) if name.startswith('st_')}
            return SimpleNamespace(**dict(fields, st_blocks=info.st_blocks+extra_blocks))
        return patch.object(Path, 'lstat', lstat)

    def test_rejected_boundary_records_changed_inode_sightings_without_changing_rejection(self):
        # W4 timing 71: a begin boundary was rejected for an inode whose
        # st_blocks differed between two sightings, and no receipt said which.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); declaration = self.partitions(root)
            base = declaration['roots']['base'][0]
            original = base/'upper/data'; alias = root/'controller/shared'
            original.write_bytes(b'x'*8192); os.link(original, alias)
            info = original.stat()
            roots = [base, root/'controller', root/'scope']
            modes = ({}, dict(include_inode_membership=False), dict(storage_partitions=declaration),
                dict(reference_groups={'base':[base],'controller':[root/'controller']},include_inode_membership=False))
            expected = collect_tree(roots)['inode_allocated_bytes']['value']
            for options in modes:
                with self.subTest(options=options):
                    plain = collect_tree(roots, **options)
                    self.assertNotIn('inode_allocation_changes', plain)
                    self.assertEqual(plain['inode_allocated_bytes']['value'], expected)
                    with self.contradicting({alias}):
                        result = collect_tree(roots, **options)
                    message = 'inode allocation changed within boundary snapshot'
                    self.assertEqual(result['errors'], [message])
                    for name in ('inode_allocated_bytes', 'logical_content_bytes', 'unique_inodes'):
                        self.assertIsNone(result[name]['value'])
                        self.assertEqual(result[name]['reason'], message)
                    detail = result['inode_allocation_changes']
                    self.assertEqual({key:detail[key] for key in ('total', 'recorded', 'limit')},
                                     dict(total=1, recorded=1, limit=32))
                    self.assertEqual(detail['changes'], [dict(device=info.st_dev, inode=info.st_ino,
                        before=dict(root=str(base), path='upper/data', type='regular', st_size=8192,
                                    st_blocks=info.st_blocks, st_nlink=2),
                        after=dict(root=str(root/'controller'), path='shared', type='regular', st_size=8192,
                                   st_blocks=info.st_blocks+8, st_nlink=2))])
            with self.contradicting({alias}):
                initial = StorageSampler([base], roots, storage_partitions=declaration, isolated_domain=True).begin()
            self.assertEqual(initial['allocated_domain']['inode_allocation_changes']['changes'][0]['after']['path'], 'shared')
            self.assertEqual(initial['per_run']['total_retained_bytes']['reason'], message)
            self.assertNotIn('inode_allocation_changes', initial['logical_tree'])

    def test_changed_inode_detail_is_bounded_and_keeps_total(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); first, second = root/'first', root/'second'
            first.mkdir(); second.mkdir()
            aliases = set()
            for index in range(40):
                (first/str(index)).write_bytes(b'x'*4096); os.link(first/str(index), second/str(index))
                aliases.add(second/str(index))
            with self.contradicting(aliases):
                result = collect_tree([first, second])
            detail = result['inode_allocation_changes']
            self.assertEqual((detail['total'], detail['recorded'], len(detail['changes'])), (40, 32, 32))
            self.assertEqual(len(result['errors']), 40)
            self.assertTrue(all(change['before']['root'] == str(first) and change['after']['root'] == str(second)
                                and change['before']['path'] == change['after']['path'] for change in detail['changes']))

    def test_unrejected_boundary_has_no_changed_inode_detail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); declaration = self.partitions(root)
            base = declaration['roots']['base'][0]
            (base/'upper/data').write_bytes(b'x'*8192); os.link(base/'upper/data', root/'controller/shared')
            roots = [base, root/'controller', root/'scope']
            sampler = StorageSampler([base], roots, storage_partitions=declaration, isolated_domain=True)
            sampler.begin(); report = sampler.end()
            self.assertEqual(report['initial']['allocated_domain']['inode_allocated_bytes']['status'], 'ok')
            self.assertNotIn('inode_allocation_changes', json.dumps(report))
            self.assertEqual(set(collect_tree(roots)), {'logical_content_bytes', 'inode_allocated_bytes', 'unique_inodes',
                'roots', 'root_namespace_excludes', 'errors', 'accounting', 'exclusive_physical_bytes'})

    def test_missing_or_raced_active_pointer_only_invalidates_frozen_subset(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); declaration = self.partitions(root)
            base = declaration["roots"]["base"][0]; roots = [base, root / "controller", root / "scope"]
            declaration["active_upper_pointer"].unlink()
            result = collect_tree(roots, storage_partitions=declaration)
            self.assertEqual(result["inode_allocated_bytes"]["status"], "ok")
            self.assertIsNone(result["native_partitions"]["subsets"]["frozen_layers_bytes"]["value"])
            declaration["active_upper_pointer"].write_text(str(base / "upper") + "\n")
            (base / "u1").mkdir()
            actual = os.scandir; switched = False
            def changing(path):
                nonlocal switched
                if Path(path) == base and not switched:
                    switched = True; declaration["active_upper_pointer"].write_text(str(base / "u1") + "\n")
                return actual(path)
            with patch("storage_metrics.os.scandir", changing):
                result = collect_tree(roots, storage_partitions=declaration)
            self.assertEqual(result["inode_allocated_bytes"]["status"], "ok")
            self.assertIsNone(result["native_partitions"]["subsets"]["frozen_layers_bytes"]["value"])

    def test_agentsfs_timeline_exclusion_retains_required_controller_metadata(self):
        import importlib.util
        path=TRACE.parents[2]/'baseline/harness/adapter_agentsfs.py'
        spec=importlib.util.spec_from_file_location('resource_test_original_native_adapter',path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        RegenFS=module.RegenFS
        with tempfile.TemporaryDirectory() as directory:
            adapter = RegenFS({}, Path(directory) / "backend")
            adapter.workspace.mkdir(parents=True)
            for root in adapter.storage_paths:
                root.mkdir(parents=True)
            generations = adapter.state / "generations"
            generations.mkdir()
            (generations / "1.json").write_text('{"generation": 1, "committed_routes": []}')
            (adapter.state / "controller-state.json").write_text('{"recovery": "required"}')
            timeline = adapter.state / "service-events.jsonl"
            timeline.write_bytes(b"x" * (1024 * 1024))
            self.assertEqual([timeline], adapter.storage_excluded_paths)
            sampler = StorageSampler([adapter.workspace], adapter.storage_paths,
                                     exclude_paths=adapter.storage_excluded_paths)
            initial = sampler.begin()
            required_bytes = sum(path.stat().st_size for path in generations.iterdir())
            required_bytes += (adapter.state / "controller-state.json").stat().st_size
            self.assertEqual(required_bytes, initial["allocated_domain"]["logical_content_bytes"]["value"])
            before_allocated=initial['allocated_domain']['inode_allocated_bytes']['value']
            # Appending instrumentation changes no retained-state accounting.
            with timeline.open("ab") as stream:
                stream.write(b"y" * (1024 * 1024))
            report = sampler.end()
            final = report['final']
            self.assertEqual(required_bytes,final['allocated_domain']['logical_content_bytes']['value'])
            self.assertEqual(before_allocated,final['allocated_domain']['inode_allocated_bytes']['value'])
            self.assertEqual(0, report["inode_allocated_delta_bytes"]["value"])
            self.assertEqual([str(timeline)], report["excluded_paths"])

    def test_sparse_hardlink_overlapping_roots_symlink_and_exclusions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / "file"
            with file.open("wb") as handle:
                handle.truncate(1024 * 1024)
            os.link(file, root / "hardlink")
            (root / "cycle").symlink_to(root, target_is_directory=True)
            (root / "metrics.log").write_text("instrumentation")
            result = collect_tree([root, file], exclude_paths=[root / "metrics.log"])
            self.assertEqual(result["logical_content_bytes"]["value"], 2 * 1024 * 1024)
            expected = sum(p.lstat().st_blocks * 512 for p in (root, file, root / "cycle"))
            self.assertEqual(result["inode_allocated_bytes"]["value"], expected)
            self.assertIsNone(result["exclusive_physical_bytes"]["value"])

    def test_missing_tree_does_not_publish_partial_total(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "file").write_text("hello")
            result = collect_tree([root, root / "missing"])
            self.assertEqual(result["logical_content_bytes"]["status"], "unavailable")
            self.assertIsNone(result["inode_allocated_bytes"]["value"])

    def test_timing_event_no_tree_or_zfs_calls_and_backend_unknown_state(self):
        with tempfile.TemporaryDirectory() as directory:
            s = StorageSampler([directory], [directory])
            s.begin()
            with patch("storage_metrics.collect_tree", side_effect=AssertionError("timing scan")), patch("storage_metrics.collect_zfs", side_effect=AssertionError("timing ZFS query")):
                event = s.event("save", {"depth": 2, "retention": {"retained": 2}})
            self.assertFalse(event["tree_scan_performed"])
            self.assertIsNone(event["backend_state"]["gc"]["value"])
            report = s.end()
            self.assertEqual(report["inode_allocated_delta_bytes"]["value"], 0)
            self.assertIsNone(report["isolated_domain_inode_allocated_delta_bytes"]["value"])
            self.assertEqual(report, s.end())

    def test_events_do_not_scan_and_boundaries_keep_signed_isolated_delta(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "data"
            file.write_bytes(b"x" * 8192)
            s = StorageSampler([directory], [directory], isolated_domain=True)
            s.begin({"depth": 1, "retention": 1, "gc": "idle"})
            self.assertFalse(s.event("save")["tree_scan_performed"])
            file.unlink()
            report = s.end({"depth": 0, "retention": 0, "gc": "completed"})
            self.assertEqual(report["logical_content_delta_bytes"]["value"], -8192)
            self.assertLess(report["isolated_domain_inode_allocated_delta_bytes"]["value"], 0)

    def test_zfs_native_separate_strict_numeric_properties_and_command(self):
        def runner(args, **kwargs):
            self.assertEqual(args[-1], "pool/run")
            self.assertIn("-Hp", args)
            self.assertTrue(kwargs["check"])
            return subprocess.CompletedProcess(args, 0, "\n".join(f"{p}\t{100 + i}" for i, p in enumerate(ZFS_PROPERTIES)))
        result = collect_zfs("pool/run", runner=runner)
        self.assertEqual(result["properties"]["used"]["value"], 100)
        self.assertIsNone(result["exclusive_physical_bytes"]["value"])
        incomplete = collect_zfs("pool/run", runner=lambda *a, **k: subprocess.CompletedProcess(a, 0, "used\t-\n"))
        self.assertTrue(all(v["value"] is None for v in incomplete["properties"].values()))
        failed = collect_zfs("pool/run", runner=lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("zfs")))
        self.assertTrue(all(v["status"] == "unavailable" for v in failed["properties"].values()))
        with self.assertRaises(ValueError):
            collect_zfs("-invalid")

    def test_zfs_boundary_counts_writes_not_yet_in_a_synced_txg(self):
        # ZFS publishes space properties when a transaction group syncs. CRAB
        # copies the image rootfs into a fresh dataset seconds before begin:
        # W2 row 43 read begin used 24576 while its first snapshot, before
        # any tool, had 181549568 written since creation.
        pool = dict(synced=0, dirty=0)
        def runner(args, **kwargs):
            if list(args[:2]) == ["zpool", "sync"]:
                self.assertEqual(list(args[2:]), ["pool"])
                self.assertTrue(kwargs["check"])
                pool["synced"] += pool["dirty"]
                pool["dirty"] = 0
                return subprocess.CompletedProcess(args, 0, "")
            self.assertEqual(list(args[:2]), ["zfs", "get"])
            return subprocess.CompletedProcess(args, 0, "\n".join(f"{p}\t{pool['synced']}" for p in ZFS_PROPERTIES))
        with tempfile.TemporaryDirectory() as directory:
            s = StorageSampler([directory], [directory], isolated_domain=True, zfs_dataset="pool/run", zfs_runner=runner,
                               zfs_sync_timeout_s=600)
            pool["dirty"] = 1000  # the rootfs copy, still in the open transaction group
            self.assertEqual(s.begin()["zfs"]["properties"]["used"]["value"], 1000)
            pool["dirty"] = 250  # the run's last writes
            report = s.end()
            self.assertEqual(report["final"]["zfs"]["properties"]["used"]["value"], 1250)
            self.assertEqual(report["isolated_domain_zfs_delta_bytes"]["used"]["value"], 250)
        # A boundary whose pool did not sync is not a measurement.
        def unsynced(args, **kwargs):
            if list(args[:2]) == ["zpool", "sync"]:
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0, "\n".join(f"{p}\t1" for p in ZFS_PROPERTIES))
        failed = collect_zfs("pool/run", runner=unsynced, sync_pool=True, sync_timeout_s=600)
        self.assertTrue(all(v["status"] == "unavailable" for v in failed["properties"].values()))
        # Snapshot queries (fixed at creation) keep their single command.
        self.assertEqual(collect_zfs("pool/run@one", runner=unsynced)["properties"]["used"]["value"], 1)

    def test_zfs_boundary_sync_takes_the_callers_bound_not_a_fixed_120_s(self):
        # W4a timing row 14 (CRAB x ripgrep, slow disk): the begin
        # `zpool sync` wrote back the rootfs preparation had just copied for more
        # than the former fixed 120 s, so begin lost its properties and the row
        # its per_run_growth; on the same row synced in 13.7 s (w4j
        # ). The sync is outside the measured window; the caller gives
        # it the harness's preparation bound.
        needed = 130  # seconds this sync takes: past 120 s, within the bound
        calls = []
        def slow_sync(args, **kwargs):
            if list(args[:2]) == ["zpool", "sync"]:
                calls.append(kwargs["timeout"])
                if kwargs["timeout"] is not None and kwargs["timeout"] < needed:
                    raise subprocess.TimeoutExpired(args, kwargs["timeout"])
                return subprocess.CompletedProcess(args, 0, "")
            return subprocess.CompletedProcess(args, 0, "\n".join(f"{p}\t7" for p in ZFS_PROPERTIES))
        with tempfile.TemporaryDirectory() as directory:
            s = StorageSampler([directory], [directory], isolated_domain=True, zfs_dataset="pool/run", zfs_runner=slow_sync,
                               zfs_sync_timeout_s=600)
            used = s.begin()["zfs"]["properties"]["used"]
        self.assertEqual((used["status"], used["value"], calls), ("ok", 7, [600]))
        # Past the bound, or with no bound declared, the boundary is unavailable
        # with a reason that names it; never a stale or zero value.
        late = collect_zfs("pool/run", runner=slow_sync, sync_pool=True, sync_timeout_s=60)["properties"]["used"]
        self.assertEqual((late["status"], late["value"]), ("unavailable", None))
        self.assertIn("timed out after 60 seconds", late["reason"])
        unbounded = collect_zfs("pool/run", runner=slow_sync, sync_pool=True)["properties"]["used"]
        self.assertEqual((unbounded["status"], unbounded["value"]), ("unavailable", None))
        self.assertIn("bound not declared", unbounded["reason"])
        self.assertEqual(calls, [600, 60])

    def test_zfs_isolated_initial_final_deltas_do_not_add_inode_bytes(self):
        counter = [100]
        def runner(*args, **kwargs):
            value = counter[0]
            return subprocess.CompletedProcess(args, 0, "\n".join(f"{p}\t{value}" for p in ZFS_PROPERTIES))
        with tempfile.TemporaryDirectory() as directory:
            s = StorageSampler([directory], [directory], isolated_domain=True, zfs_dataset="pool/run", zfs_runner=runner,
                               zfs_sync_timeout_s=600)
            s.begin()
            counter[0] = 250
            report = s.end()
            self.assertEqual(report["isolated_domain_zfs_delta_bytes"]["used"]["value"], 150)
            self.assertEqual(report["isolated_domain_inode_allocated_delta_bytes"]["value"], 0)

    def test_zfs_boundary_records_its_pool_sync_outcome_and_duration(self):
        # CRAB's begin `zpool sync` was the only boundary flush and left no record
        # of its own; it now sits beside every other method's storage_flush.
        def runner(args, **kwargs):
            if list(args[:2]) == ["zpool", "sync"]:
                return subprocess.CompletedProcess(args, 0, "")
            return subprocess.CompletedProcess(args, 0, "\n".join(f"{p}\t1" for p in ZFS_PROPERTIES))
        synced = collect_zfs("pool/run", runner=runner, sync_pool=True, sync_timeout_s=600)["pool_sync"]
        self.assertEqual((synced["status"], synced["pool"], synced["bound_s"], synced["command"]),
                         ("ok", "pool", 600, "zpool sync"))
        self.assertIsInstance(synced["wall_ns"], int)
        def late(args, **kwargs):
            if list(args[:2]) == ["zpool", "sync"]:
                raise subprocess.TimeoutExpired(args, kwargs["timeout"])
            return runner(args, **kwargs)
        failed = collect_zfs("pool/run", runner=late, sync_pool=True, sync_timeout_s=60)["pool_sync"]
        self.assertEqual(failed["status"], "unavailable")
        self.assertIn("timed out after 60 seconds", failed["reason"])
        self.assertIsInstance(failed["wall_ns"], int)
        unbounded = collect_zfs("pool/run", runner=runner, sync_pool=True)["pool_sync"]
        self.assertEqual((unbounded["status"], unbounded["wall_ns"]), ("unavailable", None))
        self.assertIn("bound not declared", unbounded["reason"])
        # A query that syncs nothing (a snapshot's fixed counters) records no sync.
        self.assertNotIn("pool_sync", collect_zfs("pool/run@one", runner=runner))

    def test_every_method_begin_boundary_flushes_its_own_filesystem_once_under_the_bound(self):
        # Only CRAB's begin boundary flushed (zpool sync): the copied task tree of
        # NoCP, BranchFS, ContextFS, DeltaFS-core and RegenFS stayed dirty and was
        # written back inside their measured tools. Every begin now syncfs-flushes
        # each filesystem holding the method's retained roots, once per superblock.
        calls = []
        def storage(args, **kwargs):
            calls.append((list(args), kwargs["timeout"]))
            return subprocess.CompletedProcess(args, 0, "")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            live, store = root / "live", root / "store"
            live.mkdir(); store.mkdir()
            (live / "copied").write_bytes(b"x" * 4096)
            sampler = StorageSampler([live], [live, store], isolated_domain=True,
                                     boundary_flush_timeout_s=600, storage_runner=storage)
            begin = sampler.begin()
            flush = begin["storage_flush"]
            self.assertEqual(flush["status"], "ok")
            self.assertEqual([command for command, _ in calls], [["sync", "--file-system", str(live)]])
            self.assertTrue(0 < calls[0][1] <= 600)
            self.assertEqual([(row["device"], row["status"]) for row in flush["filesystems"]],
                             [(os.stat(live).st_dev, "ok")])
            self.assertEqual(flush["bound_s"], 600)
            self.assertIsInstance(flush["wall_ns"], int)
            # The boundary still measures, and its collection time includes the flush.
            self.assertEqual(begin["per_run"]["total_retained_bytes"]["status"], "ok")
            self.assertGreaterEqual(begin["collection_wall_ns"], flush["wall_ns"])
            report = sampler.end()
        self.assertEqual(len(calls), 1)  # the end boundary flushes nothing
        self.assertNotIn("storage_flush", report["final"])
        self.assertEqual(report["initial"]["storage_flush"], flush)

    def test_begin_flush_leaves_zfs_to_its_zpool_sync_and_never_syncs_a_fuse_view(self):
        from types import SimpleNamespace
        import stat as stat_module
        from storage_metrics import flush_filesystems
        devices = {"/row/store": 1, "/row/rootfs": 2, "/row/view": 3, "/row/again": 1}
        def lstat(path):
            return SimpleNamespace(st_mode=stat_module.S_IFDIR | 0o755, st_dev=devices[str(path)])
        mounts = [dict(mountpoint="/row", filesystem="ext4", source="/dev/vdb"),
                  dict(mountpoint="/row/rootfs", filesystem="zfs", source="pool/run"),
                  dict(mountpoint="/row/view", filesystem="fuse.branchfs", source="branchfs")]
        calls = []
        def runner(args, **kwargs):
            calls.append(list(args))
            return subprocess.CompletedProcess(args, 0, "")
        roots = ["/row/store", "/row/rootfs", "/row/view", "/row/again"]
        with patch("storage_metrics.os.lstat", side_effect=lstat):
            record = flush_filesystems(roots, timeout_s=600, runner=runner, mounts=mounts, zpool_synced=True)
            self.assertEqual(calls, [["sync", "--file-system", "/row/store"]])
            self.assertEqual([(row["filesystem"], row["status"]) for row in record["filesystems"]],
                             [("ext4", "ok"), ("zfs", "covered_by_zpool_sync"), ("fuse.branchfs", "not_flushed_fuse_view")])
            self.assertEqual(record["status"], "ok")
            # Without a zpool sync a ZFS filesystem gets its syncfs like any other.
            calls.clear()
            flush_filesystems(roots, timeout_s=600, runner=runner, mounts=mounts)
            self.assertEqual(calls, [["sync", "--file-system", "/row/store"], ["sync", "--file-system", "/row/rootfs"]])

    def test_a_failed_or_undeclared_begin_flush_is_recorded_and_the_boundary_still_measures(self):
        from storage_metrics import flush_filesystems
        def late(args, **kwargs):
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        with tempfile.TemporaryDirectory() as directory:
            begin = StorageSampler([directory], [directory], isolated_domain=True,
                                   boundary_flush_timeout_s=5, storage_runner=late).begin()
            self.assertEqual(begin["storage_flush"]["status"], "unavailable")
            self.assertIn("timed out", begin["storage_flush"]["filesystems"][0]["reason"])
            self.assertEqual(begin["per_run"]["total_retained_bytes"]["status"], "ok")
            undeclared = flush_filesystems([directory], timeout_s=None, runner=late)
            self.assertEqual((undeclared["status"], undeclared["reason"]), ("unavailable", "boundary flush bound not declared"))
            missing = flush_filesystems([Path(directory) / "absent"], timeout_s=5, runner=late)
            self.assertEqual(missing["filesystems"][0]["status"], "unavailable")
            self.assertIn("root unavailable", missing["filesystems"][0]["reason"])
            # A direct sampler user that declares no flush gets an explicit record, not silence.
            self.assertEqual(StorageSampler([directory], [directory]).begin()["storage_flush"]["status"], "not_requested")

    def test_begin_records_the_storage_configuration_with_read_only_commands(self):
        # Reports carried only space counters: whether CRAB's pool compressed or
        # deduplicated its bytes, or how the ext4 row disk was mounted, was not recorded.
        commands = []
        configured = dict(compression="off", compressratio="1.00x", dedup="off", recordsize="131072", atime="on",
                          relatime="on", sync="standard", xattr="sa", primarycache="all")
        def storage(args, **kwargs):
            commands.append(list(args))
            if list(args[:2]) == ["zfs", "get"]:
                self.assertEqual((args[-2], args[-1]), (",".join(configured), "pool/run"))
                return subprocess.CompletedProcess(args, 0, "".join(f"{name}\t{value}\t{'local' if name != 'compressratio' else '-'}\n"
                                                                    for name, value in configured.items()))
            self.assertEqual(list(args), ["zpool", "get", "-Hp", "-o", "property,value,source", "ashift", "pool"])
            return subprocess.CompletedProcess(args, 0, "ashift\t12\tlocal\n")
        def counters(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, "".join(f"{p}\t1\n" for p in ZFS_PROPERTIES))
        with tempfile.TemporaryDirectory() as directory:
            mounts = [dict(mount_id="1", device="8:16", root="/", mountpoint=directory, filesystem="ext4", source="/dev/vdb",
                           mount_options=["rw", "relatime"], super_options=["rw", "errors=remount-ro"])]
            with patch("storage_metrics._mount_table", return_value=mounts):
                sampler = StorageSampler([directory], [directory], isolated_domain=True, zfs_dataset="pool/run",
                                         zfs_runner=counters, zfs_sync_timeout_s=600, record_configuration=True,
                                         storage_runner=storage)
                configuration = sampler.begin()["storage_configuration"]
                final = sampler.end()["final"]
                ext4 = StorageSampler([directory], [directory], record_configuration=True).begin()["storage_configuration"]
        disk, = configuration["filesystems"]
        self.assertEqual((disk["filesystem"], disk["source"], disk["mount_options"], disk["super_options"]),
                         ("ext4", "/dev/vdb", ["rw", "relatime"], ["rw", "errors=remount-ro"]))
        zfs = configuration["zfs"]
        self.assertEqual((zfs["status"], zfs["dataset"], zfs["pool"]), ("ok", "pool/run", "pool"))
        self.assertEqual(zfs["dataset_properties"]["values"], configured)
        self.assertEqual(zfs["dataset_properties"]["sources"]["compression"], "local")
        self.assertEqual(zfs["pool_properties"]["values"], dict(ashift="12"))
        self.assertTrue(all(command[:2] in (["zfs", "get"], ["zpool", "get"]) for command in commands))
        self.assertNotIn("storage_configuration", final)  # recorded once, at begin
        self.assertNotIn("zfs", ext4)  # an ext4 method has mount options only
        self.assertEqual(ext4["filesystems"][0]["mount_options"], ["rw", "relatime"])
        # Output that is not exactly the requested properties stays unavailable, never guessed.
        from storage_metrics import storage_configuration
        odd = storage_configuration([], zfs_dataset="pool/run",
                                    runner=lambda args, **kwargs: subprocess.CompletedProcess(args, 0, "used\t1\t-\n"))
        self.assertEqual((odd["zfs"]["status"], odd["zfs"]["dataset_properties"]["status"]), ("unavailable", "unavailable"))


class WorkingDiskIOTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.disk = self.root / 'sys/block/vdb'
        self.disk.mkdir(parents=True)
        self.proc = self.root / 'proc'
        (self.proc / 'sys/kernel/random').mkdir(parents=True)
        (self.proc / 'self').mkdir()
        (self.proc / 'sys/kernel/random/boot_id').write_text('234275e4-5821-44c1-a531-f981d54a5532')
        (self.disk / 'serial').write_text('afseval-0123456789ab')
        (self.disk / 'dev').write_text('252:16')
        (self.disk / 'size').write_text('4096')
        (self.disk / 'stat').write_text('10 0 20 0 30 0 40 0 1 0 0 0 0 0 0')
        (self.proc / 'self/mountinfo').write_text('44 22 252:16 / /mnt/experiment rw - ext4 /dev/vdb rw\n')
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)
        self.receipt = self.state / 'afseval-0123456789ab.json'
        self.record = dict(owner='agentsfs-eval-disk-guest-v1',state='formatted',serial='afseval-0123456789ab',
            bytes=2097152,mountpoint='/mnt/experiment',initial_major_minor='252:16',uuid='407f3e45-79bc-4377-9c3c-ff6f9bdfb90b')
        self.save_receipt()
        self.dev = self.root / 'dev'
        (self.dev / 'disk/by-uuid').mkdir(parents=True)
        (self.dev / 'vdb').touch()
        (self.dev / 'disk/by-uuid' / self.record['uuid']).symlink_to('../../vdb')

    def save_receipt(self):
        self.receipt.write_text(json.dumps(self.record))
        self.receipt.chmod(0o600)

    def observer(self, **kwargs):
        import resource_metrics
        self.assertTrue(hasattr(resource_metrics, 'WorkingDiskIO'), 'common working disk producer missing')
        return resource_metrics.WorkingDiskIO(system='Linux',sys_root=self.root/'sys',proc_root=self.proc,
            state_root=self.state,dev_root=self.dev,**kwargs)

    def delta(self, before, after):
        from resource_metrics import working_disk_io_delta
        return working_disk_io_delta(before,after,begin_ns=before.get('sampled_monotonic_ns'),
            end_ns=after.get('sampled_monotonic_ns'))

    def test_native_sectors_use_512_bytes_and_ignore_inflight_and_extra_tails(self):
        observer = self.observer()
        before = observer.sample()
        (self.disk/'stat').write_text('12 0 23 0 35 0 47 0 0 0 0 3 4 5 6 7 8')
        result = self.delta(before, observer.sample())
        self.assertEqual({k:result[k]['value'] for k in ('read_bytes','write_bytes','read_ops','write_ops')},
            dict(read_bytes=1536,write_bytes=3584,read_ops=2,write_ops=5))
        self.assertEqual(before['raw_stat'][8],1)
        self.assertEqual(result['read_bytes']['status'],'ok')
        self.assertIn('vdb',result['read_bytes']['scope'])

    def test_explicit_zero_is_valid_without_task_attribution(self):
        observer = self.observer()
        result = self.delta(observer.sample(),observer.sample())
        self.assertEqual(result['write_bytes']['value'],0)
        self.assertEqual(result['write_ops']['status'],'ok')

    def test_unproven_vm_and_mismatched_receipts_never_read_disk_stat(self):
        for field,value in (('owner','other'),('state','formatting'),('serial','afseval-ffffffffffff'),
                ('bytes',2097664),('initial_major_minor','252:0'),('uuid','not-a-uuid'),('uuid','00000000-0000-0000-0000-000000000000'),('mountpoint','/')):
            with self.subTest(field=field):
                old=self.record[field];self.record[field]=value;self.save_receipt()
                observer=self.observer()
                (self.disk/'stat').unlink(missing_ok=True)
                result=observer.sample()
                self.assertIsNone(result['raw_stat'])
                self.assertTrue(result['reason'])
                self.record[field]=old;self.save_receipt()
        self.receipt.unlink()
        self.assertIsNone(self.observer().sample()['raw_stat'])

    def test_malformed_regressed_and_replaced_device_endpoints_are_unavailable(self):
        for change in ('short','negative','nonnumeric','regression','serial','dev','size','boot','inode'):
            with self.subTest(change=change):
                self.setUp()
                observer=self.observer();before=observer.sample()
                if change in ('short','negative','nonnumeric','regression'):
                    (self.disk/'stat').write_text(dict(short='1 2',negative='-1 0 20 0 30 0 40 0 1 0 0',
                        nonnumeric='x 0 20 0 30 0 40 0 1 0 0',regression='9 0 20 0 30 0 40 0 1 0 0')[change])
                elif change=='inode':
                    self.disk.rename(self.disk.with_name('old'));self.disk.mkdir()
                    for name in ('stat','serial','size','dev'):
                        (self.disk/name).write_text((self.disk.with_name('old')/name).read_text())
                else:
                    path = self.proc/'sys/kernel/random/boot_id' if change=='boot' else self.disk/change
                    path.write_text(dict(boot='f981d54a-5821-44c1-a531-234275e45532',serial='afseval-ffffffffffff',dev='252:0',size='8192')[change])
                result=self.delta(before,observer.sample())
                self.assertIsNone(result['read_bytes']['value'])
                self.assertTrue(result['read_bytes']['reason'])

    def test_malformed_receipt_and_retained_identity_are_unavailable(self):
        self.receipt.write_text('[]')
        result=self.observer().sample()
        self.assertIsNone(result['raw_stat'])
        self.assertTrue(result['reason'])
        self.save_receipt()
        from resource_metrics import working_disk_io_delta
        for invalid in (['unexpected'],42,'bad'):
            self.assertIsNone(working_disk_io_delta(invalid,invalid)['read_bytes']['value'])
        observer=self.observer();before=observer.sample();after=observer.sample()
        for identity in ({'device':'vdb'},dict(before['identity'],device='vda')):
            with self.subTest(identity=identity):
                before['identity']=after['identity']=identity
                self.assertIsNone(self.delta(before,after)['write_bytes']['value'])

    def test_unsupported_system_never_touches_files(self):
        import resource_metrics
        self.assertTrue(hasattr(resource_metrics,'WorkingDiskIO'),'common working disk producer missing')
        with patch.object(Path,'read_text',side_effect=AssertionError('unsupported platform read')):
            self.assertTrue(resource_metrics.WorkingDiskIO(system='Darwin').sample()['reason'])


if __name__ == "__main__":
    unittest.main()
