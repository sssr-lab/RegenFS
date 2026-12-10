"""A real Git history exercises the offline replay and its mutation guards."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
EXPORTER = ROOT / 'scripts/make-commit-replay.py'


class CommitReplay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = self.base / 'repo'
        self.repo.mkdir()
        self.git('init', '-q')
        self.git('config', 'user.name', 'Replay Test')
        self.git('config', 'user.email', 'replay@example.invalid')
        (self.repo / 'edit.txt').write_text('start\n')
        (self.repo / 'delete.txt').write_text('remove me\n')
        (self.repo / 'binary').write_bytes(bytes(range(256)))
        (self.repo / 'bin').mkdir()
        (self.repo / 'bin/run').write_text('#!/bin/sh\nexit 0\n')
        (self.repo / 'link').symlink_to('edit.txt')
        self.start = self.commit('start')
        (self.repo / 'edit.txt').write_text('step one\n')
        (self.repo / 'delete.txt').unlink()
        (self.repo / 'added').write_text('new\n')
        (self.repo / 'binary').write_bytes(b'\x00\xff\x00changed\x80')
        (self.repo / 'bin/run').chmod(0o755)
        (self.repo / 'link').unlink()
        (self.repo / 'link').symlink_to('added')
        self.one = self.commit('one')
        (self.repo / 'edit.txt').write_text('step two\n')
        (self.repo / 'bin/run').chmod(0o644)
        (self.repo / 'added').unlink()
        (self.repo / 'link').unlink()
        (self.repo / 'link').write_text('ordinary now\n')
        self.two = self.commit('two')
        self.source = self.base / 'source'
        self.source.mkdir()
        self.output = self.base / 'export'
        archive = self.base / 'start.tar'
        archive.write_bytes(self.git('archive', self.start, binary=True))
        with tarfile.open(archive) as stream:
            stream.extractall(self.source, filter='fully_trusted')
        (self.source / 'build').mkdir()
        (self.source / 'build/generated.o').write_bytes(b'preserve this output')

    def git(self, *args, binary=False):
        out = subprocess.run(['git', '-C', str(self.repo), *args], check=True,
                             capture_output=True).stdout
        return out if binary else out.decode().strip()

    def commit(self, message):
        self.git('add', '-A')
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-qm', message)
        return self.git('rev-parse', 'HEAD')

    def export(self, *extra, commits=None, check=True):
        command = [sys.executable, str(EXPORTER), '--repo', str(self.repo),
                   '--output', str(self.output), '--source-root', str(self.source),
                   '--payload-root', str(self.output), '--build-command',
                   'printf built > build/proof', '--test-command', 'test -f build/proof']
        if commits is None:
            command += ['--start', self.start, '--commit', self.one, '--commit', self.two]
        else:
            command += commits
        result = subprocess.run(command + list(extra), capture_output=True, text=True)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def script(self):
        return json.loads((self.output / 'script.json').read_text())

    def run_step(self, index, check=True):
        result = subprocess.run(['bash', '-c', self.script()['steps'][index]['arguments']['command']],
                                capture_output=True, text=True)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def assert_source(self, commit):
        raw = self.git('ls-tree', '-rz', commit, binary=True)
        for record in raw.split(b'\0'):
            if not record:
                continue
            meta, name = record.split(b'\t', 1)
            mode, _, _ = meta.split()
            path = self.source / os.fsdecode(name)
            expected = self.git('show', commit + ':' + os.fsdecode(name), binary=True)
            if mode == b'120000':
                self.assertTrue(path.is_symlink(), name)
                self.assertEqual(os.fsencode(os.readlink(path)), expected)
            else:
                self.assertFalse(path.is_symlink(), name)
                self.assertEqual(path.read_bytes(), expected, name)
                self.assertEqual(bool(path.stat().st_mode & 0o111), mode == b'100755')
        expected_paths = {os.fsdecode(r.split(b'\t', 1)[1]) for r in raw.split(b'\0') if r}
        actual_paths = {str(p.relative_to(self.source)) for p in self.source.rglob('*')
                        if (p.is_file() or p.is_symlink()) and 'build' not in p.relative_to(self.source).parts}
        self.assertEqual(actual_paths, expected_paths)

    def make_pr(self, *, squash=False, conflict=False, mismatch=False):
        self.git('branch', 'topic', self.two)
        self.git('checkout', '-qb', 'mainline', self.start)
        (self.repo / 'mainline.txt').write_text('keep mainline changes\n')
        if conflict:
            (self.repo / 'edit.txt').write_text('mainline conflict\n')
        parent = self.commit('mainline advance')
        if conflict:
            self.git('merge', '--no-ff', '-s', 'ours', '-m', 'merge topic', 'topic')
        elif squash:
            self.git('merge', '--squash', 'topic')
            self.commit('squash topic')
        else:
            self.git('merge', '--no-ff', '-m', 'merge topic', 'topic')
        if mismatch:
            (self.repo / 'merge-note').write_text('extra merge resolution\n')
            self.git('add', 'merge-note')
            self.git('commit', '--amend', '--no-edit', '-q')
        return parent, self.git('rev-parse', 'HEAD')

    def test_expand_pr_keeps_prefix_and_replays_reconstructed_states_offline(self):
        parent, merge = self.make_pr()
        original_head = self.git('rev-parse', 'HEAD')
        self.export('--expand-pr', '--strict-first-parent',
                    commits=['--start', self.start, '--commit', merge])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['tools_after_step'], [6])
        self.assertEqual(meta['bounds']['version_steps'], 1)
        self.assertEqual(meta['bounds']['source_steps'], 2)
        self.assertEqual(meta['pr_expansion'][0]['status'], 'expanded')
        self.assertEqual([s['kind'] for s in meta['source_steps']],
                         ['pr-stage', 'pr-stage'])
        self.assertEqual(meta['source_steps'][0]['source_commit'], self.one)
        self.assertEqual(meta['source_steps'][1]['source_commit'], self.two)
        self.assertEqual(self.git('rev-parse', 'HEAD'), original_head)
        self.assertEqual(self.git('status', '--porcelain'), '')
        for i in range(3):
            self.run_step(i)
        self.assertEqual(meta['pr_expansion'][0]['mainline_parent'], parent)
        self.assertEqual((self.source / 'edit.txt').read_text(), 'step one\n')
        self.assertEqual((self.source / 'mainline.txt').read_text(), 'keep mainline changes\n')
        self.assertTrue((self.source / 'bin/run').stat().st_mode & 0o111)
        self.assertEqual(os.readlink(self.source / 'link'), 'added')
        second = json.loads((self.output / 'steps/001.json').read_text())
        self.assertIsNone(second['after_commit'])
        self.assertNotEqual(second['after_tree'], self.git('rev-parse', self.one + '^{tree}'))
        # Original history is needed only while exporting.
        shutil.rmtree(self.repo)
        for i in range(3, 6):
            self.run_step(i)
        self.assertEqual((self.source / 'edit.txt').read_text(), 'step two\n')
        self.assertEqual((self.source / 'link').read_text(), 'ordinary now\n')
        self.assertFalse((self.source / 'added').exists())
        self.assertEqual((self.source / 'build/generated.o').read_bytes(), b'preserve this output')

    def test_explicit_squash_series_uses_same_algorithm(self):
        _, endpoint = self.make_pr(squash=True)
        manifest = self.base / 'pr.json'
        manifest.write_text(json.dumps(dict(start=self.start, steps=[endpoint],
            pr_series={endpoint: {'commits': [self.one, self.two]}})))
        self.export('--expand-pr', commits=['--manifest', str(manifest)])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['pr_expansion'][0]['origin'], 'manifest')
        self.assertEqual(meta['pr_expansion'][0]['status'], 'expanded')
        for index in range(6):
            self.run_step(index)
        self.assert_source(endpoint)

    def test_conflicting_or_mismatching_pr_falls_back_as_one_atomic_step(self):
        for conflict in (True, False):
            with self.subTest(conflict=conflict):
                # Separate repositories keep the two real histories independent.
                case = CommitReplay()
                case.setUp()
                try:
                    _, endpoint = case.make_pr(conflict=conflict, mismatch=not conflict)
                    case.export('--expand-pr', commits=['--start', case.start, '--commit', endpoint])
                    meta = json.loads((case.output / 'replay.json').read_text())
                    self.assertEqual(meta['tools_after_step'], [3])
                    self.assertEqual(meta['pr_expansion'][0]['status'], 'fallback')
                    self.assertEqual(meta['pr_expansion'][0]['reason_code'],
                                     'patch-conflict' if conflict else 'endpoint-mismatch')
                    self.assertEqual(len(list((case.output / 'steps').glob('*.json'))), 1)
                    case.run_step(0)
                    case.assert_source(endpoint)
                finally:
                    case.doCleanups()

    def make_long_pr(self, count):
        chain = [self.one, self.two]
        for number in range(3, count + 1):
            (self.repo / ('step-' + str(number))).write_text(str(number))
            chain.append(self.commit('topic ' + str(number)))
        self.git('branch', 'long-topic', chain[-1])
        self.git('checkout', '-qb', 'mainline', self.start)
        (self.repo / 'mainline.txt').write_text('mainline')
        self.commit('mainline')
        self.git('merge', '--no-ff', '-m', 'merge', 'long-topic')
        return chain, self.git('rev-parse', 'HEAD')

    def test_default_has_two_internal_samples_and_one_final_without_duplicate_test(self):
        chain, target = self.make_long_pr(12)
        self.export('--expand-pr', commits=['--start', self.start, '--commit', target])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['tools_after_step'], [9])
        self.assertEqual(meta['pr_expansion'][0]['selected_indices'], [6, 9, 12])
        self.assertEqual([s['source_commits'] for s in meta['source_steps']],
                         [chain[:6], chain[6:9], chain[9:]])
        for index in range(9):
            self.run_step(index)
        self.assert_source(target)
        self.assertEqual(meta['pr_expansion'][0]['sampled_indices'], [6, 9])
        self.assertEqual(len(self.script()['steps']), 10)
        self.assertEqual(meta['source_steps'][-1]['after_commit'], target)

    def test_one_pr_stage_folds_all_commits_and_prefix(self):
        _, endpoint = self.make_pr()
        self.export('--expand-pr', '--pr-samples', '0',
                    commits=['--start', self.start, '--commit', endpoint])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['tools_after_step'], [3])
        self.assertEqual(meta['source_steps'][0]['source_commits'], [self.one, self.two])
        self.run_step(0)
        self.assert_source(endpoint)

    def test_pr_snapshots_preserve_tracked_bytes_despite_git_attributes(self):
        self.git('checkout', '-qb', 'attributes-base', self.start)
        attributes = '*.txt text eol=lf\n'
        raw = b'raw\r\nbytes\r\n'
        (self.repo / '.gitattributes').write_text(attributes)
        (self.repo / 'raw.txt').write_bytes(raw)
        raw_oid = self.git('hash-object', '-w', '--no-filters', 'raw.txt')
        self.git('add', '.gitattributes')
        self.git('update-index', '--add', '--cacheinfo', '100644', raw_oid, 'raw.txt')
        self.git('commit', '-qm', 'raw historical data')
        self.start = self.git('rev-parse', 'HEAD')
        (self.source / '.gitattributes').write_text(attributes)
        (self.source / 'raw.txt').write_bytes(raw)
        self.git('checkout', '-qb', 'attributes-topic')
        (self.repo / 'edit.txt').write_text('topic\n')
        self.git('add', 'edit.txt')
        self.git('commit', '-qm', 'topic')
        self.git('checkout', '-qfb', 'attributes-main', self.start)
        (self.repo / 'mainline.txt').write_text('mainline')
        self.git('add', 'mainline.txt')
        self.git('commit', '-qm', 'mainline')
        self.git('merge', '--no-ff', '-m', 'merge', 'attributes-topic')
        target = self.git('rev-parse', 'HEAD')
        self.export('--expand-pr', commits=['--start', self.start, '--commit', target])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['pr_expansion'][0]['status'], 'expanded')
        self.run_step(0)
        self.assert_source(target)
        self.assertEqual((self.source / 'raw.txt').read_bytes(), raw)

    def test_invalid_stage_limit_never_publishes(self):
        for extra in [('--expand-pr', '--pr-samples', '-1'), ('--pr-samples', '2')]:
            with self.subTest(extra=extra):
                result = self.export(*extra, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists())

    def test_expanded_pr_preserves_constant_omitted_gitlink(self):
        pin = self.start
        self.git('checkout', '-qb', 'link-base', self.start)
        self.git('update-index', '--add', '--cacheinfo', '160000,' + pin + ',optional')
        self.git('commit', '-qm', 'constant optional gitlink')
        base = self.git('rev-parse', 'HEAD')
        self.git('checkout', '-qb', 'link-topic')
        (self.repo / 'edit.txt').write_text('topic\n')
        self.git('add', 'edit.txt')
        self.git('commit', '-qm', 'topic')
        self.git('checkout', '-qb', 'link-main', base)
        (self.repo / 'mainline.txt').write_text('mainline')
        self.git('add', 'mainline.txt')
        self.git('commit', '-qm', 'mainline')
        self.git('merge', '--no-ff', '-m', 'merge', 'link-topic')
        target = self.git('rev-parse', 'HEAD')
        self.export('--expand-pr', '--omit-unchanged-gitlink', 'optional',
                    commits=['--start', base, '--commit', target])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['omitted_gitlinks'], {'optional': pin})
        self.assertEqual(meta['pr_expansion'][0]['status'], 'expanded')
        self.run_step(0)
        self.assertEqual((self.source / 'edit.txt').read_text(), 'topic\n')
        self.assertEqual((self.source / 'mainline.txt').read_text(), 'mainline')
        self.assertFalse((self.source / 'optional').exists())

    def test_missing_mainline_parent_blob_aborts_instead_of_falling_back(self):
        self.git('checkout', '-qb', 'long-base', self.start)
        lines = [f'line {i}\n' for i in range(40)]
        (self.repo / 'edit.txt').write_text(''.join(lines))
        base = self.commit('long base')
        self.git('checkout', '-qb', 'long-topic')
        topic_lines = lines.copy()
        topic_lines[-1] = 'topic last\n'
        (self.repo / 'edit.txt').write_text(''.join(topic_lines))
        self.commit('topic')
        self.git('checkout', '-qb', 'long-main', base)
        lines[0] = 'mainline first\n'
        (self.repo / 'edit.txt').write_text(''.join(lines))
        parent = self.commit('mainline')
        self.git('merge', '--no-ff', '-m', 'merge', 'long-topic')
        target = self.git('rev-parse', 'HEAD')
        oid = self.git('rev-parse', parent + ':edit.txt')
        (self.repo / '.git/objects' / oid[:2] / oid[2:]).unlink()
        result = self.export('--expand-pr', commits=['--start', base, '--commit', target], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('blob', result.stderr.lower())
        self.assertFalse(self.output.exists())

    def test_export_preserves_original_dirty_index_refs_objects_and_worktree(self):
        _, endpoint = self.make_pr()
        (self.repo / 'staged.txt').write_text('staged work\n')
        self.git('add', 'staged.txt')
        (self.repo / 'edit.txt').write_text('unstaged work\n')
        (self.repo / 'untracked').write_text('untracked work\n')
        def snapshot():
            return {p.relative_to(self.repo).as_posix(): p.read_bytes()
                    for p in self.repo.rglob('*') if p.is_file() and not p.is_symlink()}
        before = snapshot()
        self.export('--expand-pr', commits=['--start', self.start, '--commit', endpoint])
        self.assertEqual(snapshot(), before)

    def test_unsampled_unsupported_source_entry_is_rejected(self):
        self.git('checkout', '-qb', 'unsupported-topic', self.start)
        self.git('update-index', '--add', '--cacheinfo', '160000,' + self.start + ',optional')
        self.git('commit', '-qm', 'temporary unsupported gitlink')
        first = self.git('rev-parse', 'HEAD')
        self.git('update-index', '--force-remove', 'optional')
        (self.repo / 'topic.txt').write_text('final supported source')
        self.git('add', 'topic.txt')
        self.git('commit', '-qm', 'remove gitlink')
        second = self.git('rev-parse', 'HEAD')
        self.git('checkout', '-qb', 'unsupported-main', self.start)
        self.git('merge', '--no-ff', '-m', 'merge', 'unsupported-topic')
        target = self.git('rev-parse', 'HEAD')
        result = self.export('--expand-pr', '--pr-samples', '0',
                             commits=['--start', self.start, '--commit', target], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unsupported source entry', result.stderr)
        self.assertFalse(self.output.exists())

    def test_next_outer_commit_follows_final_pr_test_without_duplicate(self):
        _, endpoint = self.make_pr()
        (self.repo / 'next.txt').write_text('next outer')
        next_commit = self.commit('next mainline')
        self.export('--expand-pr', commits=['--start', self.start, '--commit', endpoint,
                                           '--commit', next_commit])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['tools_after_step'], [6, 9])
        self.assertEqual([s['outer_commit'] for s in meta['source_steps']],
                         [endpoint, endpoint, next_commit])
        for index in range(9):
            self.run_step(index)
        self.assert_source(next_commit)

    def test_nonlinear_explicit_series_falls_back_with_reason(self):
        _, endpoint = self.make_pr(squash=True)
        manifest = self.base / 'nonlinear.json'
        manifest.write_text(json.dumps(dict(start=self.start, steps=[endpoint],
            pr_series={endpoint: {'commits': [self.two, self.one]}})))
        self.export('--expand-pr', commits=['--manifest', str(manifest)])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['pr_expansion'][0]['reason_code'], 'nonlinear-series')
        self.assertEqual(meta['tools_after_step'], [3])
        self.run_step(0)
        self.assert_source(endpoint)

    def test_missing_explicit_pr_commit_fails_before_publication(self):
        _, endpoint = self.make_pr(squash=True)
        manifest = self.base / 'missing.json'
        manifest.write_text(json.dumps(dict(start=self.start, steps=[endpoint],
            pr_series={endpoint: {'commits': ['f' * 40]}})))
        result = self.export('--expand-pr', commits=['--manifest', str(manifest)], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_merge_default_stays_one_step(self):
        _, endpoint = self.make_pr()
        self.export(commits=['--start', self.start, '--commit', endpoint])
        self.assertEqual(len(self.script()['steps']), 4)
        self.run_step(0)
        self.assert_source(endpoint)

    def test_explicit_series_requires_opt_in_and_selected_outer_endpoint(self):
        _, endpoint = self.make_pr(squash=True)
        manifest = self.base / 'pr.json'
        manifest.write_text(json.dumps(dict(start=self.start, steps=[endpoint],
            pr_series={endpoint: {'commits': [self.one, self.two]}})))
        result = self.export(commits=['--manifest', str(manifest)], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--expand-pr', result.stderr)
        self.assertFalse(self.output.exists())
        manifest.write_text(json.dumps(dict(start=self.start, steps=[endpoint],
            pr_series={self.one: {'commits': [self.one]}})))
        result = self.export('--expand-pr', commits=['--manifest', str(manifest)], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('endpoint', result.stderr)
        self.assertFalse(self.output.exists())

    def test_three_calls_per_step_reproduce_full_states_and_keep_build_outputs(self):
        self.export('--strict-first-parent')
        script = self.script()
        self.assertEqual(script['schema'], 'agentsfs-w4-script-v1')
        self.assertEqual(script['delay_seconds'], 1.97)
        self.assertEqual(len(script['steps']), 7)
        self.assertIn('text', script['steps'][-1])
        self.assertTrue(all(s['tool'] == 'bash' for s in script['steps'][:-1]))
        # Replay remains offline and history-free after deleting the source repository.
        shutil.rmtree(self.repo)
        for index in range(6):
            self.run_step(index)
        self.assertEqual((self.source / 'edit.txt').read_text(), 'step two\n')
        self.assertEqual((self.source / 'link').read_text(), 'ordinary now\n')
        self.assertFalse((self.source / 'delete.txt').exists())
        self.assertFalse((self.source / 'added').exists())
        self.assertEqual((self.source / 'binary').read_bytes(), b'\x00\xff\x00changed\x80')
        self.assertEqual((self.source / 'build/generated.o').read_bytes(), b'preserve this output')
        self.assertEqual((self.source / 'build/proof').read_text(), 'built')

    def test_apply_user_default_keeps_direct_invocation(self):
        self.export()
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertIsNone(meta['apply_user'])
        for index in (0, 3):
            command = self.script()['steps'][index]['arguments']['command']
            self.assertEqual(shlex.split(command)[:2], ['python3', str(self.output / 'apply_commit.py')])
        self.run_step(0)
        self.assert_source(self.one)

    def test_apply_user_wraps_only_apply_with_quoted_path_arguments(self):
        moved = self.base / "source 'quoted'"
        self.source.rename(moved)
        self.source = moved
        self.output = self.base / "export 'payload'"
        self.export('--apply-user', 'pgtest')
        script = self.script()
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['apply_user'], 'pgtest')
        for index, step in ((0, '001'), (3, '002')):
            self.assertEqual(shlex.split(script['steps'][index]['arguments']['command']),
                             ['runuser', '-u', 'pgtest', '--', 'python3',
                              str(self.output / 'apply_commit.py'), 'apply', '--root',
                              str(self.source), '--step', str(self.output / f'steps/{step}.json')])
        prefix = 'cd ' + shlex.quote(str(self.source)) + ' && '
        self.assertEqual(script['steps'][1]['arguments']['command'], prefix + 'printf built > build/proof')
        self.assertEqual(script['steps'][2]['arguments']['command'], prefix + 'test -f build/proof')
        # Export staging is still performed by the caller; it never needs runuser.
        self.assertEqual((self.source / 'edit.txt').read_text(), 'start\n')

    def test_apply_user_rejects_non_account_names_before_publication(self):
        for user in ('bad user', '../root', '-root', 'pgtest;id', '$(id)', 'root\nid', '1000', ''):
            with self.subTest(user=user):
                result = self.export('--apply-user=' + user, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('account name', result.stderr)
                self.assertFalse(self.output.exists())

    def test_each_endpoint_matches_git_including_modes_and_symlinks(self):
        self.export()
        self.run_step(0)
        self.assert_source(self.one)
        self.run_step(3)
        self.assert_source(self.two)
        self.assertEqual((self.source / 'build/generated.o').read_bytes(), b'preserve this output')

    def test_wrong_source_and_wrong_step_rejected_without_mutation(self):
        self.export()
        result = self.run_step(3, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assert_source(self.start)
        (self.source / 'binary').write_bytes(b'wrong')
        result = self.run_step(0, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.source / 'edit.txt').read_text(), 'start\n')
        self.assertTrue((self.source / 'delete.txt').exists())

    def test_owner_execute_bit_is_checked_as_git_mode(self):
        self.export()
        self.run_step(0)
        (self.source / 'bin/run').chmod(0o654)  # group execute cannot replace owner execute
        result = self.run_step(3, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.source / 'edit.txt').read_text(), 'step one\n')

    def test_add_collision_is_rejected_before_other_files_change(self):
        self.export()
        (self.source / 'added').write_text('unrelated generated output')
        result = self.run_step(0, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.source / 'added').read_text(), 'unrelated generated output')
        self.assertEqual((self.source / 'edit.txt').read_text(), 'start\n')
        self.assertTrue((self.source / 'delete.txt').exists())

    def test_symlink_parent_is_rejected_before_external_write(self):
        self.export()
        outside = self.base / 'outside'
        (self.source / 'bin').rename(outside)
        (self.source / 'bin').symlink_to(outside, target_is_directory=True)
        before = (outside / 'run').stat().st_mode
        result = self.run_step(0, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((outside / 'run').stat().st_mode, before)
        self.assertEqual((self.source / 'edit.txt').read_text(), 'start\n')

    def test_full_qualification_detects_untouched_drift_without_changing_apply_cost(self):
        self.export()
        self.run_step(0)
        # binary is unchanged in the second patch: apply must not read/claim it.
        (self.source / 'binary').write_bytes(b'untouched source drift')
        self.run_step(3)
        command = [sys.executable, str(self.output / 'apply_commit.py'), 'verify',
                   '--root', str(self.source), '--step', str(self.output / 'steps/002.json'),
                   '--state', 'after']
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('binary', result.stderr)
        (self.source / 'binary').write_bytes(b'\x00\xff\x00changed\x80')
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_file_directory_transitions_preserve_only_unrelated_outputs(self):
        self.git('checkout', '-q', self.start)
        (self.repo / 'edit.txt').unlink()
        (self.repo / 'edit.txt').mkdir()
        (self.repo / 'edit.txt/child').write_text('child')
        (self.repo / 'link').unlink()
        (self.repo / 'link').mkdir()
        (self.repo / 'link/child').write_text('linked name became dir')
        forward = self.commit('directories')
        (self.repo / 'edit.txt/child').unlink()
        (self.repo / 'edit.txt').rmdir()
        (self.repo / 'edit.txt').write_text('file again')
        (self.repo / 'link/child').unlink()
        (self.repo / 'link').rmdir()
        (self.repo / 'link').symlink_to('edit.txt')
        backward = self.commit('files again')
        self.export(commits=['--start', self.start, '--commit', forward, '--commit', backward])
        self.run_step(0)
        self.assert_source(forward)
        self.run_step(3)
        self.assert_source(backward)
        self.assertEqual((self.source / 'build/generated.o').read_bytes(), b'preserve this output')

    def test_directory_to_symlink_preserves_untracked_target_child(self):
        self.git('checkout', '-q', self.start)
        (self.repo / 'bin/run').unlink()
        (self.repo / 'bin').rmdir()
        (self.repo / 'bin').symlink_to('build')
        endpoint = self.commit('source directory becomes output symlink')
        self.export(commits=['--start', self.start, '--commit', endpoint])
        (self.source / 'build/run').write_text('untracked build output')
        self.run_step(0)
        self.assert_source(endpoint)
        self.assertEqual(os.readlink(self.source / 'bin'), 'build')
        self.assertEqual((self.source / 'build/run').read_text(), 'untracked build output')
        self.assertEqual((self.source / 'build/generated.o').read_bytes(), b'preserve this output')

    def test_directory_to_symlink_with_tracked_target_child_qualifies_staging(self):
        self.git('checkout', '-q', self.start)
        (self.repo / 'real').mkdir()
        (self.repo / 'real/run').write_text('tracked target child')
        initial = self.commit('tracked symlink target')
        (self.source / 'real').mkdir()
        (self.source / 'real/run').write_text('tracked target child')
        (self.repo / 'bin/run').unlink()
        (self.repo / 'bin').rmdir()
        (self.repo / 'bin').symlink_to('real')
        endpoint = self.commit('source directory becomes tracked target symlink')
        self.export(commits=['--start', initial, '--commit', endpoint])
        self.run_step(0)
        self.assert_source(endpoint)
        self.assertEqual(os.readlink(self.source / 'bin'), 'real')
        self.assertEqual((self.source / 'real/run').read_text(), 'tracked target child')
        self.assertEqual((self.source / 'build/generated.o').read_bytes(), b'preserve this output')

    def test_directory_replacement_rejects_unknown_output_before_deleting_source(self):
        self.git('checkout', '-q', self.start)
        (self.repo / 'bin/run').unlink()
        (self.repo / 'bin').rmdir()
        (self.repo / 'bin').write_text('directory replaced')
        endpoint = self.commit('replace directory')
        self.export(commits=['--start', self.start, '--commit', endpoint])
        (self.source / 'bin/generated').write_text('must survive')
        result = self.run_step(0, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.source / 'bin/generated').read_text(), 'must survive')
        self.assertTrue((self.source / 'bin/run').is_file())

    def test_manifest_can_supply_fixed_commands(self):
        manifest = self.base / 'replay-input.json'
        manifest.write_text(json.dumps({'provenance': {'start': self.start, 'steps': [self.one]},
                                        'commands': {'build': 'printf manifest > build/from-manifest',
                                                     'test': 'test -f build/from-manifest'}}))
        result = subprocess.run([sys.executable, str(EXPORTER), '--repo', str(self.repo),
                                 '--manifest', str(manifest), '--output', str(self.output),
                                 '--source-root', str(self.source), '--payload-root', str(self.output)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.run_step(0)
        self.run_step(1)
        self.run_step(2)
        self.assertEqual((self.source / 'build/from-manifest').read_text(), 'manifest')

    def test_existing_output_refused(self):
        self.output.mkdir()
        (self.output / 'sentinel').write_text('keep')
        result = self.export(check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.output.iterdir()), [self.output / 'sentinel'])

    def test_top_level_selection_manifest_and_shell_quoted_roots(self):
        moved = self.base / 'source tree'
        self.source.rename(moved)
        self.source = moved
        self.output = self.base / 'export payload'
        manifest = self.base / 'selection.json'
        manifest.write_text(json.dumps({'start': self.start, 'steps': [self.one, self.two]}))
        self.export(commits=['--manifest', str(manifest)])
        self.run_step(0)
        self.assert_source(self.one)

    def test_missing_blob_is_reported_without_publishing_output(self):
        oid = self.git('rev-parse', self.start + ':binary')
        (self.repo / '.git/objects' / oid[:2] / oid[2:]).unlink()
        result = self.export(check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('blob', result.stderr.lower())
        self.assertFalse(self.output.exists())

    def test_missing_git_objects_clear_error_before_output(self):
        result = self.export(commits=['--start', self.start, '--commit', '0' * 40], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('commit', result.stderr.lower())
        self.assertFalse(self.output.exists())

    def test_explicit_gitlink_omission_records_constant_pin_and_preserves_outputs(self):
        self.git('checkout', '-q', self.start)
        self.git('update-index', '--add', '--cacheinfo', '160000,' + self.start + ',optional')
        # Commit only the index: fixture gitlinks have no populated checkout.
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'optional gitlink')
        initial = self.git('rev-parse', 'HEAD')
        (self.repo / 'edit.txt').write_text('with fixed optional dependency\n')
        self.git('add', 'edit.txt')
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'change source')
        endpoint = self.git('rev-parse', 'HEAD')
        self.export('--omit-unchanged-gitlink', 'optional',
                    commits=['--start', initial, '--commit', endpoint])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['omitted_gitlinks'], {'optional': self.start})
        step = json.loads((self.output / 'steps/001.json').read_text())
        self.assertNotIn('optional', step['before'])
        self.assertNotIn('optional', step['after'])
        (self.source / 'optional').mkdir()
        (self.source / 'optional/generated').write_text('keep output')
        self.run_step(0)
        self.assertEqual((self.source / 'edit.txt').read_text(), 'with fixed optional dependency\n')
        self.assertEqual((self.source / 'optional/generated').read_text(), 'keep output')

    def test_gitlink_omission_refuses_changed_missing_and_typechanged_entries(self):
        self.git('checkout', '-q', self.start)
        self.git('update-index', '--add', '--cacheinfo', '160000,' + self.start + ',optional')
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'optional gitlink')
        initial = self.git('rev-parse', 'HEAD')
        self.git('update-index', '--cacheinfo', '160000,' + self.one + ',optional')
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'changed gitlink')
        changed = self.git('rev-parse', 'HEAD')
        self.git('update-index', '--force-remove', 'optional')
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'removed gitlink')
        removed = self.git('rev-parse', 'HEAD')
        (self.repo / 'optional').write_text('regular now')
        typed = self.commit('type changed')
        for endpoint in [changed, removed, typed]:
            with self.subTest(endpoint=endpoint):
                result = self.export('--omit-unchanged-gitlink', 'optional',
                                     commits=['--start', initial, '--commit', endpoint], check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists())
        result = self.export('--omit-unchanged-gitlink', 'not-present',
                             commits=['--start', initial, '--commit', changed], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_unapproved_gitlink_is_rejected(self):
        self.git('update-index', '--add', '--cacheinfo', '160000,' + self.start + ',optional')
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'optional gitlink')
        endpoint = self.git('rev-parse', 'HEAD')
        result = self.export(commits=['--start', self.start, '--commit', endpoint], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('160000', result.stderr)
        self.assertFalse(self.output.exists())

    def test_manifest_and_lineage_record_non_first_parent_endpoints(self):
        self.git('checkout', '-q', self.start)
        (self.repo / 'side').write_text('side')
        side = self.commit('side')
        manifest = self.base / 'w4.json'
        manifest.write_text(json.dumps({'provenance': {'start': side, 'steps': [self.one, self.two]}}))
        self.export(commits=['--manifest', str(manifest)])
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertFalse(meta['lineage']['all_forward_first_parent'])
        self.assertEqual(meta['lineage']['steps'][0]['relationship'], 'divergent')
        self.assertEqual(meta['lineage']['steps'][1]['relationship'], 'forward-first-parent')
        other = self.base / 'strict'
        result = self.export('--output', str(other), '--strict-first-parent',
                             commits=['--manifest', str(manifest)], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(other.exists())

    def test_strict_first_parent_rejects_reverse_and_duplicate_steps(self):
        for commits in [[self.two, self.one], [self.one, self.one]]:
            with self.subTest(commits=commits):
                args = ['--start', self.start]
                for commit in commits:
                    args += ['--commit', commit]
                result = self.export('--strict-first-parent', commits=args, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists())

    def test_tampered_patch_refused_before_mutation(self):
        self.export()
        patch = self.output / 'steps/001.patch'
        patch.write_bytes(patch.read_bytes() + b'corruption')
        result = self.run_step(0, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assert_source(self.start)

    def test_dangerous_manifest_path_and_mode_refused_before_mutation(self):
        self.export()
        step = self.output / 'steps/001.json'
        original = json.loads(step.read_text())
        for name, mode in [('../outside', '100644'), ('.git/config', '100644'),
                           ('edit.txt', '160000')]:
            with self.subTest(name=name, mode=mode):
                data = json.loads(json.dumps(original))
                data['after'][name] = {'mode': mode, 'sha256': hashlib.sha256(b'evil').hexdigest()}
                step.write_text(json.dumps(data))
                result = self.run_step(0, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.source / 'edit.txt').read_text(), 'start\n')
                self.assertTrue((self.source / 'delete.txt').exists())

    def per_step_export(self, entries, *extra, check=True, explicit_commands=False):
        """A project outside W4a: explicit repository, start and commits, no manifest or --project."""
        commands = self.base / 'step-commands.json'
        commands.write_text(json.dumps(entries))
        command = [sys.executable, str(EXPORTER), '--repo', str(self.repo), '--output', str(self.output),
                   '--source-root', str(self.source), '--payload-root', str(self.output),
                   '--start', self.start, '--commit', self.one, '--commit', self.two,
                   '--step-commands', str(commands), *extra]
        if explicit_commands:
            command += ['--build-command', 'true', '--test-command', 'true']
        result = subprocess.run(command, capture_output=True, text=True)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result, commands

    def test_step_commands_give_each_version_step_its_own_build_and_test(self):
        entries = [dict(build='printf one > build/first', test='test -f build/first'),
                   dict(build='printf two > build/second', test='true')]
        _, commands = self.per_step_export(entries, '--strict-first-parent')
        script = self.script()
        self.assertEqual(len(script['steps']), 7)
        bash = [step['arguments']['command'] for step in script['steps'][:-1]]
        root = shlex.quote(str(self.source))
        # Three calls per step: the fixed applier, then that step's own build and test.
        self.assertEqual(bash[1:3], ['cd %s && %s' % (root, entries[0]['build']), 'cd %s && %s' % (root, entries[0]['test'])])
        self.assertEqual(bash[4:6], ['cd %s && %s' % (root, entries[1]['build']), 'cd %s && %s' % (root, entries[1]['test'])])
        for index in (0, 3):
            self.assertEqual(shlex.split(bash[index])[:3], ['python3', str(self.output / 'apply_commit.py'), 'apply'])
        self.assertEqual(script['delay_seconds'], 1.97)
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['commands'], dict(per_step=entries,
                                                step_commands_sha256=hashlib.sha256(commands.read_bytes()).hexdigest()))
        self.assertEqual([s['commands'] for s in meta['source_steps']], entries)
        self.assertEqual(meta['tools_after_step'], [3, 6])
        self.assertTrue(meta['lineage']['strict_first_parent'])
        # Source states are still qualified around every patch at runtime, and outputs survive.
        for index in range(6):
            self.run_step(index)
        self.assert_source(self.two)
        self.assertEqual((self.source / 'build/first').read_text(), 'one')
        self.assertEqual((self.source / 'build/second').read_text(), 'two')
        self.assertEqual((self.source / 'build/generated.o').read_bytes(), b'preserve this output')

    def test_default_fixed_commands_keep_their_replay_record(self):
        self.export()
        meta = json.loads((self.output / 'replay.json').read_text())
        self.assertEqual(meta['commands'], dict(build='printf built > build/proof', test='test -f build/proof'))
        self.assertTrue(all('commands' not in step for step in meta['source_steps']))

    def test_step_commands_reject_wrong_count_and_shape_before_publication(self):
        good = dict(build='true', test='true')
        for entries in ([good], [good, good, good], [good, dict(build='true')], [good, dict(build='', test='true')],
                        [good, dict(build='true', test='true', extra='x')], [good, 'true'], dict(build='true', test='true')):
            with self.subTest(entries=entries):
                result, _ = self.per_step_export(entries, check=False)
                self.assertEqual(result.returncode, 2)
                self.assertIn('step', result.stderr)
                self.assertFalse(self.output.exists())

    def test_step_commands_exclude_other_command_sources_and_pr_expansion(self):
        good = [dict(build='true', test='true')] * 2
        result, _ = self.per_step_export(good, check=False, explicit_commands=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('replaces', result.stderr)
        self.assertFalse(self.output.exists())
        result, _ = self.per_step_export(good, '--project', 'w4a-fmt', check=False)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.output.exists())
        result, _ = self.per_step_export(good, '--expand-pr', check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn('--expand-pr', result.stderr)
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
