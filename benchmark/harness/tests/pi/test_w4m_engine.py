"""The W4m engine (benchmark/w4/lib/w4m-io.c) built in a temporary directory, standalone and as a GNU make loadable object,
and the step driver (lib/w4m.py) over both, on small sizes. Skipped without gcc; the make cases without make's load."""
import importlib.util
import json
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch

W4 = Path(__file__).resolve().parents[4] / 'benchmark/w4'
SOURCE = W4 / 'lib/w4m-io.c'


def make_loads():
    """Whether this host's GNU make lists load among its features."""
    if not shutil.which('make'):
        return False
    printed = subprocess.run(['make', '-p', '-f', '/dev/null'], capture_output=True, text=True).stdout
    return any(line.startswith('.FEATURES') and ' load' in line for line in printed.splitlines())


@unittest.skipUnless(shutil.which('gcc'), 'gcc is not installed')
class Engine(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.engine = self.root / 'w4m-io'
        subprocess.run(['gcc', '-O2', '-Wall', '-o', str(self.engine), str(SOURCE)], check=True)
        self.app = self.root / 'app'
        self.app.mkdir()

    def run_engine(self, *args):
        done = subprocess.run([str(self.engine), *map(str, args)], capture_output=True, text=True)
        return done.returncode, json.loads(done.stdout) if done.stdout.startswith('{') else None

    def test_each_operation_reports_its_samples_and_leaves_the_tree_as_its_step_says(self):
        data = self.app / 'data'
        code, setup = self.run_engine('setup', data, 'o,r,u1', 'h4k:3:4096,h1m:2:65536')
        self.assertEqual((code, setup['schema'], setup['engine'], setup['n'], setup['bytes'], setup['errors']),
                         (0, 'w4m-io-v1', 'io', 15, 3 * (3 * 4096 + 2 * 65536), 0))
        self.assertEqual(sorted(p.name for p in (data / 'h4k/o').iterdir()), ['f00', 'f01', 'f02'])
        self.assertEqual({p.stat().st_size for p in (data / 'h1m').rglob('f*')}, {65536})
        self.assertNotEqual((data / 'h4k/o/f00').read_bytes(), (data / 'h4k/o/f01').read_bytes())
        self.assertNotEqual((data / 'h4k/o/f00').read_bytes(), (data / 'h4k/r/f00').read_bytes())
        self.assertEqual(self.run_engine('setup', data, 'o', 'h4k:1:4096')[1]['errors'], 1)    # the directory exists

        code, dpmd = self.run_engine('dpmd', data, 4096, 65536, 5, 4096, 1)
        self.assertEqual((code, dpmd['op'], dpmd['bytes'], dpmd['bs'], dpmd['n'], dpmd['size'], dpmd['pass']), (0, 'dpmd', 65536, 4096, 5, 4096, 1))
        self.assertEqual(set(dpmd['phases']), {'seq_write', 'fsync', 'sync', 'rand_write', 'seq_read', 'rand_read'})
        self.assertTrue(all(phase['ns'] > 0 for phase in dpmd['phases'].values()))
        self.assertEqual((dpmd['phases']['sync'].get('bytes'), dpmd['phases']['seq_write']['bytes'], dpmd['residue']), (None, 65536, 0))
        self.assertEqual({name: len(values) for name, values in dpmd['samples_ns'].items()}, dict(create=5, stat=5, unlink=5))
        self.assertEqual(sorted(p.name for p in data.iterdir()), ['h1m', 'h4k'])    # dp.bin and md/ are gone

        before = (data / 'h4k/o/f01').read_bytes()
        code, overwrite = self.run_engine('overwrite', data / 'h4k/o', 3, 4096, 1)
        self.assertEqual((code, len(overwrite['samples_ns']['overwrite'])), (0, 3))
        self.assertNotEqual((data / 'h4k/o/f01').read_bytes(), before)
        self.assertEqual((data / 'h4k/o/f01').stat().st_size, 4096)
        code, renamed = self.run_engine('rename', data / 'h1m/r', 2, 65536, 2)
        self.assertEqual((code, set(renamed['samples_ns'])), (0, {'rename_over', 'rename'}))
        self.assertTrue(all(a >= b for a, b in zip(renamed['samples_ns']['rename_over'], renamed['samples_ns']['rename'])))
        self.assertEqual(sorted(p.name for p in (data / 'h1m/r').iterdir()), ['f00', 'f01'])    # no temporary name stays
        code, unlinked = self.run_engine('unlink', data / 'h4k/u1', 3, 1)
        self.assertEqual((code, len(unlinked['samples_ns']['unlink']), list((data / 'h4k/u1').iterdir())), (0, 3, []))

        # What a failed or killed dpmd left (its file, metadata of another size) goes before the next one, which then works.
        (data / 'md').mkdir()
        for name in ('m000', 'm999'):
            (data / 'md' / name).write_bytes(b'x')
        (data / 'dp.bin').write_bytes(b'x')
        code, again = self.run_engine('dpmd', data, 65536, 65536, 2, 65536, 2)
        self.assertEqual((code, again['errors'], again['residue']), (0, 0, 4))
        self.assertEqual(sorted(p.name for p in data.iterdir()), ['h1m', 'h4k'])
        (data / 'h1m/r/.t00').write_bytes(b'x')    # a temporary name a failed rename left
        self.assertEqual(self.run_engine('rename', data / 'h1m/r', 2, 65536, 3)[0], 0)
        self.assertEqual(sorted(p.name for p in (data / 'h1m/r').iterdir()), ['f00', 'f01'])

        code, failed = self.run_engine('unlink', data / 'h4k/u1', 3, 2)
        self.assertEqual((code, failed['errors'], failed['samples_ns']['unlink']), (1, 1, []))
        self.assertIn('No such file', failed['error'])
        self.assertEqual(self.run_engine('selftest'), (0, dict(ok=True)))
        self.assertEqual(self.run_engine('dpmd', data, 0, 65536, 5, 4096, 1)[1]['errors'], 1)
        # An error inside dpmd still removes its file: here a file size limit stops the write half way (EFBIG).
        def limited():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (32768, resource.RLIM_INFINITY))
        done = subprocess.run([str(self.engine), 'dpmd', str(data), '4096', '65536', '2', '4096', '3'], capture_output=True, text=True,
                              preexec_fn=limited)
        error = json.loads(done.stdout)
        self.assertEqual((done.returncode, error['errors'], error['samples_ns']['create']), (1, 1, []))
        self.assertIn('pwrite', error['error'])
        self.assertEqual(sorted(p.name for p in data.iterdir()), ['h1m', 'h4k'])
        self.assertEqual(self.run_engine('dpmd', data, 4096, 65536, 2, 4096, 3)[1]['residue'], 0)
        self.assertEqual(subprocess.run([str(self.engine), 'overwrite', str(data)], capture_output=True).returncode, 2)

    def test_update_writes_its_bytes_in_place_and_keeps_the_rest_of_the_file(self):
        #  open without O_TRUNC, 4 KiB at offset 0, close; afterwards each file must still hold its bytes.
        data = self.app / 'data'
        self.assertEqual(self.run_engine('setup', data, 'p', 'h4k:2:4096,h32k:2:32768')[0], 0)
        before = (data / 'h32k/p/f01').read_bytes()
        code, update = self.run_engine('update', data / 'h32k/p', 2, 4096, 32768, 1)
        self.assertEqual((code, update['schema'], update['op'], update['n'], update['size'], update['file'], update['pass'], update['errors']),
                         (0, 'w4m-io-v1', 'update', 2, 4096, 32768, 1, 0))
        self.assertEqual(len(update['samples_ns']['update']), 2)
        self.assertTrue(all(ns > 0 for ns in update['samples_ns']['update']))
        after = (data / 'h32k/p/f01').read_bytes()
        self.assertEqual((len(after), after[4096:] == before[4096:], after[:4096] == before[:4096]), (32768, True, False))
        self.assertEqual(self.run_engine('update', data / 'h32k/p', 2, 4096, 32768, 2)[0], 0)
        self.assertNotEqual((data / 'h32k/p/f01').read_bytes()[:4096], after[:4096])    # another pass writes other bytes
        code, wrong = self.run_engine('update', data / 'h4k/p', 2, 4096, 32768, 1)    # files of another size
        self.assertEqual((code, wrong['errors'], wrong['samples_ns']['update']), (1, 1, []))
        self.assertIn('size after update', wrong['error'])
        code, missing = self.run_engine('update', data / 'h4k/none', 2, 4096, 4096, 1)
        self.assertEqual((code, missing['errors']), (1, 1))
        self.assertIn('open', missing['error'])
        self.assertFalse((data / 'h4k/none').exists())    # never created
        self.assertEqual(subprocess.run([str(self.engine), 'update', str(data), '2', '8192', '4096', '1'], capture_output=True).returncode, 2)

    @unittest.skipUnless(make_loads(), "this make cannot load objects")
    def test_make_runs_the_same_engine_from_its_loaded_object_and_stops_on_a_failure(self):
        plugin, makefile = self.root / 'w4m.so', self.root / 'w4m.mk'
        subprocess.run(['gcc', '-O2', '-Wall', '-shared', '-fPIC', '-DW4M_MAKE_PLUGIN', '-o', str(plugin), str(SOURCE)], check=True)
        makefile.write_text((W4 / 'lib/w4m.mk').read_text().replace('/opt/w4/w4m.so', str(plugin)))

        def make(line):
            return subprocess.run(['make', '-s', '--no-print-directory', '-f', str(makefile), 'W4M=' + line], cwd=self.app,
                                  capture_output=True, text=True)
        self.assertEqual(make('selftest').stdout, '{"ok":true}\n')
        done = make('setup %s o h4k:2:4096' % (self.app / 'build'))
        result = json.loads(done.stdout)
        self.assertEqual((done.returncode, result['engine'], result['n']), (0, 'make', 2))
        failed = make('unlink %s 9 1' % (self.app / 'build/h4k/missing'))
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('w4m: the operation failed', failed.stderr)
        self.assertEqual(json.loads(failed.stdout)['errors'], 1)

    @unittest.skipUnless(make_loads(), "this make cannot load objects")
    def test_the_driver_runs_every_step_on_both_paths_and_the_summary_completes(self):
        plugin, makefile = self.root / 'w4m.so', self.root / 'w4m.mk'
        subprocess.run(['gcc', '-O2', '-shared', '-fPIC', '-DW4M_MAKE_PLUGIN', '-o', str(plugin), str(SOURCE)], check=True)
        makefile.write_text((W4 / 'lib/w4m.mk').read_text().replace('/opt/w4/w4m.so', str(plugin)))
        spec = importlib.util.spec_from_file_location('w4_lib_w4m_engine', W4 / 'lib/w4m.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with patch.object(module, 'APP', self.app), patch.object(module, 'ENGINE', str(self.engine)), \
                patch.object(module, 'MAKEFILE', str(makefile)), patch.object(module, 'DATA_BYTES', 1 << 20), \
                patch.object(module, 'METADATA_FILES', {'4k': 4, '1m': 2}), patch.object(module, 'HISTORY_FILES', {'4k': 3, '1m': 2}), \
                patch('builtins.print') as output:
            self.assertEqual([module.step(step['step']) for step in module.steps()], [0] * 49)
            self.assertEqual(module.summary(), 0)
        printed = json.loads(output.call_args[0][0][len('W4M_RESULTS '):])
        self.assertTrue(printed['complete'])
        engines = {(result['path'], result['engine']) for step in printed['steps'] for result in step['results']}
        self.assertEqual(engines, {('data', 'io'), ('build', 'make')})
        names = {path: sorted(str(p.relative_to(self.app / path)) for p in (self.app / path).rglob('*')) for path in ('data', 'build')}
        self.assertEqual(names['data'], names['build'])
        self.assertFalse([name for name in names['data'] if '/u' in name and '/f' in name])    # every pass unlinked its own set
        self.assertFalse([name for name in names['data'] if '.t' in name or 'dp.bin' in name or name.startswith('md')])

    @unittest.skipUnless(make_loads(), "this make cannot load objects")
    def test_the_driver_runs_the_update_task_on_both_paths_and_the_summary_completes(self):
        plugin, makefile = self.root / 'w4m.so', self.root / 'w4m.mk'
        subprocess.run(['gcc', '-O2', '-shared', '-fPIC', '-DW4M_MAKE_PLUGIN', '-o', str(plugin), str(SOURCE)], check=True)
        makefile.write_text((W4 / 'lib/w4m.mk').read_text().replace('/opt/w4/w4m.so', str(plugin)))
        spec = importlib.util.spec_from_file_location('w4_lib_w4m_engine_update', W4 / 'lib/w4m.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        sizes = {'1m': 65536, '4k': 4096, '32m': 131072, '256m': 262144}
        with patch.object(module, 'APP', self.app), patch.object(module, 'ENGINE', str(self.engine)), \
                patch.object(module, 'MAKEFILE', str(makefile)), patch.object(module, 'UPDATE_SIZES', sizes), \
                patch.object(module, 'UPDATE_FILES', {'4k': 3, '1m': 2, '32m': 1, '256m': 1}), patch('builtins.print') as output:
            self.assertEqual([module.step(step['step'], 'update') for step in module.steps('update')], [0] * 25)
            self.assertEqual(module.summary('update'), 0)
        printed = json.loads(output.call_args[0][0][len('W4M_RESULTS '):])
        self.assertTrue(printed['complete'])
        updates = [step for step in printed['steps'] if step['op'] == 'update']
        self.assertEqual(len(updates), 24)
        self.assertTrue(all(len(step['results'][0]['samples_ns']['update']) == step['files'] for step in updates))
        self.assertEqual({(step['path'], step['results'][0]['engine']) for step in updates}, {('data', 'io'), ('build', 'make')})
        files = {str(p.relative_to(self.app)): p.stat().st_size for p in self.app.rglob('f*') if p.is_file()}
        self.assertEqual({name[len('data/'):]: size for name, size in files.items() if name.startswith('data/')},
                         {name[len('build/'):]: size for name, size in files.items() if name.startswith('build/')})
        self.assertEqual((files['data/h256m/p/f00'], files['build/h4k/p/f02'], len(files)), (262144, 4096, 14))


if __name__ == '__main__':
    unittest.main()
