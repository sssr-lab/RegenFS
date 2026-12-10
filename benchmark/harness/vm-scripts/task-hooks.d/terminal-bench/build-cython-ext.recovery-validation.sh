#!/bin/bash
# Run only inside the independently copied original task namespace.
set -eu
/usr/local/bin/python3.13 -I -B - <<'PY'
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

root = Path('/app')
aliases = {'/usr/local':0}
for original, index in aliases.items():
    path = Path(original)
    if not path.is_symlink() or path.resolve(strict=True) != root / ('.agentsfs-state/install-' + str(index)):
        raise RuntimeError('public Cython validation requires the exact prepared installation aliases')

child = r'''
import contextlib
import importlib.machinery
import json
from pathlib import Path
import sys
names = ('pyknotid.spacecurves.chelpers','pyknotid.spacecurves.ccomplexity','pyknotid.cinvariants')
result = dict(numpy_version=None, numpy_2_3_0=False, native_modules={name:False for name in names},
              global_origins={name:False for name in names}, readme_completed=False, public_error=None)
try:
    with contextlib.redirect_stdout(sys.stderr):
        import numpy
        result['numpy_version'] = str(numpy.__version__)
        result['numpy_2_3_0'] = numpy.__version__ == '2.3.0'
        import pyknotid
        from pyknotid.spacecurves import chelpers, ccomplexity
        from pyknotid import cinvariants
        for name, module in zip(names, (chelpers, ccomplexity, cinvariants)):
            result['native_modules'][name] = isinstance(module.__loader__, importlib.machinery.ExtensionFileLoader)
            expected = Path('/app/.agentsfs-state/install-0/lib/python3.13/site-packages') / (name.replace('.', '/') + '.cpython-313-x86_64-linux-gnu.so')
            result['global_origins'][name] = Path(module.__file__).resolve(strict=True) == expected
        # The exact original public README workload; no expected polynomial is invented.
        import pyknotid.make as mk
        import pyknotid.spacecurves as sp
        k = sp.Knot(mk.three_twist(num_points=100))
        out = k.alexander_polynomial(-1)
        result['readme_completed'] = True
except Exception as error:
    result['public_error'] = type(error).__name__
print(json.dumps(result, sort_keys=True))
sys.exit(0 if result['readme_completed'] and result['numpy_2_3_0'] and
         all(result['native_modules'].values()) and all(result['global_origins'].values()) else 1)
'''

def bounded_files():
    resource.setrlimit(resource.RLIMIT_FSIZE, (65536,65536))

with tempfile.TemporaryDirectory(prefix='.public-cython-', dir=root) as scratch:
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = subprocess.run([sys.executable,'-I','-B','-c',child], cwd=scratch, stdout=stdout, stderr=stderr,
                                 timeout=60, preexec_fn=bounded_files)
        if stdout.tell() >= 65536 or stderr.tell() >= 65536:
            raise RuntimeError('public Cython child output exceeded its bound')
        stdout.seek(0)
        if process.returncode and not stdout.read(1):
            # A candidate native-module crash is a stable public false outcome.
            result = dict(numpy_version=None,numpy_2_3_0=False,native_modules={},global_origins={},
                          readme_completed=False,public_error='child_exit')
        else:
            stdout.seek(0)
            result = json.load(stdout)  # Invalid JSON remains an infrastructure error.
        result['readme_exit_code'] = process.returncode
        print(json.dumps(dict(infrastructure_passed=True,public_result=result),sort_keys=True))
PY
