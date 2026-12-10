#!/usr/bin/env python3
"""Prepare or inspect the fixed official SWE runtime through verified donor adoption."""
import argparse
import fcntl
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
SWE_SUITE='swe-bench-verified'
SWE_LOCK='configs/pi/evaluation/swe-runtime.lock.json'


def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()


def _run(argv,*,env=None,cwd=None,timeout=1800):
    return subprocess.check_output(list(map(str,argv)),cwd=cwd,env=env,text=True,stderr=subprocess.STDOUT,timeout=timeout)


def inspect(root,suite):
    if suite != SWE_SUITE:
        raise ValueError('only SWE requires an original grader runtime')
    return _inspect_swe(root)


def prepare(root,suite,offline=False,*,donor_python=None,donor_receipt=None,fresh=False):
    if suite != SWE_SUITE:
        raise ValueError('only SWE requires an original grader runtime')
    return _prepare_swe(root,donor_python=donor_python,donor_receipt=donor_receipt,fresh=fresh,offline=offline)


def _swe_lock(root):
    path=Path(root)/SWE_LOCK
    if not path.is_file():raise ValueError('SWE runtime lock absent; explicit source setup required')
    lock=json.loads(path.read_text())
    if (lock.get('schema_version')!=1 or lock.get('suite')!=SWE_SUITE or
            lock.get('harness_lock')!='benchmark/tasks/swe-harness-lock.json' or
            lock.get('release')!='v4.1.0' or lock.get('installation') not in ('explicit_verified_donor_only','hashed_binary_or_explicit_verified_donor') or
            lock.get('required_imports')!=['pyarrow.parquet','swebench.harness.run_evaluation']):
        raise ValueError('SWE runtime lock schema/source policy differs')
    if sha(Path(root)/lock['harness_lock'])!=lock['harness_lock_sha256']:
        raise ValueError('SWE harness source lock digest differs')
    if lock['installation']=='hashed_binary_or_explicit_verified_donor':
        fresh=lock.get('fresh',{})
        if (fresh.get('python')!='3.13' or fresh.get('requirements')!='configs/pi/evaluation/swe-runtime.requirements.lock' or
                sha(Path(root)/fresh['requirements'])!=fresh.get('requirements_sha256')):
            raise ValueError('SWE fresh requirements lock path/hash differs')
    return lock


def _swe_host_abi():
    return {'system':platform.system(),'machine':platform.machine(),'libc':list(platform.libc_ver())}


def _swe_environment():
    # Source/dependency preparation never receives provider, Git, Python, HOME,
    # pip or UV configuration. -I also disables caller Python path settings.
    return {k:v for k,v in os.environ.items() if k in {'PATH','TMPDIR','LANG','LC_ALL','SSL_CERT_FILE','SSL_CERT_DIR'}}


def _swe_interpreter_info(python):
    # -S prevents site/.pth execution before dependency validation; -X redirects
    # cache reads under a non-directory while -B prevents all cache writes.
    code='''import sys,sysconfig,platform,pathlib,json
lib=pathlib.Path(sysconfig.get_config_var('LIBDIR') or '')/(sysconfig.get_config_var('LDLIBRARY') or '')
print(json.dumps(dict(executable=sys.executable,version=sys.version,base_prefix=sys.base_prefix,
stdlib=sysconfig.get_path('stdlib'),platstdlib=sysconfig.get_path('platstdlib'),
soabi=sysconfig.get_config_var('SOABI'),cache_tag=sys.implementation.cache_tag,
libpython=str(lib.resolve()) if lib.is_file() else None,
abi=dict(system=platform.system(),machine=platform.machine(),libc=list(platform.libc_ver())))))'''
    return json.loads(_run([python,'-I','-S','-B','-X','pycache_prefix=/dev/null','-c',code],env=_swe_environment(),timeout=60))


def _swe_file_map(directory,*,stdlib=False):
    """Bind every installed data/metadata/native/bytecode file and link.

    Global site packages are not donor dependencies: adoption rejects enabled
    system site packages and package probing checks the isolated site path.
    """
    directory=Path(directory)
    result={}
    for path in sorted(directory.rglob('*')):
        relative=path.relative_to(directory)
        if stdlib and any(part in ('site-packages','dist-packages') for part in relative.parts):continue
        if path.is_symlink():
            target=path.resolve(strict=True)
            result[str(relative)]={'link':os.readlink(path),'target':str(target),
                                   'target_sha256':sha(target) if target.is_file() else None}
        elif path.is_file():result[str(relative)]={'sha256':sha(path),'mode':path.stat().st_mode&0o777}
    return result


def _swe_source_inventory(venv,info,lock,root):
    sites=sorted(set(venv.glob('lib/python*/site-packages')) | set(venv.glob('lib64/python*/site-packages')))
    sites=sorted({p.resolve() for p in sites if p.resolve().is_relative_to(venv.resolve())})
    for site in sites:
        for pth in site.glob('*.pth'):
            for line in pth.read_text().splitlines():
                line=line.strip()
                if not line or line.startswith('#'):continue
                if line.startswith(('import ','import\t')):
                    raise ValueError('SWE donor executable .pth is unsupported; dependency closure cannot be verified')
                if not (site/line).resolve().is_relative_to(venv.resolve()):
                    raise ValueError('SWE donor .pth adds an external unmanifested import path')
    distributions=list(importlib.metadata.distributions(path=list(map(str,sites))))
    by_name={}
    for dist in distributions:
        name=dist.metadata['Name']
        if not name:raise ValueError('SWE donor distribution lacks a name')
        normalized=name.lower().replace('_','-')
        if normalized in by_name:raise ValueError('SWE donor has ambiguous duplicate distributions')
        by_name[normalized]=dist
    dist=by_name.get('swebench')
    if dist is None or dist.version!=lock['release'].lstrip('v'):
        raise ValueError('SWE donor lacks exact original SWE-bench source version')
    if 'pyarrow' not in by_name:raise ValueError('SWE donor lacks pyarrow dependency')
    harness=json.loads((Path(root)/lock['harness_lock']).read_text())
    installed={str(p) for p in (dist.files or []) if str(p).startswith('swebench/') and str(p).endswith('.py')}
    if installed!=set(harness['package_python_sha256']):
        raise ValueError('SWE donor official source file set differs')
    package=Path(dist.locate_file('swebench'))
    if not package.resolve().is_relative_to(venv.resolve()):raise ValueError('SWE donor source package escaped venv')
    if any(p.is_symlink() and p.is_dir() for p in package.rglob('*')):
        raise ValueError('SWE donor source package has an unbound directory link')
    actual={'swebench/'+str(p.relative_to(package)) for p in package.rglob('*.py') if p.is_file()}
    if actual!=set(harness['package_python_sha256']):
        raise ValueError('SWE donor actual source file set differs from the original lock')
    for relative,digest in harness['package_python_sha256'].items():
        path=Path(dist.locate_file(relative))
        if not path.resolve().is_relative_to(venv.resolve()) or not path.is_file() or sha(path)!=digest:
            raise ValueError('SWE donor official source bytes differ: '+relative)
    return sorted([{'name':d.metadata['Name'],'version':d.version} for d in distributions],key=lambda d:d['name'].lower())


def _swe_snapshot(root,python):
    lock=_swe_lock(root)
    python=Path(python)
    if not python.is_absolute() or not python.is_file() or not os.access(python,os.X_OK):
        raise ValueError('SWE donor interpreter must be an existing absolute executable')
    # Preserve the venv spelling: resolve() would silently select system Python.
    python=Path(os.path.abspath(python));venv=python.parent.parent
    cfg=venv/'pyvenv.cfg'
    if python.parent.name!='bin' or not cfg.is_file():raise ValueError('SWE donor must be an explicit retained venv interpreter')
    settings={k.strip().lower():v.strip().lower() for line in cfg.read_text().splitlines() if '=' in line for k,v in [line.split('=',1)]}
    if settings.get('include-system-site-packages')!='false':raise ValueError('SWE donor must exclude global site packages')
    info=_swe_interpreter_info(python)
    if info['executable']!=str(python):raise ValueError('SWE donor interpreter path differs from requested executable')
    abi=info['abi'];host=_swe_host_abi()
    if abi!=host or (abi['system'].lower()+'-'+abi['machine']) not in lock['platforms']:
        raise ValueError('SWE donor ABI/platform differs from this target')
    inventory=_swe_source_inventory(venv,info,lock,root)
    files=_swe_file_map(venv)
    retained={}
    stdlib_roots={Path(info['stdlib']).resolve(),Path(info['platstdlib']).resolve()}
    pending=stdlib_roots | {python.resolve(strict=True)}
    if info.get('libpython'):pending.add(Path(info['libpython']).resolve(strict=True))
    pending.update(Path(item['target']) for item in files.values() if 'target' in item)
    # Traverse retained symlink dependencies to closure. A directory link's
    # target bytes must be bound as well as its pathname; do not follow cycles.
    while pending:
        path=min(pending);pending.remove(path);path=path.resolve(strict=True)
        if path.is_relative_to(venv.resolve()) or str(path) in retained:continue
        if path==Path(path.anchor):raise ValueError('SWE donor retained dependency cannot be a filesystem root')
        if path.is_dir():
            mapping=_swe_file_map(path,stdlib=path in stdlib_roots)
            retained[str(path)]={'kind':'directory','files':mapping}
            pending.update(Path(item['target']) for item in mapping.values()
                           if 'target' in item and not Path(item['target']).is_relative_to(path))
        elif path.is_file():retained[str(path)]={'kind':'file','sha256':sha(path),'mode':path.stat().st_mode&0o777}
        else:raise ValueError('SWE retained dependency path is not a regular file/directory')
    return {'schema_version':1,'kind':'explicit_swe_runtime_donor','suite':SWE_SUITE,
            'runtime_lock_sha256':sha(Path(root)/SWE_LOCK),'swe_harness_lock_sha256':lock['harness_lock_sha256'],
            'python':str(python),'venv':str(venv),'interpreter':info,'python_sha256':sha(python),
            'distributions':inventory,'files':files,'retained_path_dependencies':retained}


def _swe_probe(root,python):
    code='''import sys,json,sysconfig
sys.path.insert(0,sys.argv[1])
from swe_adapter import official_modules
lock,workdir,*_=official_modules()
import pyarrow.parquet,pyarrow,swebench
from swebench.harness.run_evaluation import run_instance
print(json.dumps(dict(executable=sys.executable,version=lock['release'].lstrip('v'),
pyarrow_version=pyarrow.__version__,workdir=workdir,soabi=sysconfig.get_config_var('SOABI'),python=sys.version,
packages=dict(swebench=swebench.__file__,pyarrow=pyarrow.__file__))))'''
    return json.loads(_run([python,'-I','-B','-X','pycache_prefix=/dev/null','-c',code,Path(root)/'benchmark/tasks'],env=_swe_environment(),timeout=120))


def _swe_artifact(root):
    lock=_swe_lock(root)
    key=hashlib.sha256(json.dumps({'lock':sha(Path(root)/SWE_LOCK),'harness':lock['harness_lock_sha256'],
                                 'abi':_swe_host_abi()},sort_keys=True).encode()).hexdigest()[:24]
    return Path(root)/'benchmark/.cache/original-graders'/SWE_SUITE/key


def _swe_validate_donor(root,donor):
    if (donor.get('schema_version')!=1 or donor.get('kind')!='explicit_swe_runtime_donor' or
            donor.get('suite')!=SWE_SUITE):raise ValueError('SWE donor receipt schema differs')
    actual=_swe_snapshot(root,donor['python'])
    if actual!=donor:raise ValueError('SWE donor interpreter/dependency bytes or retained path manifest differs')
    return actual


def _swe_result(root,artifact,manifest):
    donor=manifest['donor'];path=artifact/'manifest.json'
    dependency_digest=hashlib.sha256(json.dumps({'files':donor['files'],'retained':donor['retained_path_dependencies']},sort_keys=True).encode()).hexdigest()
    return {'ready':True,'suite':SWE_SUITE,'lock_sha256':sha(Path(root)/SWE_LOCK),
            'swe_harness_lock_sha256':donor['swe_harness_lock_sha256'],
            'manifest_path':str(path.resolve()),'manifest_sha256':sha(path),'python':donor['python'],
            'artifact_dir':str(artifact.resolve()),'dependency_manifest_sha256':dependency_digest,
            'retained_path_dependencies':sorted(donor['retained_path_dependencies'])}


def _inspect_swe(root):
    root=Path(root).resolve();artifact=_swe_artifact(root);path=artifact/'manifest.json'
    if not path.is_file():raise ValueError('isolated original SWE runtime absent; explicit common --setup with donor required')
    manifest=json.loads(path.read_text())
    if (manifest.get('schema_version')!=1 or manifest.get('suite')!=SWE_SUITE or
            manifest.get('lock_sha256')!=sha(root/SWE_LOCK)):
        raise ValueError('SWE runtime manifest source lock differs')
    donor=_swe_validate_donor(root,manifest['donor'])
    probe=_swe_probe(root,donor['python'])
    if probe!=manifest['probe']:raise ValueError('SWE runtime interpreter/import identity differs')
    return _swe_result(root,artifact,manifest)


def _fresh_swe_python(root,artifact,lock,*,offline):
    fresh=lock.get('fresh')
    if not fresh:
        raise ValueError('SWE fresh installation requires exact hashed dependency closure')
    if sys.implementation.name!='cpython' or sys.version_info[:2]!=(3,13):
        raise ValueError('SWE fresh binary lock requires CPython 3.13')
    environment=Path(tempfile.mkdtemp(prefix='fresh-venv-',dir=artifact.parent))
    python=environment/'bin/python'
    env=_swe_environment()
    _run([sys.executable,'-I','-m','venv',environment],env=env)
    install=[python,'-I','-B','-m','pip','--isolated','install','--require-hashes',
             '--only-binary=:all:','--no-deps','--force-reinstall','--no-compile','--no-input','--disable-pip-version-check',
             '-r',Path(root)/fresh['requirements']]
    install+=['--no-index'] if offline else ['--index-url','https://pypi.org/simple']
    _run(install,env=env)
    _run([python,'-I','-B','-m','pip','--isolated','check'],env=env)
    return python


def _prepare_swe(root,*,donor_python=None,donor_receipt=None,fresh=False,offline=False):
    root=Path(root).resolve();artifact=_swe_artifact(root)
    if donor_python is not None and donor_receipt is not None:raise ValueError('select one explicit SWE donor input')
    if fresh and (donor_python is not None or donor_receipt is not None):
        raise ValueError('fresh SWE installation and explicit donor inputs are mutually exclusive')
    donor=None
    if donor_receipt is not None:donor=_swe_validate_donor(root,json.loads(Path(donor_receipt).read_text()))
    elif donor_python is not None:donor=_swe_snapshot(root,donor_python)
    artifact.parent.mkdir(parents=True,exist_ok=True)
    with (artifact.parent/'.setup.lock').open('a') as lockfile:
        fcntl.flock(lockfile,fcntl.LOCK_EX)
        if (artifact/'manifest.json').exists():
            current=_inspect_swe(root)
            if donor is not None and donor!=json.loads((artifact/'manifest.json').read_text())['donor']:
                raise ValueError('explicit SWE donor differs from retained runtime; choose a new owned cache')
            return current
        if artifact.exists():raise ValueError('incomplete SWE runtime receipt retained; choose a new owned cache')
        if donor is None:
            if not fresh:
                raise ValueError('SWE runtime requires explicit verified donor or explicit fresh hashed dependency closure setup')
            donor=_swe_snapshot(root,_fresh_swe_python(root,artifact,_swe_lock(root),offline=offline))
        probe=_swe_probe(root,donor['python'])
        if (probe['executable']!=donor['python'] or probe['version']!='4.1.0' or probe['workdir']!='/testbed' or
                probe['python']!=donor['interpreter']['version'] or probe['soabi']!=donor['interpreter']['soabi']):
            raise ValueError('SWE donor interpreter/source import identity differs')
        packages=probe.get('packages',{})
        if set(packages)!={'swebench','pyarrow'} or any(not Path(p).resolve().is_relative_to(Path(donor['venv']).resolve()) for p in packages.values()):
            raise ValueError('SWE imported package escaped the verified donor environment')
        expected_pyarrow=next(d['version'] for d in donor['distributions'] if d['name'].lower()=='pyarrow')
        if probe['pyarrow_version']!=expected_pyarrow:raise ValueError('SWE imported pyarrow version differs from donor metadata')
        # Detect mutation during imports before publishing any ready receipt.
        _swe_validate_donor(root,donor)
        manifest={'schema_version':1,'suite':SWE_SUITE,'lock_sha256':sha(root/SWE_LOCK),
                  'donor':donor,'probe':probe,'acquisition':'fresh_hashed_binary' if fresh else 'explicit_retained_donor',
                  'qualification':'verified installed files/imports and retained target paths; fresh acquisition also verifies locked binary artifacts; no Docker grading, task or native qualification'}
        artifact.mkdir();path=artifact/'manifest.json'
        path.write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
        return _inspect_swe(root)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=['prepare','inspect']);parser.add_argument('--suite',required=True,choices=[SWE_SUITE]);parser.add_argument('--root',type=Path,default=ROOT);parser.add_argument('--offline',action='store_true');parser.add_argument('--fresh',action='store_true',help='explicit owned CPython3.13 binary/hash locked installation')
    donor=parser.add_mutually_exclusive_group();donor.add_argument('--donor-python',type=Path);donor.add_argument('--donor-receipt',type=Path)
    args=parser.parse_args()
    if args.action=='inspect' and (args.donor_python or args.donor_receipt or args.fresh):parser.error('donor options require explicit prepare')
    print(json.dumps(prepare(args.root,args.suite,args.offline,donor_python=args.donor_python,donor_receipt=args.donor_receipt,fresh=args.fresh) if args.action=='prepare' else inspect(args.root,args.suite),sort_keys=True))


if __name__=='__main__':main()
