#!/usr/bin/env python3
"""Restore prepared initial assets for one existing frozen row, before timing."""
import argparse
import copy
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile

WORK=Path('/mnt/experiment')
CRAB_FILES={'environment.json','engine-config.json','image-packages.txt','preparation-owner.json'}


def require(value,reason):
    if not value:raise ValueError(reason)


def open_asset(description,helper,stack):
    archive=Path(description['archive'])
    require(archive.is_absolute() and archive.resolve()==archive and archive.is_file(),'explicit canonical asset archive required')
    roots=[Path(value) for value in description['archive_restore_roots']]
    require(roots and all(path.is_absolute() and path.resolve()==path and path!=WORK and path.is_relative_to(WORK)
        and not path.is_relative_to(WORK/'crab') for path in roots),'restore roots must be new work-disk paths outside the pool')
    source=stack.enter_context(archive.open('rb'))
    require(hashlib.file_digest(source,'sha256').hexdigest()==description['sha256'],'initial asset archive checksum differs')
    source.seek(0)
    bundle=stack.enter_context(tarfile.open(fileobj=source,mode='r:*'))
    members=helper.archive_members(bundle,description)
    return dict(archive=bundle,members=members,roots=roots,index={member.name:member for member in members})


def member_bytes(asset,path):
    name=str(PurePosixPath(path).relative_to('/'))
    member=asset['index'].get(name)
    require(member is not None and member.isfile(),'exact frozen JSON must be an archived regular member: '+str(path))
    return asset['archive'].extractfile(member).read()


def restore(asset,helper):
    for root in asset['roots']:
        require(root.resolve()==root and not root.exists() and not root.is_symlink(),'initial asset root already exists; preserve and reconcile: '+str(root))
    helper.restore_dependencies(asset['archive'],asset['members'])


def resolve_selected(spec,plan,captured,row):
    from cli import parser,resolve_spec
    from evaluation import verify_spec_binding,_hash
    from workspace_metadata import check_root
    require(spec==captured['spec'],'restored frozen spec differs from captured row')
    resolved,limits=resolve_spec(parser().parse_args(['experiment','--runtime-profile','linux-criu']),copy.deepcopy(spec))
    verify_spec_binding(resolved)
    require(resolved==captured['spec'] and limits==captured['limits'],'original selected-row resolution/limits changed')
    require(resolved['evaluation']['trial_index']==row and plan['trials'][row]['spec_sha256']==resolved['evaluation']['spec_sha256'] and
        resolved['evaluation']['plan_sha256']==_hash(plan),
        'selected row index/spec binding differs from original frozen plan')
    check_root(Path(resolved['workspace']),resolved['workspace_metadata'])
    return resolved,limits


def initialize(bindings,row,serial,size):
    require(sys.platform=='linux' and os.geteuid()==0,'row initialization requires the owned Linux root guest')
    require(type(row) is int and row>=0,'original zero-based frozen row required')
    root=Path(bindings['root'])
    require(root.is_absolute() and root.resolve()==root and root.is_dir(),'explicit existing normal source root required')
    script=root/'debian13-qemu/experiment-guest-init.py'
    require(bindings.get('guest_init_helper',str(script))==str(script),'guest init must use the selected repository helper')
    require(script.is_absolute() and script.resolve()==script and script.is_file(),'explicit current guest-init helper required')
    definition=importlib.util.spec_from_file_location('row_owned_guest_init',script)
    helper=importlib.util.module_from_spec(definition);definition.loader.exec_module(helper)
    sys.path[:0]=[str(root/'benchmark/harness'),str(root/'benchmark/tasks')]
    import cli,runtime_setup
    require(Path(cli.__file__).resolve().is_relative_to(root/'benchmark/harness') and
        Path(runtime_setup.__file__).resolve().is_relative_to(root/'benchmark/harness'),'normal first-party imports differ from selected source root')
    with ExitStack() as stack:
        frozen=open_asset(bindings['frozen_assets'],helper,stack)
        capture_bytes=member_bytes(frozen,bindings['captured_trials_path'])
        captured=json.loads(capture_bytes)
        plan_bytes=member_bytes(frozen,bindings['plan_path']);plan=json.loads(plan_bytes)
        require(isinstance(captured,list) and len(captured)==len(plan['trials']) and row<len(captured),'frozen plan/capture row differs')
        for original in plan['trials']:
            name=str(PurePosixPath(original['spec']).relative_to('/'))
            require(name in frozen['index'] and frozen['index'][name].isfile(),'full frozen plan lacks a named spec member')
        selected=captured[row];spec=selected['spec'];identity=spec['identity']
        require(identity in bindings['task_assets'],'selected original task has no named initial asset')
        task=open_asset(bindings['task_assets'][identity],helper,stack)
        assets=[frozen,task];crab=None
        command=[sys.executable,'-I','-B',str(script),'prepare','--serial',serial,'--bytes',str(size)]
        if spec['system']=='crab':
            pool_bytes=bindings['crab_pool_bytes']
            require(type(pool_bytes) is int and pool_bytes>0 and pool_bytes%4096==0,'explicit aligned CRAB pool bytes required')
            crab=open_asset(bindings['crab_assets'][identity],helper,stack)
            environment=Path(spec['native_environment']['directory'])
            require(crab['roots']==[environment],'CRAB pure configuration root differs from selected original environment')
            expected={str((environment/name).relative_to('/')) for name in CRAB_FILES}
            require({member.name for member in crab['members'] if not member.isdir()}==expected and
                all(member.isfile() or member.isdir() and PurePosixPath('/')/member.name==PurePosixPath(environment)
                    for member in crab['members']),'CRAB archive must contain only its four pure configuration files')
            assets.append(crab)
            command+=['--crab-pool','afsexperiment','--crab-pool-bytes',str(pool_bytes)]
        roots=[path for asset in assets for path in asset['roots']]
        require(all(left!=right and not left.is_relative_to(right) and not right.is_relative_to(left)
            for index,left in enumerate(roots) for right in roots[index+1:]),'initial asset roots overlap')
        # This is the only disk initialization. No task/build/daemon runs here.
        subprocess.run(command,check=True)
        for asset in assets:restore(asset,helper)
        require(Path(bindings['captured_trials_path']).read_bytes()==capture_bytes and
            Path(bindings['plan_path']).read_bytes()==plan_bytes,'restored full frozen files changed')
        plan_row=plan['trials'][row]
        restored=json.loads(Path(plan_row['spec']).read_text())
        resolved,limits=resolve_selected(restored,plan,selected,row)
        runtime=runtime_setup.inspect_runtime(root)
        require(runtime.get('ready') is True,'fixed installed runtime is not ready')
        if spec['system']=='contextfs':
            from methods.contextfs import prepared_build
            prepared_build(root,resolved['native_build_dir'],ebpf=True)
        if crab is not None:
            from native_environment import inspect_crab_environment
            require(json.loads((Path(resolved['native_environment']['directory'])/'environment.json').read_text())==resolved['native_environment'],
                'restored CRAB pure configuration differs from selected frozen spec')
            inspect_crab_environment(root,runtime,resolved['native_environment'])
        return dict(row=row,identity=identity,system=resolved['system'],spec=plan_row['spec'],
            spec_sha256=resolved['evaluation']['spec_sha256'],limits=limits,
            qualification='selected frozen-row initial assets restored and inspected only; no setup/task/model/scorer')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bindings',type=Path,required=True)
    parser.add_argument('--row',type=int,required=True)
    parser.add_argument('--serial',required=True)
    parser.add_argument('--bytes',type=int,dest='size',required=True)
    args=parser.parse_args()
    print(json.dumps(initialize(json.loads(args.bindings.read_text()),args.row,args.serial,args.size),sort_keys=True))


if __name__=='__main__':main()
