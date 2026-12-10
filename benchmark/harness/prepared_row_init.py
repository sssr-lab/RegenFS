"""Validate preparation closeout before the existing disposable-row initializer.

The argv builder embeds the bounded helper for frozen bases that predate this
module. It does not change the original initializer or launch a task command.
"""


def prune_preparation_ancestors(removed_roots, disk, mountpoint='/mnt/experiment'):
    """Remove only empty ancestors of already-removed, receipt-declared roots."""
    import os
    import stat
    from pathlib import Path
    mountpoint = Path(mountpoint)
    if not mountpoint.is_absolute() or mountpoint.resolve() != mountpoint or not removed_roots:
        raise ValueError('canonical mountpoint and declared removed roots required')
    ancestors = set()
    for value in removed_roots:
        root = Path(value)
        if not root.is_absolute() or root.resolve() != root or root == mountpoint or not root.is_relative_to(mountpoint) or root.exists() or root.is_symlink():
            raise ValueError('declared preparation root is not absent/canonical/beneath mountpoint')
        ancestors.update(parent for parent in root.parents if parent != mountpoint and parent.is_relative_to(mountpoint))
    observed = {}
    for path in sorted(ancestors | {mountpoint}):
        if disk.mounted_at(str(path)) is not None:
            raise ValueError('preparation ancestor or mountpoint is mounted')
        if not path.exists() and not path.is_symlink():
            continue
        info = path.lstat()
        if (path.resolve() != path or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_mode & 0o022 or (path == mountpoint and stat.S_IMODE(info.st_mode) != 0o700)):
            raise ValueError('unsafe preparation ancestor owner/mode/type')
        if any(child not in ancestors for child in path.iterdir()):
            raise ValueError('unknown entry remains; no preparation ancestors removed')
        observed[path] = (info.st_dev, info.st_ino, info.st_uid, info.st_mode)
    removed = []
    for path in sorted(ancestors & observed.keys(), key=lambda path: (-len(path.parts), str(path))):
        info = path.lstat()
        if (info.st_dev, info.st_ino, info.st_uid, info.st_mode) != observed[path] or disk.mounted_at(str(path)) is not None:
            raise ValueError('preparation ancestor identity/mount changed')
        path.rmdir()
        removed.append(str(path))
    disk.empty_mountpoint(mountpoint)
    return removed


def preinit_argv(root, bindings, row, closeout_path, canonical_sha256):
    """New-config argv only: validate old closeout, prune, then original row init."""
    import inspect
    if not (type(row) is int and row >= 0 and isinstance(canonical_sha256, str) and len(canonical_sha256) == 64 and
            all(char in '0123456789abcdef' for char in canonical_sha256)):
        raise ValueError('nonnegative row and canonical JSON SHA required')
    program = inspect.getsource(prune_preparation_ancestors) + r'''
import argparse, hashlib, importlib, json, os, stat, sys
from pathlib import Path
p=argparse.ArgumentParser()
for name in ('root','bindings','closeout','canonical-sha256','serial'):p.add_argument('--'+name,required=True)
p.add_argument('--row',required=True,type=int);p.add_argument('--bytes',required=True,type=int,dest='size')
a=p.parse_args()
if a.row<0:raise ValueError('nonnegative row required')
if sys.platform!='linux' or os.geteuid()!=0:raise ValueError('owned Linux root initialization required')
root=Path(a.root); receipt=Path(a.closeout); binding=Path(a.bindings)
if any(not path.is_absolute() or path.resolve()!=path for path in (root,receipt,binding)):raise ValueError('canonical guest paths required')
info=receipt.lstat()
if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode & 0o022:raise ValueError('unsafe closeout receipt')
record=json.loads(receipt.read_text())
if hashlib.sha256(json.dumps(record,sort_keys=True,separators=(',',':')).encode()).hexdigest()!=a.canonical_sha256:raise ValueError('closeout canonical JSON differs')
if record['archives_verified'] is not True or record['state']!='prepared_roots_retired' or record['tasks_started']!=0:raise ValueError('closeout lacks original archive/removal contract')
if hashlib.sha256(binding.read_bytes()).hexdigest()!=record['row_bindings_sha256']:raise ValueError('original row binding changed')
if not Path(record['runtime']['artifact_dir']).is_relative_to(root) or json.loads(binding.read_text())['root']!=str(root):raise ValueError('closeout/binding source differs')
sys.path[:0]=[str(root/'benchmark/harness'),str(root/'benchmark/harness/trace')]
prep=importlib.import_module('vm_batch_prepare'); row_init=importlib.import_module('vm_row_init')
if any(Path(module.__file__).resolve()!=root/'benchmark/harness'/(module.__name__+'.py') for module in (prep,row_init)):raise ValueError('foreign row-init modules')
removed=prune_preparation_ancestors([item['path'] for item in record['removed']],prep.guest_helper().disk)
print(json.dumps(dict(preparation_ancestors_removed=removed)),flush=True)
print(json.dumps(row_init.initialize(json.loads(binding.read_text()),a.row,a.serial,a.size),sort_keys=True))
'''
    return ['python3','-I','-B','-c',program,'--root',str(root),'--bindings',str(bindings),'--row',str(row),
            '--closeout',str(closeout_path),'--canonical-sha256',canonical_sha256]
