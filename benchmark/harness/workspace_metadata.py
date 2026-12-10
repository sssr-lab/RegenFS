"""Preserve task tree metadata independently of private host parents."""
from pathlib import Path
import os
import re
import stat


def root_metadata(path):
    info = Path(path).lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('WORKDIR root metadata requires a real directory')
    return dict(uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode))


def validate_binding(binding, image_id, workdir):
    if (not isinstance(binding, dict) or set(binding) != {'schema_version', 'image_id', 'workdir', 'uid', 'gid', 'mode'} or
            type(binding['schema_version']) is not int or binding['schema_version'] != 1 or binding['image_id'] != image_id or binding['workdir'] != workdir or
            re.fullmatch(r'sha256:[0-9a-f]{64}', str(image_id)) is None or
            any(type(binding[key]) is not int or binding[key] < 0 for key in ('uid', 'gid', 'mode')) or
            binding['mode'] > 0o7777):
        raise ValueError('original image/WORKDIR root metadata binding differs')
    return binding


def check_root(path, expected):
    actual = root_metadata(path)
    if actual != {key: expected[key] for key in ('uid', 'gid', 'mode')}:
        raise ValueError('original WORKDIR root metadata differs from staged workspace')
    return actual


def preserve_root(source, target, *, expected=None, mode_deviation_allowed=False):
    """Apply only the new owned root's metadata, never descendants or host parents.

    mode_deviation_allowed: every task phase runs as root, for which the root's
    permission bits grant nothing. A native mount that cannot represent the
    image root mode (ContextFS reports a fixed 0755 and refuses chmod on its
    root) then keeps its own mode; the owner must still match and the caller
    records the deviation. The staged source is always checked.
    """
    wanted = check_root(source, expected) if expected is not None else root_metadata(source)
    try:
        return apply_root_metadata(target, wanted)
    except (OSError, ValueError):
        if not mode_deviation_allowed:
            raise
        actual = root_metadata(target)
        if (actual['uid'], actual['gid']) != (wanted['uid'], wanted['gid']) or actual['mode'] == wanted['mode']:
            raise
        return actual


def _apply_owner_mode(target, current, wanted, *, symlink=False):
    changed_owner = (current['uid'], current['gid']) != (wanted['uid'], wanted['gid'])
    if changed_owner:
        os.chown(target, wanted['uid'], wanted['gid'], follow_symlinks=False)
    # chown may clear set-id bits. Avoid needless mutations on native mounts.
    if not symlink and (changed_owner or current['mode'] != wanted['mode']):
        Path(target).chmod(wanted['mode'])


def apply_root_metadata(target, metadata):
    """Apply numeric owner before mode, then verify the actual mounted root."""
    wanted = {key: metadata[key] for key in ('uid', 'gid', 'mode')}
    if any(type(value) is not int or value < 0 for value in wanted.values()) or wanted['mode'] > 0o7777:
        raise ValueError('invalid WORKDIR root metadata')
    current = root_metadata(target)
    _apply_owner_mode(target, current, wanted)
    return check_root(target, wanted)


def preserve_entry(source, target):
    """Preserve one copied task entry without following a candidate symlink."""
    def fields(info):
        return dict(uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode))
    wanted = Path(source).lstat()
    if stat.S_ISDIR(wanted.st_mode):
        return apply_root_metadata(target, fields(wanted))
    current = Path(target).lstat()
    if stat.S_IFMT(wanted.st_mode) != stat.S_IFMT(current.st_mode):
        raise ValueError('copied task entry type differs from source')
    symlink = stat.S_ISLNK(wanted.st_mode)
    _apply_owner_mode(target, fields(current), fields(wanted), symlink=symlink)
    actual = Path(target).lstat()
    if (stat.S_IFMT(actual.st_mode) != stat.S_IFMT(wanted.st_mode) or
            (actual.st_uid, actual.st_gid) != (wanted.st_uid, wanted.st_gid) or
            (not symlink and stat.S_IMODE(actual.st_mode) != stat.S_IMODE(wanted.st_mode))):
        raise ValueError('copied task entry metadata differs from source')


def copy_task_tree(source, target, *, dirs_exist_ok=False, copy_function=None, ignore=None, hardlinks=None, deterministic=False):
    """Copy task state with numeric owners and destination-only hardlinks.

    Directory metadata is applied at the end of its existing copy traversal.
    An explicit copy_function retains a caller's existing special-file policy,
    including recording and omitting a live special file. Optional ignore and
    hardlinks let the flat observer reuse this traversal for literal exclusions
    and a destination-only link ledger shared across current components. Failures propagate.
    """
    import shutil
    source, target = Path(source), Path(target)
    root_metadata(source)
    hardlinks = {} if hardlinks is None else hardlinks
    def copy_file(src, dst):
        info = Path(src).lstat()
        key = (info.st_dev, info.st_ino)
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1 and key in hardlinks:
            os.link(hardlinks[key], dst)
        else:
            (copy_function or shutil.copy2)(src, dst)
            if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                hardlinks[key] = dst
        if Path(dst).exists() or Path(dst).is_symlink():
            preserve_entry(src, dst)
    def copy_directory(src, dst):
        # Refuse a destination symlink even when merging into an owned root.
        if dst.is_symlink():
            raise ValueError('task copy destination is not a real directory')
        dst.mkdir(parents=True, exist_ok=dirs_exist_ok)
        with os.scandir(src) as entries:
            children = sorted(entries, key=lambda entry: entry.name) if deterministic else list(entries)
        omitted = set(ignore(src, [entry.name for entry in children])) if ignore else set()
        for entry in children:
            if entry.name in omitted:
                continue
            original, child = src / entry.name, dst / entry.name
            if entry.is_symlink():
                child.symlink_to(os.readlink(original))
                shutil.copystat(original, child, follow_symlinks=False)
                preserve_entry(original, child)
            elif entry.is_dir(follow_symlinks=False):
                copy_directory(original, child)
            else:
                copy_file(original, child)
        shutil.copystat(src, dst)
        preserve_entry(src, dst)
    copy_directory(source, target)
    return target
