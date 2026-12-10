"""Explicit empty image tmp roots and a local-only privileged-owner double."""
from contextlib import contextmanager
import io
import os
from pathlib import Path
import tarfile
from unittest.mock import patch


def with_empty_tmp(state, archives):
    archives = dict(archives)
    for path in state['temporary_aliases']:
        if path in archives:
            continue
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode='w', format=tarfile.GNU_FORMAT) as archive:
            member = tarfile.TarInfo(Path(path).name); member.type = tarfile.DIRTYPE
            member.uid, member.gid, member.mode = 0, 0, 0o1777
            archive.addfile(member)
        archives[path] = payload.getvalue()
    return archives


@contextmanager
def root_tmp_ownership(workspace, aliases):
    """Only model root chown/readback when the local test is not privileged."""
    if os.geteuid() == 0:
        yield
        return
    roots = {Path(workspace).resolve() / relative for relative in aliases.values()}
    owned = set()
    original_lstat, original_chown = Path.lstat, os.chown
    def chown(path, uid, gid, **kwargs):
        if Path(path) in roots and (uid, gid) == (0, 0):
            assert kwargs.get('follow_symlinks') is False
            owned.add(Path(path)); return
        return original_chown(path, uid, gid, **kwargs)
    def lstat(path):
        info = original_lstat(path)
        if path in owned:
            class RootOwned:
                st_uid, st_gid = 0, 0
                def __getattr__(self, key): return getattr(info, key)
            return RootOwned()
        return info
    with patch('os.chown', side_effect=chown), patch.object(Path, 'lstat', lstat):
        yield
