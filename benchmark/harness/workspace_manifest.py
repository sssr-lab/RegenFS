"""Repeated full-tree workspace manifests for rollback correctness.

The schema is the shared ``common.oracle`` one, so ``common.compare_oracles``
compares them. A scanner remembers each regular file's digest by device,
inode, size, mtime and ctime, and rehashes only files whose metadata changed
since its previous scan.
"""
import fnmatch
import hashlib
import os
import stat

COMPARED = ["existence", "type", "mode", "sha256", "symlink_target", "hardlink_relationship", "root_metadata"]
NOT_COMPARED = ["timestamps", "child_uid", "child_gid", "xattrs", "sparse_extent_layout"]


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class ManifestScanner:
    def __init__(self, root, excludes=()):
        self.root, self.excludes = os.fspath(root), list(excludes)
        self.digests = {}

    def scan(self):
        root_stat = os.lstat(self.root)
        if not stat.S_ISDIR(root_stat.st_mode):
            raise ValueError("workspace root must be a real directory")
        entries, identities, digests = {}, {}, {}

        def walk(directory, prefix):
            for child in sorted(os.scandir(directory), key=lambda item: item.name):
                if not prefix and any(fnmatch.fnmatchcase(child.name, pattern) for pattern in self.excludes):
                    continue
                relative = prefix + "/" + child.name if prefix else child.name
                st = child.stat(follow_symlinks=False)
                item = {"mode": stat.S_IMODE(st.st_mode)}
                if stat.S_ISREG(st.st_mode):
                    key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                    digests[key] = self.digests.get(key) or file_sha256(child.path)
                    item.update(type="file", size=st.st_size, sha256=digests[key])
                    identities.setdefault((st.st_dev, st.st_ino), []).append(relative)
                elif stat.S_ISDIR(st.st_mode):
                    item["type"] = "directory"
                    walk(child.path, relative)
                elif stat.S_ISLNK(st.st_mode):
                    item.update(type="symlink", target=os.readlink(child.path))
                else:
                    item.update(type="special", file_type=stat.S_IFMT(st.st_mode), rdev=st.st_rdev)
                entries[relative] = item

        walk(self.root, "")
        self.digests = digests
        for paths in identities.values():
            if len(paths) > 1:
                for path in paths:
                    entries[path]["hardlink_group"] = min(paths)
        return {"schema_version": 1, "root_excludes": self.excludes, "entries": entries,
                "root_metadata": dict(uid=root_stat.st_uid, gid=root_stat.st_gid, mode=stat.S_IMODE(root_stat.st_mode)),
                "compared": COMPARED, "not_compared": NOT_COMPARED}
