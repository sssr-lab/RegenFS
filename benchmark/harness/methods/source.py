"""Fail closed on external source drift; all builds live outside sources."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts'))
try:
    from patch_series import replay_tree, series_paths, source_tree
finally:
    sys.path.pop(0)

PINS = {"contextfs": "5daff08f620cfcd04384e16f5fe34829a874bba9",
        "crab": "9607d61a41dc44358cf078c4b438bfd971c8ee9d"}


def source_receipt(root: Path, system: str):
    source = Path(root) / "baseline" / system
    def git(*args):
        return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()
    head = git("rev-parse", "HEAD")
    if head != PINS[system]:
        raise RuntimeError(system + " source HEAD differs from fixed public pin")
    if git("status", "--porcelain", "--untracked-files=all"):
        raise RuntimeError(system + " source is modified; no patches/copies are accepted")
    return dict(source=str(source.resolve()), source_commit=head, source_policy="pinned-unmodified")


def series_receipt(root: Path, system: str):
    """A clean submodule whose tree is exactly its pin plus patches/<system>/series."""
    source = (Path(root) / "baseline" / system).resolve()
    tree = source_tree(source)
    if tree is None:
        raise RuntimeError(system + " source has uncommitted or untracked files")
    expected = replay_tree(source, PINS[system], series_paths(Path(root) / "patches" / system))
    if tree != expected:
        raise RuntimeError(system + " source differs from its pin plus patches/" + system + "/series")
    return dict(source=str(source), source_commit=PINS[system], source_tree=tree, source_policy="pinned-patched")
