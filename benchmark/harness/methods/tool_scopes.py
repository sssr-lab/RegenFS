"""Cgroup attachment/drain for common tools; no filesystem checkpoint policy."""
from pathlib import Path

from .external_fs import ExternalFS


class ToolScopes(ExternalFS):
    system = "tool-cgroup"
    scope = "owned Bash descendant cgroup only; no filesystem checkpoint or policy evidence"

    def __init__(self, root, output, events, workspace, container_workspace):
        super().__init__(root, output, events, container_workspace=container_workspace)
        self.workspace = Path(workspace).resolve(strict=True)
        try:
            self.start_proxy()
        except Exception:
            self.close_proxy()
            raise

    def checkpoint(self, _identifier):
        raise NotImplementedError("tool scope instrumentation never creates filesystem checkpoints")

    def restore(self, _receipt):
        raise NotImplementedError("tool scope instrumentation does not restore files or processes")

    def worker_options(self):
        return dict(processBoundary=dict(modulePath="/opt/agentsfs-pi/external/external_boundary.mjs", requireCgroupDrain=True))

    def bind_mounts(self):
        return [(str(self.control), "/external-fs", "rw")]

    def close(self):
        try:
            self.close_proxy()
        finally:
            self.seal_records()
