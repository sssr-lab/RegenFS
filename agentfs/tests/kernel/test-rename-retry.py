#!/usr/bin/env python3
"""Compile shared routing/classification callers with deterministic invalidation.

Only kernel services are substituted. No production fault hooks are required.
This tests retry decisions, result reset and reference balance, not RCU itself;
test-dynamic-namespace.sh supplies live-kernel concurrency/lifetime coverage.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

TOOLS = Path(__file__).resolve().parent
# White-box: compile the kernel's own helpers; KERNEL_TREE selects the kernel checkout.
SOURCE = Path(os.environ.get('KERNEL_TREE', TOOLS.parents[2] / 'linux-6.12')) / 'fs/overlayfs'


def function(text, name):
    match = re.search(r"^(?:static )?[\w *]+\b" + name + r"\(", text, re.M)
    if not match:
        raise RuntimeError(f"missing function: {name}")
    end = text.index("\n}\n", match.start()) + 3
    return text[match.start():end]


policy = (SOURCE / "agentfs_policy.c").read_text()
classify = (SOURCE / "agentfs_classify.c").read_text()
header = (SOURCE / "overlayfs.h").read_text()
bound = re.search(r"^#define AGENTFS_RENAME_MAX_ATTEMPTS\s+\d+", header, re.M)
functions = [function(policy, name) for name in (
    "agentfs_dentry_name_matches",
    "agentfs_dentry_matches_path", "agentfs_dentry_find_path_root",
    "agentfs_dentry_ancestors_path",
    "agentfs_rule_grouped", "agentfs_dynamic_link_same_root",
    "agentfs_dynamic_contains_rules",
    "agentfs_path_components",
    "agentfs_rule_matches", "agentfs_dynamic_rule_score", "agentfs_dynamic_apply",
)]
functions += [function(classify, name) for name in (
    "agentfs_policy_for_dentry", "agentfs_classify_dentry",
)]
with tempfile.TemporaryDirectory(prefix="agentfs-rename-retry-") as tmp:
    tmp = Path(tmp)
    (tmp / "walks.h").write_text((bound[0] + "\n" if bound else "") + "\n".join(functions))
    binary = tmp / "test"
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra",
                    "-Werror", "-Wno-unused-parameter", "-Wno-sign-compare", "-I", str(tmp),
                    str(TOOLS / "rename-retry-test.c"), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=10)
