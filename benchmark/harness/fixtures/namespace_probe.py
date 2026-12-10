"""Independent named-path probes alongside unmodified readdir tree oracles."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat


def probe(workspace, artifact):
    root, relative = Path(workspace), Path(artifact)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("artifact probe requires an explicitly declared relative path")
    path = root / relative
    try:
        names = sorted(os.listdir(path.parent))
        listing = dict(available=True, names=names, contains_artifact=path.name in names)
    except OSError as error:
        listing = dict(available=False, error=str(error), contains_artifact=None)
    try:
        metadata = path.lstat()
        direct = dict(exists=True, mode=stat.S_IMODE(metadata.st_mode), size=metadata.st_size,
                      type="file" if stat.S_ISREG(metadata.st_mode) else "other",
                      sha256=hashlib.sha256(path.read_bytes()).hexdigest() if stat.S_ISREG(metadata.st_mode) else None)
    except FileNotFoundError:
        direct = dict(exists=False)
    cgroup = Path("/proc/self/cgroup")
    return dict(artifact=artifact, directory_listing=listing, direct_lookup=direct,
                listing_lookup_disagree=listing.get("contains_artifact") is not None and
                    listing["contains_artifact"] != direct["exists"],
                process=dict(pid=os.getpid(), uid=os.getuid(), gid=os.getgid(),
                             cgroup=cgroup.read_text() if cgroup.is_file() else None))


def command(workspace, artifact):
    # Execute the same bounded read-only probe inside the actual scoped Pi
    # Bash tool; no host Docker exec is presented as a model tool receipt.
    import inspect
    source = "import hashlib,json,os,stat\nfrom pathlib import Path\n" + inspect.getsource(probe)
    source += "\nprint(json.dumps(probe(" + repr(str(workspace)) + "," + repr(artifact) + "),sort_keys=True))"
    return "python3 -c " + shlex.quote(source)


def tool_receipt(records, expected_command):
    from auditing import pi_transcript
    rows, _ = pi_transcript(records)
    for row in reversed(rows):
        result = row.get("result", {})
        if (row.get("event_type") != "tool_end" or row.get("tool") != "bash" or
                row.get("arguments", {}).get("command") != expected_command or
                result.get("isError") is not False or result.get("details", {}).get("exitCode") != 0):
            continue
        content = result.get("structuredContent", {}).get("output")
        if not isinstance(content, str):
            content = "".join(block.get("text", "") for block in result.get("content", []) if block.get("type") == "text")
        return dict(observation=json.loads(content), call_id=row["call_id"],
                    source_event_sha256=row["source_event_sha256"], authority="actual scoped Pi Bash tool end")
    raise RuntimeError("actual Pi Bash namespace probe lacks a successful structured execution receipt")
