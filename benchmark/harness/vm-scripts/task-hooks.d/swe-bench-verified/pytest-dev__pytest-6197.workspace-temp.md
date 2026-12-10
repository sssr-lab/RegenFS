# Common pytest workspace temporary-state profile

The original image has no TMPDIR override. The pinned pytest implementation
retains nested test directories under Python's default `/tmp`. DeltaFS must
replace its sandbox at each actual checkpoint and recovery must replace the
owned sandbox; both reject nonempty temporary mounts rather than lose state.

Use the task-local preparation helper for a **fresh common profile across every
selected method**. Keep the original source/spec and failed result artifacts.
The helper clones the pristine repository and only adds two empty directories,
`.tox` and `.tox/agentsfs-runtime-tmp`. It sets TMPDIR, TMP and TEMP to the latter
under `/testbed`. It does not run Docker, a model, tests or the official scorer.

```sh
python3 benchmark/harness/vm-scripts/task-hooks.d/swe-bench-verified/pytest-dev__pytest-6197.workspace-temp.py \
  --spec /absolute/path/original-pytest-spec.json \
  --output-source /absolute/path/fresh-pytest-workspace-temp-source \
  --output-spec /absolute/path/fresh-pytest-workspace-temp-spec.json \
  --receipt /absolute/path/fresh-pytest-workspace-temp-preparation.json
```

The receipt proves complete original/copy oracle equality before the addition,
the exact two-directory addition, an unchanged original source, and a Git-clean
prepared tree matching the declared base commit's tree. Original `.gitignore`
already ignores `.tox`; the existing full tracked/nonignored-new candidate patch
export therefore omits legitimate runtime temp without new exclusions. Temp
payload, directories and literal symlinks remain required filesystem oracle and
checkpoint state. Do not delete prior temp, add regenerability permission, or
relax the empty-tmpfs gate.

Before paid runs, separately verify in the exact immutable/resource-matched
sandbox that `tempfile.gettempdir()` returns the declared directory and a real
nested pytest command retains its test files there while `/tmp`, `/var/tmp`,
`/run` and `/dev/shm` remain empty at the original boundary. That probe is a
runtime prerequisite; this helper's source receipt is not runtime acceptance.
Explicit commands that write `/tmp` remain subject to the original guard.

Do not add a common fixed `--basetemp`: nested pytester intentionally removes
outer PYTEST_ADDOPTS and sets its own temporary root. The pinned pytest creates
absolute `/testbed/...` current-directory symlinks. Independent public validation
preserves their literal bytes and validates their complete chains in the copied
container's `/testbed` namespace; actual out-of-workspace links and cycles fail.
Its independent container receives every explicitly declared public sandbox
environment value, including PATH and TMPDIR/TMP/TEMP, through individual Docker
environment overrides. Immutable image defaults remain present. Inspected
container environment values must match the declared fields; host environment
and provider/auditor credentials are not forwarded into the container.

This is an explicit change to common runtime inputs. Use a fresh result root for
ordinary and recovery arms and report the new profile separately from earlier
attempts. Do not merge earlier attempts into a claim of a single frozen profile.
