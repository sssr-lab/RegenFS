# W4 deterministic workloads

The first-party suite of the experiment plan's W4 (`docs/experiment-plan.md`
§3). Each task is an ordinary Harbor-format task (`task.toml`,
`instruction.md`, `environment/Dockerfile`, `tests/test.sh`), run like any W1
task as catalog entries (`benchmark/run.sh run`, which drives `vm run`), on a W4
base (usage.md, "Several hosts"). A task's `script.json` is an
open-loop model: one response per model turn (a tool call or a text), with a
branch per recovery epoch, each response after a fixed 1.97 s. Pi runs every
tool itself. The scorer is the task's own `test.sh`; there is no verifier.

| Family | Tasks | Use |
|---|---|---|
| E3A | `e3a-*`: one file operation or restore shape each, plus three sidecar build cases; the third, `e3a-sidecar-rename`, builds with clang, which renames each object from a temporary file. Three cases exercise the generic admission rule and the 128-route replacement: `e3a-sidecar-evict` (four large objects rewritten every step displace cold routes), `e3a-sidecar-reclaim` (make deletes an admitted object that has an older persistent version) and `e3a-sidecar-rust` (cargo with the official toolchain in `/opt/rust`, no rustup). `e3a-sidecar-rename` and these three run on the RegenFS arms in the catalog block `rollback-sidecar` | E3A |
| W4a | `w4a-git`, `w4a-ripgrep`, `w4a-fmt` (C++, CMake and Ninja) and `w4a-zstd` (C, clang and make): 15 upstream commits each, edited in, built and tested | E1c, E3A, E4 |
| W4b | `w4b-fio` (fio over nine block sizes), `w4b-small` (small files over five counts) and `w4b-build` (traversal, `git status`, and the full build and tests of git, ripgrep, fmt, zstd and Poco; Poco at W4d's start commit, built with the libraries W4d builds and tested with its Foundation, JSON, XML and Util ctest suites), the catalog block `w4b-io`: a task per group, one tool call each, three passes; results survive a row that runs out of budget | — |
| W4b | `w4b-paths`: fio over block sizes (4 KiB, 64 KiB, 1 MiB), small files over counts (1k, 10k, 100k), traversal, `git status`, and the full build and tests of git and ripgrep, in one tool call; no catalog block runs it | E2A |
| W4c | `w4c-depth`: 200 steps of 4 KiB, one tool per step, then a restore to step 1 | E1b |
| W4s | isolated sweeps, a task per level: `w4s-size-*` (whole rewrites of a target beside padding to a fixed total), `w4s-files-*` (a passive tree, ten active files rewritten), `w4s-ip-*` and `w4s-ft-*` (in-place overwrites; a fixed total of tree bytes), all without a restore; `w4s-rsize-*` and `w4s-rfiles-*` (their steps with a restore, at the anchor levels); `w4s-rb-d*` (one history, a restore of that distance; `generate.py --rollback-distances`); `w4s-depth-growth` (`w4c-depth`'s writes without a restore) | — |
| W4m | `w4m-paths`: the path microbenchmark, 49 tool calls of `lib/w4m.py`'s step table: one C engine (`lib/w4m-io.c`) writes `data/` standalone (a foreign writer, the persistent path) and `build/` loaded into GNU make by `lib/w4m.mk` (make created `build/`, admitted as one subtree route: the sidecar path); data path, metadata and the overwrite, rename onto and unlink of checkpointed files, three passes; the image fails to build if its make cannot load objects. `w4m-update`: the same engine and driver (`w4m.py --table update`), 25 tool calls: call 1 writes 256 files of 4 KiB, 16 of 1 MiB, 4 of 32 MiB and 2 of 256 MiB on each path, then three passes update every file in place (opened read-write without truncation, 4 KiB at offset 0), one path and size per call | E2C (§6.3 Table 4a, 4b) |
| W4d | `w4d-poco-w1`: the first window of the Poco affected-component screen, 40 commit endpoints as commit-level replay steps with per-step build and test commands; no restore. `w4d-poco-w1-rollback`: the same window with a restore from step 10 back to step 5, then step 5's build | route policy; W4a timing (Fig 2, Table A4a); E3A |

`w4.json` in each task holds its scripted restores (`[[after tool k, back to
after tool j]]`, consumed by the batch's `task_restores`), for W4a the
upstream provenance, and for `e3a-sidecar-evict`, `-reclaim` and `-rust`
`rollback`: each restore's expected oracle verdict per RegenFS arm and the
names it concerns. `catalog.json` binds every task file; materialization
refuses a tree that differs from it.

Everything under `tasks/` and `catalog.json` is generated:

```sh
benchmark/.cache/test-venv-3.13/bin/python benchmark/w4/generate.py            # E3A, W4b, W4c, W4s
benchmark/.cache/test-venv-3.13/bin/python benchmark/w4/generate.py \
    --upstream benchmark/.cache/w4-upstream                                      # also W4a
... --check                                                                      # fail when stale
```

W4a needs bare clones `git.git`, `ripgrep.git`, `fmt.git` and `zstd.git` under
`--upstream`; without them the committed W4a tasks are kept as they are. A W4a
step is the next first-parent commit after the tag that changes source files
(`.c`/`.h`, `.rs`, `.cc`/`.cpp`/`.h`/`.hpp`); commits in between fold into it,
so each step's tree is exactly that commit's. Changes are Pi `edit` calls checked to reproduce the commit's bytes,
`write` for new files, and one `bash` for removals, links and modes. The image
fetches the pinned source archives by SHA-256 and builds the start commit once,
so the first step builds incrementally; ripgrep vendors the dependency union of
every `Cargo.lock` in the window and uses the official Rust 1.88.0 toolchain
(the window's highest `rust-version`). fmt (`12.1.0`) is configured once with
CMake for Ninja; its test dependency (GoogleTest, fused) is in its own tree,
and its tests are the ones CMake registers (ctest). zstd (`v1.5.7`, a tag on
the release branch; the steps are the dev branch's commits after it) builds
its CLI and two test programs with make and `CC=clang` (clang links through GNU
ld), and runs the test programs with a fixed seed and iteration count.

The zstd script's sixth tool call carries unchanged preceding context so that
its whitespace edit is unique under Pi's matcher.

The catalog block `policy` (`configs/experiments.json`) is the route-policy matrix: six
limits (16, 32, 48, 64, 80, 128), five policies (none, FIFO, LRU, LRU-size, M2), the four
W4a projects and Poco's first window, three repeats, 450 entries such as
`policy.ripgrep.m2.c48.r1` and `policy.poco.lru-write.c64.r2`, Opt timing with the W4
template; a comparison group is one project, capacity and repeat with its five policies,
which run together. Its batches are `policy-<policy>-c<limit>`; select lists them in
`reports-policy.txt`, and the CSV step draws them as one six-slot release.

W4a scripts carry diffs of git (GPL-2.0), ripgrep (MIT or Unlicense), fmt (MIT)
and zstd (BSD-3-Clause or GPL-2.0) source; those licenses apply to that content.

`lru-write` is write-recency LRU without the candidate/victim size gate, displayed as `LRU`;
`lru` keeps that gate and is displayed as `LRU-size`.

## Commit-level replay pilot

[`scripts/make-commit-replay.py`](../../scripts/make-commit-replay.py) exports a
frozen Git version sequence into a fresh directory. Each version step has three
Pi calls: apply the complete source delta, build incrementally, then test. The
script uses the existing 1.97-second fixture response interval. Build products
remain in the workspace between steps. Runtime patch application uses a fixed
Git executable in `PATH`, prepared outside the task workspace; the Git project’s
`/app/git` is rebuilt during replay and cannot serve as the fixed applier. Input
preparation checks the applier and its shared-library closure. It also qualifies
the initial source bytes against the exported manifest: archive transformations
such as CRLF checkout attributes must be resolved explicitly during preparation
and recorded with the resulting input image.

```sh
benchmark/.cache/test-venv-3.13/bin/python scripts/make-commit-replay.py \
  --repo benchmark/.cache/w4-upstream/ripgrep.git \
  --manifest benchmark/w4/tasks/w4a-ripgrep/w4.json --project w4a-ripgrep \
  --strict-first-parent --output /owned/new-ripgrep-replay
```

The repository must already contain the selected commits and source blobs.
Exports include binary Git patches, source manifests, `script.json`,
`replay.json` and `apply_commit.py`. Stage the export read-only at
`/opt/commit-replay` and the prepared initial source at `/app`; these paths are
configurable. Custom projects supply an explicit `start`/`steps` manifest and
`--build-command`/`--test-command`. `--apply-user pgtest` runs patch application
as that account when the project builds under a dedicated user; the explicit
build/test commands should use the same account. The account must already exist
in the prepared image. Development builds must track header dependencies
(e.g. PostgreSQL `configure --enable-depend`). Qualify actual build and test
commands separately from the exporter's source-state checks.

Export qualification checks complete tracked source states before and after
every patch. Runtime apply checks affected source paths, modes and content,
ancestor paths and collisions with generated outputs. Full source verification
is also available outside measured execution:

```sh
python3 /opt/commit-replay/apply_commit.py verify --root /app \
  --step /opt/commit-replay/steps/001.json --state before
```

Patch application and its checks are source-edit task work; report their cost
separately from native save/restore. The commit-level sequence is a separate
workload from the per-file W4a scripts because its checkpoint boundaries differ.

`--strict-first-parent` requires every endpoint to move forward on the same
first-parent chain. Without it an export records other relationships
explicitly; the zstd window's release-tag-to-development-line transition is one
such case. Git's archive-based W4a workload uses bundled `sha1dc/` and leaves the
optional `sha1collisiondetection` gitlink unpopulated. Its matching export uses
`--omit-unchanged-gitlink sha1collisiondetection`; the exporter checks the same
pin at every endpoint and records this source coverage exception.

### Sample PR states within an outer commit

`--expand-pr` treats a merge as one outer endpoint and reconstructs its topic
patches, in original parent order, on the merge's first parent. It selects at
most `--pr-samples N` **internal** states (default **2**), followed by the outer
endpoint once. The preceding outer version supplies the initial state; the
endpoint's build/test is the PR's completion, with no additional merge test.

Each internal selection advances halfway through the remaining commits (rounded
down), reserving at least one commit for every later stage; the final stage
always selects the endpoint. Twelve commits therefore run **6, 9, 12** by
default: two internal samples and one completion. `--pr-samples 1` runs **6, 12**;
`--pr-samples 0` runs only the final state. Small PRs use distinct positions and
retain at most their actual number of commits (one commit means one stage).

All original patches are applied and their source states checked during export.
Changes between selected positions are folded into the next exported patch.
Any mainline changes between the preceding outer endpoint and the merge's first
parent join the first exported stage. Each selected stage retains the existing
apply/build/test three-call sequence, with accumulated build outputs. Sampling
can collapse a temporary change and its later reversal into one stage; the
original commit sequence and selected positions are recorded separately.

```sh
benchmark/.cache/test-venv-3.13/bin/python scripts/make-commit-replay.py \
  --repo benchmark/.cache/w4-upstream/git.git \
  --manifest benchmark/w4/tasks/w4a-git/w4.json --project w4a-git \
  --expand-pr --pr-samples 2 --strict-first-parent \
  --omit-unchanged-gitlink sha1collisiondetection \
  --output /owned/new-git-pr-replay
```

For a squash commit, supply its original PR series explicitly in the input
manifest, alongside `start`/`steps` (or the existing `provenance` object):

```json
{
  "start": "<full starting commit SHA>",
  "steps": ["<full squash endpoint SHA>"],
  "pr_series": {
    "<full squash endpoint SHA>": {
      "commits": ["<first original PR commit SHA>", "<second original PR commit SHA>"]
    }
  }
}
```

`pr_series` requires `--expand-pr`. Supply the complete original linear chain;
`--pr-samples` determines where to build and test. The exporter resolves only
local Git objects. It creates an owned temporary Git index/object store for
source qualification and reads the supplied repository without changing its
index, refs or source tree.

Expansion requires forward first-parent outer progression, a linear original
series, applicable patches, and a final source manifest equal to the outer
endpoint. A topology mismatch, patch conflict or endpoint mismatch emits one
whole-commit stage and a reason in `replay.json`. Invalid explicit inputs,
missing source objects and unsupported source entries fail export. The optional
omitted gitlinks must retain their fixed pins throughout the original series.

`replay.json` contains `pr_expansion` decisions, all original commits, selected
indices and the mainline parent; `source_steps` maps actual stages to their
outer endpoint and grouped source commits. `tools_after_step` is the
cumulative tool boundary **per outer endpoint**. Stage manifests bind the
reconstructed before/after source content; an intermediate `after_commit` is
null because that state need not equal the author's original branch commit.

The PR patches provide source provenance; the fixed build/test schedule is the
experiment's execution rule. Export checks source replay. Qualify the actual
selected builds and tests before registering or measuring a new workload.

### Per-step commands

`--step-commands FILE` replaces the fixed commands: a JSON list with one
`{"build": ..., "test": ...}` per version step, in replay order; its length must
equal the number of commits. It excludes `--build-command`/`--test-command`,
`--project`, manifest `commands` and `--expand-pr`. `replay.json` records the
list and its sha256, and each source step its commands. Any project exports from
explicit `--start`/`--commit` (or a `{start, steps}` manifest); `--project` only
names a W4a project's fixed commands.

## W4d: Poco affected-component replays

`w4d-poco-w1` is the first of the three pre-registered windows of the Poco screen,
and the one the evaluation runs: pocoproject/poco `main`, cutoff 2026-11-01, 40 eligible commits
per window, folds kept. Each step
applies the endpoint's full tree diff with the fixed applier, then runs the
window's `plan.json` build (its configure command on the existing cache, then
`cmake --build cmake-build --target <libraries> <affected runners>`) and test
(ctest of those testsuites, 900 s each, serial, or `true`). W1 uses the
common options. The image installs the screen's Debian toolchain (without strace),
sets `CMAKE_BUILD_PARALLEL_LEVEL=8` as the screen's container did, stages the
exported applier and steps read-only at `/opt/commit-replay` from
`environment/commit-replay.tar.xz` (checked against `commit-replay.sha256`),
fetches the start archive by SHA-256, qualifies its bytes against step 1's start
manifest, and configures and builds the start commit's libraries in
`cmake-build`. `script.json` stays private; `replay.json` is the export record.
The verifier checks the final source state and repeats the last build; the
screen's test failures are environment-induced (no network, bundled
certificates), so tests are not scored.

Two catalog blocks run it as their fifth project: `policy`, the route-policy
matrix (above), and `w4a-build`, the W4a timing configurations: the seven methods
and RegenFS persistent and observe, three repeats, 27 entries such as
`w4a.poco.crab.r1`. Fig 2 and Table A4a draw it as the project Poco
(`figures.timing_project`).

`rollback-build`, the scripted rollbacks, runs it as `w4d-poco-w1-rollback`
(24 entries such as `rollback.poco.crab.r1`). generate.py writes that task from
`w4d-poco-w1`: the same image, payload and steps, and the W4a projects' rule, a
restore after step 10 (tool 30) back to the point after step 5 (tool 15). After
the restore the script runs step 5's build and its `true` again. The verifier
checks the source state after step 5 and repeats that build. It is a task of its
own because the timing task's verifier checks the state after step 40.

```sh
benchmark/.cache/test-venv-3.13/bin/python benchmark/w4/generate.py \
    --upstream benchmark/.cache/w4-upstream [--w4d-inputs DIR]
```

W4d is regenerated when `poco.git` is under `--upstream`; the inputs must match
the sha256 the screen's pre-registration recorded. Without the clone the
committed W4d tasks are kept. Poco is under the Boost Software License 1.0,
which applies to the source in the payload.
