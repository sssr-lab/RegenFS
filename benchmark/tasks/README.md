# Public task sources

The registry records pinned upstream instructions, task definitions, resources,
and scorer contracts. `source-lock.json` fixes the archives and revisions;
`catalog.json` records public task metadata and definition checksums.
The active evaluation entries are in `configs/experiments.json`.

`select_tasks.py` reproduces the source cohort from the public metadata and
included coding-relevance rules. Intermediate selection JSON files are inputs
to that deterministic algorithm, without model outcomes or machine reports.
The current artifact retains the same task identities and ordering.

```sh
python3 benchmark/tasks/select_tasks.py --check
```

To materialize an original task into a fresh directory:

```sh
python3 benchmark/tasks/materialize.py --task <suite:official-task-id> \
  --output <new-materialized-directory>
```

Downloads use the locked public source archives. `--offline` requires an
already prepared matching cache. The materializer keeps public instructions
and execution files separate from private scoring assets. Original task
scorers retain their own source, resource, network, and time contracts.

The test fixtures contain public task-definition samples and synthetic inputs;
upstream attribution and source checksums are preserved. Actual task datasets,
images, execution logs, readiness reports, and scorer outputs are not bundled.
The runtime obtains required task inputs through the locked materializer and
explicit setup. [usage.md](../../usage.md) describes fresh evaluation.
