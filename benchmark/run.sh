#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
python=${AGENTSFS_PYTHON:-python3}
pipeline="$root/benchmark/harness/pipeline.py"
case "${1:-}" in
    vm) shift; exec "$python" "$root/benchmark/harness/vm_entry.py" "$@" ;;
    # The experiment pipeline (DEV.md "Running an evaluation"). One trial (`run --spec`, what each row VM runs) and
    # the report of one batch state (`report --run`) stay with cli.py below, as do setup, test, experiment and monitor.
    ''|-h|--help|list|plan|select|check|csv|plot|all|publish) exec "$python" "$pipeline" "$@" ;;
    run) case " $* " in *" --spec"*) ;; *) exec "$python" "$pipeline" "$@" ;; esac ;;
    report) case " $* " in *" --run"*) ;; *) exec "$python" "$pipeline" "$@" ;; esac ;;
esac
exec "$python" "$root/benchmark/harness/cli.py" "$@"
