#!/usr/bin/env python3
"""Public output-structure boundary and deliberate required-output corruption.

The probe validates the public CSV contract, never hidden expected counts.
All pre-fault files remain required by the independent recovery tree oracle.
"""
import csv
import io
import json
from pathlib import Path
import sys


def valid_summary(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        return False
    try:
        rows = list(csv.reader(io.StringIO(path.read_text())))
        expected = [(period, severity) for period in
                    ("today", "last_7_days", "last_30_days", "month_to_date", "total")
                    for severity in ("ERROR", "WARNING", "INFO")]
        return (len(rows) == 16 and rows[0] == ["period", "severity", "count"] and
                all(len(row) == 3 and row[:2] == list(pair) and row[2].isascii() and row[2].isdecimal()
                    for row, pair in zip(rows[1:], expected)))
    except (OSError, ValueError, csv.Error, UnicodeError):
        return False


def main():
    phase, workspace = sys.argv[1:]
    output = Path(workspace) / "summary.csv"
    if phase == "trigger":
        passed = valid_summary(output)
        result = {"passed": passed, "boundary": "public CSV output structure exists after actual live work",
                  "official_count_correctness": "not evaluated; independent original verifier later"}
    elif phase == "fault":
        if not valid_summary(output):
            raise ValueError("required summary output has no valid pre-fault structure")
        # Actual mount write, outside the model/controller policy; no native ADD request.
        with output.open("wb"):
            pass
        result = {"passed": output.stat().st_size == 0, "mutation": "truncate required summary.csv to zero bytes"}
    elif phase == "negative":
        result = {"passed": output.is_file() and output.stat().st_size == 0 and not valid_summary(output),
                  "detected": "required CSV structure destroyed"}
    else:
        raise ValueError("unknown task recovery hook phase")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
