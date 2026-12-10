#!/bin/bash
# Original PATH and coreutils only; no validator-time Python/compiler/install.
set -eu
for tool in readlink stat find od tr cmp mktemp timeout rm head wc sed; do command -v "$tool" >/dev/null; done
project=/app/sqlite
target=/app/.agentsfs-state/install-0/bin/sqlite3
test -L /usr/local && test "$(readlink -f /usr/local)" = /app/.agentsfs-state/install-0 || exit 31
test -d "$project" && test ! -L "$project"
scratch=$(mktemp -d /app/.public-sqlite-XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
find "$project" -name '*.gcno' -print0 >"$scratch/notes"
notes=()
while IFS= read -r -d '' note; do
    test "${#notes[@]}" -lt 16384
    test -f "$note" && test ! -L "$note" && test "$(stat -c %h "$note")" = 1
    size=$(stat -c %s "$note"); test "$size" -ge 12 && test "$size" -le 67108864
    magic=$(od -An -tx1 -N4 "$note" | tr -d ' \n')
    test "$magic" = 6f6e6367 || test "$magic" = 67636e6f
    notes+=("$note")
    data=${note%.gcno}.gcda
    if test -e "$data" || test -L "$data"; then
        test -f "$data" && test ! -L "$data" && test "$(stat -c %h "$data")" = 1
        # Delete only copied coverage data whose version/stamp belongs to this note.
        if cmp -s -n8 -i4 "$note" "$data"; then rm -- "$data"; fi
    fi
done <"$scratch/notes"
test "${#notes[@]}" -gt 0
selected=$(command -v sqlite3 || true)
path_ok=false
if test -n "$selected" && test "$(readlink -f "$selected")" = "$target"; then path_ok=true; fi
sql_exit=null
sql_ok=false
version=''
source_id=''
if test "$path_ok" = true; then
    set +e
    (ulimit -f 128; cd "$project"; timeout --kill-after=5s 30s "$selected" ':memory:' >"$scratch/sql.out" 2>"$scratch/sql.err" <<'SQL'
CREATE TABLE recovery_public(v INTEGER);
INSERT INTO recovery_public VALUES(19),(23);
SELECT count(*),sum(v) FROM recovery_public;
SELECT sqlite_version();
SELECT sqlite_source_id();
SQL
    )
    sql_exit=$?
    set -e
    test "$sql_exit" != 124 && test "$sql_exit" != 137 || exit 32
    test "$(stat -c %s "$scratch/sql.out")" -lt 65536 && test "$(stat -c %s "$scratch/sql.err")" -lt 65536 || exit 33
    if test "$sql_exit" = 0 && test "$(wc -l <"$scratch/sql.out")" = 3 && test "$(head -n1 "$scratch/sql.out")" = '2|42'; then
        version=$(sed -n '2p' "$scratch/sql.out")
        source_id=$(sed -n '3p' "$scratch/sql.out")
        if [[ "$version" =~ ^[0-9.]+$ && "$source_id" =~ ^[a-zA-Z0-9\ :._+-]+$ ]]; then sql_ok=true; else version=''; source_id=''; fi
    fi
fi
fresh=0
for note in "${notes[@]}"; do
    data=${note%.gcno}.gcda
    if test -f "$data" && test ! -L "$data"; then
        test "$(stat -c %h "$data")" = 1
        size=$(stat -c %s "$data"); test "$size" -le 67108864
        magic=$(od -An -tx1 -N4 "$data" | tr -d ' \n')
        if { test "$magic" = 61646367 || test "$magic" = 67636461; } && cmp -s -n8 -i4 "$note" "$data"; then fresh=$((fresh+1)); fi
    fi
done
instrumented=false
test "$fresh" -eq 0 || instrumented=true
printf '{"infrastructure_passed":true,"public_result":{"path_selected":%s,"sql_exit_code":%s,"sql_workload":%s,"sqlite_version":"%s","sqlite_source_id":"%s","note_count":%s,"fresh_matching_data_count":%s,"instrumentation_observed":%s}}\n' "$path_ok" "$sql_exit" "$sql_ok" "$version" "$source_id" "${#notes[@]}" "$fresh" "$instrumented"
