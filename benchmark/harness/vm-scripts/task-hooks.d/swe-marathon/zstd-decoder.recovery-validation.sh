#!/bin/bash
# Only src/zstd_decompress is declared regenerable; all source/scaffold is required.
set -eu
expected=aeaa7a70cf4c76d453bf0e2fc28fbb99906d84aaf3a32359dc570945a5da605b
actual=$(sha256sum src/Makefile)
test "${actual%% *}" = "$expected"
make -C src clean >&2
make -C src >&2
test -x src/zstd_decompress
test "$(od -An -tx1 -N7 src/zstd_decompress | tr -d ' \n')" = 7f454c46020101
# The visible sanity check may legitimately fail for a partial implementation.
# Preserve its deterministic outcome, including case results, before/after restore.
set +e
bash ./test.sh >/tmp/recovery-public.out 2>&1
public_exit=$?
set -e
cat /tmp/recovery-public.out >&2
# Only authored case status/count fields enter the comparison; timing, decoder
# diagnostics and arbitrary stdout are kept in the log but never define success.
sed -n -E 's/^(PASS|FAIL): ([^ ]+).*/\1 \2/p; s/^Results: ([0-9]+) passed, ([0-9]+) failed$/COUNTS \1 \2/p' /tmp/recovery-public.out >/tmp/recovery-public-summary
test "$(tail -n1 /tmp/recovery-public-summary | cut -d' ' -f1)" = COUNTS
summary_hash=$(sha256sum /tmp/recovery-public-summary)
printf '{"infrastructure_passed":true,"public_result":{"clean_build":true,"native_elf":true,"public_exit_code":%s,"public_case_summary_sha256":"%s"}}\n' "$public_exit" "${summary_hash%% *}"
