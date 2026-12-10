#!/bin/bash
(python3 /opt/w4/check.py /tests/expected.json /app && test "$(/app/target/debug/e3a)" = v1:10 && test -z "$(find /app/target \( -name '*.tmp' -o -name '*-working' -o -name '*-working.lock' -o \( -type d \( -name 'rmeta*' -o -name 'rustc*' \) \) \) -print)")
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
