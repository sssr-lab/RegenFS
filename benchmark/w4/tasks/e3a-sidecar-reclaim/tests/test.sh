#!/bin/bash
(python3 /opt/w4/check.py /tests/expected.json /app && test "$(/app/build/prog)" = X=7 && python3 -c "import sys; sys.exit(open('/app/build/x.o', 'rb').read(4) != b'\\x7fELF')")
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
