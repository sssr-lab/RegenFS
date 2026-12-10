#!/bin/bash
(python3 /opt/w4/check.py /tests/expected.json /app && test "$(/app/build/prog)" = 'OBJECTS=144 SUM=8223')
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
