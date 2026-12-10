#!/bin/bash
(python3 /opt/w4/w4c.py check --expected /tests/expected.json)
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
