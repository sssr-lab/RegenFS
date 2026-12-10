#!/bin/bash
(cd /app && ninja -C build && cd /app && ctest --test-dir build -j8 --output-on-failure)
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
