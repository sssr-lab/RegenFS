#!/bin/bash
(cd /app && cargo build --offline && cd /app && cargo test --offline -q -p globset -p ignore -p grep-searcher)
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
