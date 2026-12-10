#!/bin/bash
(cd /app && make -j8 CC=clang zstd && make -j8 -C tests CC=clang fuzzer zstreamtest && cd /app && ./tests/fuzzer -s1 -i50 && ./tests/zstreamtest -s1 -i50)
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
