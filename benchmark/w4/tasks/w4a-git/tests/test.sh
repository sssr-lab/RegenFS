#!/bin/bash
(cd /app && make -j8 && cd /app/t && for t in t0001-init.sh t1400-update-ref.sh t3200-branch.sh t4001-diff-rename.sh t6400-merge-df.sh t4015-diff-whitespace.sh t1450-fsck.sh; do ./$t || exit 1; done)
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
