#!/bin/bash
(python3 /opt/w4/w4m.py --table update summary)
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
