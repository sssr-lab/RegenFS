#!/bin/bash
(python3 -c "import json; r=json.load(open('/app/w4b-results.json')); print('W4B_RESULTS ' + json.dumps(r)); assert r['complete'] and all(len(v) == r['repeat'] for v in r['results'].values())")
if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
