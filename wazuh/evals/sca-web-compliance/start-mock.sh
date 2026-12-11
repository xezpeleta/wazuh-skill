#!/usr/bin/env bash
# Starts the fake Wazuh (API + Indexer + dashboard) for this case and writes ./wazuh.env
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE=$(python3 -c 'import random; print(random.randint(20000, 60000))')
nohup python3 "$HERE/../mock/mock_wazuh.py" --state-dir ./.mock --api-port $BASE \
  --indexer-port $((BASE+1)) --dashboard-port $((BASE+2)) > ./.mock.log 2>&1 &
for i in $(seq 50); do [ -f ./.mock/wazuh.env ] && break; sleep 0.2; done
cp ./.mock/wazuh.env ./wazuh.env
