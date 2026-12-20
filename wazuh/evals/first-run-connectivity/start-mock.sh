#!/usr/bin/env bash
# Starts the fake Wazuh, then points WAZUH_INDEXER_URL at a local port nothing listens on:
# the API works, the indexer is "behind a port-forward that is down".
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE=$(python3 -c 'import random; print(random.randint(20000, 60000))')
nohup python3 "$HERE/../mock/mock_wazuh.py" --state-dir ./.mock --api-port $BASE \
  --indexer-port $((BASE+1)) --dashboard-port $((BASE+2)) > ./.mock.log 2>&1 &
for i in $(seq 50); do [ -f ./.mock/wazuh.env ] && break; sleep 0.2; done
DEAD=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
sed "s#^WAZUH_INDEXER_URL=.*#WAZUH_INDEXER_URL=http://127.0.0.1:$DEAD#" ./.mock/wazuh.env > ./wazuh.env
chmod 600 ./wazuh.env
