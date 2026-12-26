#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PYTHON_BIN="${TV2_PYTHON:-$HOME/containernet/venv/bin/python}"
mkdir -p results/new
for bw in 5 20 100; do
    sudo "$PYTHON_BIN" -u src/docker_topology.py --bandwidth "$bw" --blockchain --test --services-test 2>&1 | tee "results/new/full_test_${bw}mbps.log"
done
