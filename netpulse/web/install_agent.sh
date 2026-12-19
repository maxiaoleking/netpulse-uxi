#!/usr/bin/env bash
set -euo pipefail
SERVER="https://YOUR_SERVER_IP:8447"
PROBE_ID="edge-$(hostname)"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --probe-id) PROBE_ID="$2"; shift 2 ;;
    *) shift ;;
  esac
done
echo "[NetPulse] Enrolling probe '${PROBE_ID}' -> ${SERVER}"
echo "Copy netpulse/{__init__.py,common,agent} to /opt/netpulse/netpulse and run:"
echo "  PYTHONPATH=/opt/netpulse python3 -m netpulse.agent.runner --server ${SERVER} --probe-id ${PROBE_ID}"
