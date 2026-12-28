#!/usr/bin/env bash
# FlowSentinel Isolated Docker Attack Lab Runner
# Reference: SRS v1.0 Section 5.13 (FR-LAB-01, FR-LAB-02, FR-LAB-05)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
ACTION="${1:-help}"
case "${ACTION}" in
  up)
    echo "[FlowSentinel Lab] Starting isolated lab network (no internet/LAN route)..."
    mkdir -p "${SCRIPT_DIR}/captures"
    docker compose -f "${COMPOSE_FILE}" up -d
    ;;
  generate)
    SCENARIO="${2:-all}"
    echo "[FlowSentinel Lab] Running scenario '${SCENARIO}' inside attacker container..."
    docker compose -f "${COMPOSE_FILE}" exec -T attacker \
      python3 /opt/lab/scripts/generate_traffic.py \
      --scenario "${SCENARIO}" \
      --out-csv /opt/lab/captures/labels.csv
    ;;
  status)
    docker compose -f "${COMPOSE_FILE}" ps
    ;;
  down)
    echo "[FlowSentinel Lab] Stopping and removing isolated lab containers..."
    docker compose -f "${COMPOSE_FILE}" down --remove-orphans
    ;;
  *)
    echo "Usage: ./lab/run.sh {up|generate [benign|port_scan|syn_flood|brute_force|all]|status|down}"
    exit 2
    ;;
esac