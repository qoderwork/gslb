#!/usr/bin/env bash
# Chaos / soak verification runnable locally and in CI (no Docker needed).
#
# Exercises the in-process authoritative DNS server with injected faults:
#   - DNS packet drops + SERVFAIL blackout while the agent keeps its A set
#   - leader crash / expired-lease takeover and stale-leader rejection
#   - peer clock jump (stale _health must not rescue an all-down delete)
#   - repeated cycles (soak): state stays consistent for SOAK_CYCLES rounds
#
# Usage: scripts/soak-ci.sh [cycles]   (default 30)
#   SOAK_PACKAGES   override package list (default ./internal/agent/)
set -euo pipefail
cd "$(dirname "$0")/.."

CYCLES="${1:-${SOAK_CYCLES:-30}}"
PKGS="${SOAK_PACKAGES:-./internal/agent/}"

echo "== chaos tests (DNS drop/blackout, failover, clock jump) =="
go test -count=1 -timeout 5m -run 'TestChaos' -v ${PKGS}

echo "== soak: ${CYCLES} full decision rounds =="
# GSLB_SOAK_CYCLES drives TestSoakRepeatedCycles (skipped unless set).
GSLB_SOAK_CYCLES="${CYCLES}" go test -count=1 -timeout 10m -run 'TestSoakRepeatedCycles' -v ${PKGS}

echo "== soak/chaos passed =="
