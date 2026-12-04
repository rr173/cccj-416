#!/usr/bin/env bash
# Run every test layer. Pure standard library; no network or installs needed.
set -euo pipefail
cd "$(dirname "$0")"

echo "### 1/7 Ed25519 correctness (RFC 8032 vectors + OpenSSL cross-check)"
python3 test_ed25519_vectors.py
echo
echo "### 2/7 Canonical message encoding"
python3 test_messages.py
echo
echo "### 3/7 End-to-end witness protocol scenarios (10 scenarios, 72 assertions)"
python3 test_scenarios.py
echo
echo "### 4/7 Witness process-restart persistence"
python3 test_restart.py
echo
echo "### 5/7 Randomized adversarial witness soak (20 seeds, ~240 books, zero forks)"
python3 test_soak.py
echo
echo "### 6/7 Print quota ledger + cross-factory transfers (Q1-Q14, 217 assertions)"
python3 test_quota.py
echo
echo "### 7/7 Narrated quota/transfer failure-case demo"
python3 demo_quota.py >/tmp/quota-demo-last.log 2>&1 && {
  echo "demo_quota.py: OK (full narrative at /tmp/quota-demo-last.log)"
  tail -n 4 /tmp/quota-demo-last.log
} || {
  echo "demo_quota.py: FAILED — tail of log:"
  tail -n 40 /tmp/quota-demo-last.log
  exit 1
}
echo
echo "ALL TEST LAYERS GREEN"
