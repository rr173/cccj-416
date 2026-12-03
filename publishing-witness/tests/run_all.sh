#!/usr/bin/env bash
# Run every test layer. Pure standard library; no network or installs needed.
set -euo pipefail
cd "$(dirname "$0")"

echo "### 1/5 Ed25519 correctness (RFC 8032 vectors + OpenSSL cross-check)"
python3 test_ed25519_vectors.py
echo
echo "### 2/5 Canonical message encoding"
python3 test_messages.py
echo
echo "### 3/5 End-to-end protocol scenarios (10 scenarios, 72 assertions)"
python3 test_scenarios.py
echo
echo "### 4/5 Witness process-restart persistence"
python3 test_restart.py
echo
echo "### 5/5 Randomized adversarial soak (20 seeds, ~240 books, zero forks)"
python3 test_soak.py
echo
echo "ALL TEST LAYERS GREEN"
