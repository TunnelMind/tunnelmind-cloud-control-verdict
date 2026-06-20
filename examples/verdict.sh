#!/usr/bin/env bash
# REST examples for TunnelMind verdict_lookup.
# Requires: curl, jq (optional, for pretty output).
set -euo pipefail

BASE="${TUNNELMIND_BASE:-https://data.tunnelmind.ai}"

# A sample Ed25519 public key, accepted as did:key / hex / base64url.
KEY_DIDKEY="did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
KEY_HEX="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

echo "# 1) Claim-only verdict for a bare key (no proof presented):"
curl -s "$BASE/v1/verdict/$KEY_DIDKEY" | jq '.data | {key: .key.did, claim: .claim.best_verified_tier, verdict: .reconciliation.verdict}'

echo
echo "# 2) Reconcile the key's claim against the conduct of a subject it claims to act as:"
curl -s "$BASE/v1/verdict/$KEY_HEX?subject=nytimes.com" | jq '.data.reconciliation'

echo
echo "# 3) Bare-Ed25519 self-attestation (prove key control with nonce + sig):"
echo "#    sig = base64( Ed25519_sign(privkey, nonce) ); raises key_control_proven to true."
echo "#    curl -s \"\$BASE/v1/verdict/\$KEY_HEX?nonce=<nonce>&sig=<base64-sig>\""
