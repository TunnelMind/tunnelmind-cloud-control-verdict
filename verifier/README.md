# Offline verdict verifier (vendored)

A self-contained, dependency-free verifier for TunnelMind reconciliation-verdict
receipts. Run it against any `verdict_lookup` / `GET /v1/verdict/{key}` response:

```bash
curl -s "https://data.tunnelmind.ai/v1/verdict/<key>?subject=<subject>" > verdict.json
node verify-verdict.mjs verdict.json
```

It checks five things using only `node:crypto` (`globalThis.crypto.subtle`) — **no
network, no env, no Worker bindings**:

1. `receipt_signature` — Ed25519 over the canonical receipt.
2. `payload_hash` — SHA-256 of the canonical payload.
3. `log_inclusion` — RFC 6962 Merkle inclusion proof resolves to the checkpoint root.
4. `witness_cosignatures` — each cosignature verifies over the canonical checkpoint.
5. `verdict_rederivation` — `reconcile()` re-run on the receipt's claim + conduct
   produces exactly the published verdict.

The signing and witness **public keys are carried inside the receipt**, so nothing
here calls back to TunnelMind. That is the invariant: you do not have to trust the
issuer to trust the verdict.

## Provenance

These files are vendored verbatim (Apache-2.0) from TunnelMind's verdict service so
this repository is self-contained:

| File here | Source module |
|---|---|
| `verify-verdict.mjs` | `scripts/verify-verdict.mjs` |
| `verify-receipt.js` | `api/roots/verify-receipt.js` |
| `reconcile.js` | `api/roots/reconcile.js` |
| `tier.js` | `api/roots/tier.js` |
| `log.js` | `api/roots/log.js` |
| `receipt-v1.js` | `api/utils/receipt-v1.js` |

Only the two cross-directory `import` paths were flattened (`../api/roots/…` and
`../utils/…` → `./…`); the logic is unchanged. Requires Node 20+ (for Web Crypto
Ed25519).
