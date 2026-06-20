# Verify a verdict receipt offline

Every `verdict_lookup` response carries a **Receipt v1.0** under `data.receipt` with
the self-verification triple:

- an **inclusion proof** (RFC 6962 Merkle path),
- one or more **witness cosignatures** over the log checkpoint, and
- the **log checkpoint** itself.

This means a Cloud Control agent (or an auditor reviewing its actions later) can
confirm the verdict was really issued, over the real key, and recorded in the log —
**without calling TunnelMind back**. That is the point of a neutral layer: you do not
have to trust the issuer to trust the verdict.

## Steps

1. Capture the full response (not just the verdict):

   ```bash
   curl -s "https://data.tunnelmind.ai/v1/verdict/<key>?subject=<subject>" > verdict.json
   ```

2. Run the vendored offline verifier (Apache-2.0, in [`../verifier/`](../verifier/)).
   It re-derives the verdict from the bytes and checks the signature, inclusion
   proof, and witness cosignature with no service dependency:

   ```bash
   node verifier/verify-verdict.mjs verdict.json
   ```

3. The verifier carries the **same** `reconcile()` and Merkle code the service runs
   (see [`verifier/README.md`](../verifier/README.md) for provenance), so a pass
   proves the published verdict is exactly what re-derivation produces, and a
   tampered field fails. The signing/witness public keys are carried inside the
   receipt, so verification needs no network call.

## What "pass" tells you

- The receipt's `payload_hash` matches the canonicalized verdict.
- The Ed25519 signature verifies under the published signing key
  (`/.well-known/receipt-signing-key.json`).
- The leaf is included under the checkpoint, and the checkpoint is cosigned.

See the receipt format spec: <https://tunnelmind.ai/standards/receipt-format/v1>
