> **ARCHIVED 2026-08-02** — research-house shift, part 2 (repo lockdown).
> Cisco Cloud Control MCP adapter from the pre-research-house story. The live verdict surface is data.tunnelmind.ai. No successor.

# TunnelMind Verdict Lookup for Cisco Cloud Control agents (MCP)

A cross-organization **reputation lookup** that Cisco Cloud Control / AgenticOps
agents can call over **open MCP**. Given any cryptographic key, TunnelMind returns
one signed, **offline-verifiable verdict** that fuses what the key can *prove about
itself* (its attestation tier across roots of trust) with what the network has
*actually seen it do* (the behavioral graph).

It is **additive** to Cisco's in-perimeter agent governance (Duo Agentic Identity,
AI Defense) — not another agent platform. Cloud Control standardizes on the
[Model Context Protocol](https://modelcontextprotocol.io); this is the one signal it
does not provide today: **neutral, cross-org behavioral + attestation reputation on a
key.**

> **Status:** TunnelMind's verdict endpoint and MCP server are live in production.
> Cisco Cloud Control Studio / Agent Builder is in phased rollout during 2026; this
> integration works **today** with any MCP client (including Claude and the MCP
> Python SDK) and is ready to wire into Cloud Control agents as that surface opens.
> This is a community integration published to Cisco Code Exchange; it is not a
> Cisco-certified or Cisco-maintained connector.

---

## Why an agent needs this

A Cloud Control agent acting on infrastructure constantly meets *keys* it did not
issue — a peer agent, an upstream service, a signed artifact, a device identity.
Cisco's own roots tell it whether a key is *inside its perimeter*. They cannot tell
it whether that key, **out in the wider internet**, is who it claims to be and has
behaved accordingly. That is a cross-org question, and answering it from one vendor's
vantage point is structurally impossible.

`verdict_lookup` answers it in one call:

- **claim** — the key's `attestation_tier` measured across roots
  (`self-asserted → software → tee-tpm → silicon-root`). A token claiming a higher
  tier than its trust anchor is *trusted to assert* is capped down. Tiers are always
  measured/anchored, never self-asserted.
- **conduct** — what the graph (Scry × Sigil × GhostRoute) has seen the key's
  subject do, supplied via the optional `subject` parameter.
- **reconciliation** — `contradictions` (e.g. `claim_exceeds_conduct`,
  `unverified_claim`, `key_control_unproven`), a `claim_vs_conduct_delta`, and a
  `verdict {tier, reputation, flags, confidence}`.

Keys are linked to an identity **only** when the actor cryptographically proves
control — never inferred from behavioral correlation. The verdict is published as a
self-verifying receipt: anyone re-derives it and checks log inclusion **offline**, no
call back to TunnelMind.

---

## Endpoints

| Surface | URL |
|---|---|
| REST | `GET https://data.tunnelmind.ai/v1/verdict/{key}` |
| MCP (Streamable HTTP) | `https://mcp-data.tunnelmind.ai/mcp` — tool `verdict_lookup` |
| Discovery | `https://mcp-data.tunnelmind.ai/.well-known/mcp.json` |
| OpenAPI | `https://data.tunnelmind.ai/openapi.yaml` (`operationId: verdict_lookup`) |

### Parameters

| Name | In | Required | Meaning |
|---|---|---|---|
| `key` | path | yes | The actor's Ed25519 public key: hex (64 chars, optional `0x`), base64url (43 chars, unpadded), or `did:key` (`did:key:z6Mk…`). |
| `subject` | query | no | An ip / domain / ASN / entity_slug the key claims to act as. Drives the **conduct** side. Omit for a claim-only verdict. |
| `nonce` + `sig` | query | no | Bare-Ed25519 self-attestation: `sig` is base64 Ed25519 over `nonce`, proving control of the key. |
| `eat` | query | no | A RATS/EAT compact JWS attesting this key (raises the tier when it verifies against a configured anchor). |
| `claims` | query | no | URL-encoded JSON array of raw claim objects (overrides the above). |

A bare, unattested key still gets a verdict at `self-asserted` tier — attestation is
never required to participate.

---

## Quickstart

### 1. REST (works in any shell)

```bash
# Claim-only verdict for a bare key (no proof presented):
curl -s "https://data.tunnelmind.ai/v1/verdict/did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" | jq

# Reconcile the key's claim against the conduct of a subject it claims to act as:
curl -s "https://data.tunnelmind.ai/v1/verdict/d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a?subject=nytimes.com" | jq '.data.reconciliation.verdict'
```

See [`examples/verdict.sh`](examples/verdict.sh) for a runnable script.

### 2. MCP (the path Cloud Control agents use)

Add the TunnelMind MCP server to your agent/client, then call the `verdict_lookup`
tool. Minimal client config:

```json
{
  "mcpServers": {
    "tunnelmind": {
      "type": "http",
      "url": "https://mcp-data.tunnelmind.ai/mcp"
    }
  }
}
```

Raw JSON-RPC `tools/call` (see [`examples/mcp_verdict_lookup.sh`](examples/mcp_verdict_lookup.sh)):

```bash
curl -s -X POST "https://mcp-data.tunnelmind.ai/mcp" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {
      "name": "verdict_lookup",
      "arguments": { "key": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", "subject": "nytimes.com" }
    }
  }'
```

### 3. Verify the receipt offline (no trust in TunnelMind required)

Every verdict ships a Receipt v1.0 with an inclusion proof + witness cosignature +
log checkpoint. A self-contained verifier is vendored in [`verifier/`](verifier/)
(Apache-2.0) — it re-derives the verdict and checks the signature, log inclusion, and
cosignature using only `node:crypto`, with **no network and no trust in TunnelMind**:

```bash
curl -s "https://data.tunnelmind.ai/v1/verdict/<key>?subject=<subject>" > verdict.json
node verifier/verify-verdict.mjs verdict.json
# PASS  receipt_signature / payload_hash / log_inclusion / witness_cosignatures / verdict_rederivation
# OK: verdict verifies offline.
```

See [`examples/verify-receipt.md`](examples/verify-receipt.md) for the algorithm.

---

## How it fits Cisco Cloud Control / AgenticOps

- **Transport:** open MCP — the same protocol Cloud Control agents speak. No
  proprietary SDK.
- **Placement:** a *reputation source* an agent consults before it trusts or acts on
  an external key. Pairs with Duo Agentic Identity (who the agent is) and AI Defense
  (policy/scan) — TunnelMind adds *cross-org behavior + attestation of the keys those
  agents encounter*.
- **Auditability:** every lookup returns a signed receipt, so the agent's reasoning
  is independently witnessable after the fact.

---

## Open protocol

The verdict format, the OAI resolver, the receipt format, and the offline verifier
are open (Apache-2.0). The hosted graph and verdict lookups are the service.

- Receipt format spec: <https://tunnelmind.ai/standards/receipt-format/v1>
- ATAP (attestation): <https://tunnelmind.ai/atap/standard>
- OAI (observed actor identifier): <https://tunnelmind.ai/oai>

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE).

## Support

Issues and questions: open an issue on this repository. TunnelMind:
<https://tunnelmind.ai>. This is a community integration; Cisco DevNet does not
certify or maintain Code Exchange content.