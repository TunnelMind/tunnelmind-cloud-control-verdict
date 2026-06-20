#!/usr/bin/env bash
# Call the verdict_lookup tool over MCP (Streamable HTTP) — the path a Cisco
# Cloud Control / AgenticOps agent uses. Requires: curl.
set -euo pipefail

MCP="${TUNNELMIND_MCP:-https://mcp-data.tunnelmind.ai/mcp}"
KEY="${1:-did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK}"
SUBJECT="${2:-nytimes.com}"

echo "# tools/list — confirm verdict_lookup is offered:"
curl -s -X POST "$MCP" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  | grep -o '"verdict_lookup"' | head -1

echo
echo "# tools/call verdict_lookup key=$KEY subject=$SUBJECT :"
curl -s -X POST "$MCP" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d "{
    \"jsonrpc\": \"2.0\", \"id\": 2, \"method\": \"tools/call\",
    \"params\": {
      \"name\": \"verdict_lookup\",
      \"arguments\": { \"key\": \"$KEY\", \"subject\": \"$SUBJECT\" }
    }
  }"
