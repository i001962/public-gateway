# Cryptowerk Plugin

This plugin registers the canonical request or response JSON with the Cryptowerk Horizon register API and returns three metadata fields:

- `hash`
- `retrievalId`
- `getseal`

## Production Test Curl

Use this against a deployed gateway where:

- the gateway has the `cryptowerk` plugin enabled
- the Worker or server runtime has Cryptowerk credentials configured
- the deployment has evidence storage configured for the Cryptowerk flow
- the request includes a Portkey API key if you want the request associated with Portkey logs or configs

For Cloudflare Workers, the built-in evidence storage backend uses KV or R2 bindings. If you deploy this repository on another runtime, you will need to provide a storage backend for the Cryptowerk evidence and callback routes before relying on `/evidence/*` or `/c2pa/*`.

```bash
curl -X POST "https://rubeus.i001962.workers.dev/v1/chat/completions" \
  -H "Content-Type: application/json" \
  -H "x-portkey-provider: openai" \
  -H "Authorization: Bearer $YOUR_OPENAI_KEY" \
  -H "x-portkey-api-key: $PORTKEY_API_KEY" \
  -H "x-portkey-trace-id: cw-test-001" \
  -H 'x-portkey-metadata: {"plugin":"cryptowerk","env":"production","cw_retrieval_expected":"true"}' \
  -H 'x-portkey-config: {"before_request_hooks":[{"id":"cw_register","type":"guardrail","async":false,"deny":false,"checks":[{"id":"cryptowerk.register","parameters":{"path":"/register","blockOnError":true}}]}]}' \
  -d '{
    "model": "gpt-4o-mini",
    "messages": [
      {
        "role": "user",
        "content": "Hello, how are you feeling today?"
      }
    ]
  }'
```

## Expected Hook Metadata

For the request above, the plugin hashes this canonical JSON:

```json
{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello, how are you feeling today?"}]}
```

The SHA-256 is:

```text
f69613fb602ae406a8635ec80d750b9df632914432b8f828c383ee26f56908e8
```

The hook result should include metadata shaped like:

```json
{
  "hash": "f69613fb602ae406a8635ec80d750b9df632914432b8f828c383ee26f56908e8",
  "retrievalId": "ri...",
  "getseal": "https://developers.cryptowerk.com/platform/API/v8/getseal?retrievalId=ri..."
}
```
