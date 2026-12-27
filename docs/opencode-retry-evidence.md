# OpenCode 1.18.34 retry/no-replay evidence

This record covers the helper portion of Task 7 adverse finding 4. It is
sanitized: it contains no tokens, assertions, keys, or upstream response
bodies. All endpoints are loopback mock servers; no real provider was called.

## Exercised path

- Runtime: actual pinned OpenCode `1.18.34` binary
  (source `aec0b9a6d8898f68f923aaf08b7306d931fd9d76`) using its real AI SDK
  `streamText`/provider path and session retry policy.
- Plugin: built `dist/plugin/opencode-agentgateway-auth.js` with a
  synthetic non-live bridge config and mode `0600` test key.
- Providers: selected `agentgateway/default` plus a configured alternate
  provider/model used only to detect fallback. Auxiliary OpenCode calls
  (`title`, `summary`, `compaction`) were disabled as required for the
  zero-auxiliary-call canary.
- Command (run against implementation commit
  `2f78a8428a236a96c81dd9967ad5d707763fa359` plus only this evidence document):

```sh
OPENCODE_PATH_EVIDENCE_OUT=/tmp/opencode-retry-evidence.json \
  node --test --test-name-pattern="actual pinned" test/opencodePath.test.ts
```

Recorded 2026-12-26: all seven cases passed; the test also passed two
consecutive runs.

## Recorded results

| Failure injected | Attempts selected provider | Models requested | Attempts other provider | Surfaced sanitized code | Secret/body leak |
| --- | ---: | --- | ---: | --- | --- |
| HTTP 401 | 1 | `default` | 0 | `gateway_auth_rejected` | none |
| HTTP 408 | 1 | `default` | 0 | `gateway_deadline_expired` | none |
| HTTP 429 | 1 | `default` | 0 | `gateway_capacity_limited` | none |
| HTTP 500 | 1 | `default` | 0 | `gateway_upstream_fault` | none |
| timeout | 1 | `default` | 0 | `gateway_deadline_expired` | none |
| connection failure | 1 | `default` | 0 | `gateway_link_interrupted` | none |
| mid-stream failure | 1 | `default` | 0 | `gateway_stream_interrupted` | none |

In every case: exit code was `1` (terminal failure), the request method/path
was exactly `POST /v1/chat/completions`, the plugin-injected bearer was
present (never the placeholder key), no alternate model
(`architect`) or provider was selected, the upstream body string did not
appear in output, and no issued bearer token appeared in output.

## Scope and limits

- The test proves the main chat request path through the actual pinned
  OpenCode runtime; it does not separately exercise the OpenCode title path
  (`retries: 2`). Staged OpenCode configuration must continue to disable
  automatic title/summary/compaction calls.
- The test skips only when the pinned OpenCode `1.18.34` binary, `openssl`,
  or the matching `@opencode-ai/plugin` dependency is unavailable.
- Reproduce sanitized JSON evidence with `OPENCODE_PATH_EVIDENCE_OUT` as shown
  above. Do not add real provider credentials or calls.
