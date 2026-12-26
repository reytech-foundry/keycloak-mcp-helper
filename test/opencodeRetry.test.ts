import test from "node:test";
import assert from "node:assert/strict";
import { parseLlmProfileConfig } from "../src/llmProfile.ts";
import { createLlmProviderFetch, LlmProviderTerminalError } from "../src/llmProviderFetch.ts";
import { SecretString } from "../src/secrets.ts";
import {
  AGENT_ID,
  CLIENT_ID,
  ISSUER,
  PRIMARY_KID,
  TEST_IDENTITY,
  TOKEN_ENDPOINT,
  defaultJwks,
  fakeClock,
  mintAgentgatewayLlmToken,
  primaryKey,
  tokenEndpoint,
} from "../support/synthetic.ts";
import { LlmTokenClient } from "../src/llmToken.ts";
import {
  aiSdkRetryable,
  apiCallErrorFromResponse,
  opencodeErrorFromApiCall,
  opencodeErrorFromThrown,
  opencodeRetryable,
  runAiSdkRetryLoop,
  runOpencodeRetryLoop,
} from "../support/opencodeRetry.ts";

const NOW = 1_800_000_000;
const GATEWAY_URL = "https://gateway.example.com/mcp";
const LLM = parseLlmProfileConfig(undefined, {
  gatewayUrl: GATEWAY_URL,
  executorRole: TEST_IDENTITY.executorRole,
});

function makeTokenClient(clock = fakeClock(NOW)) {
  const endpoint = tokenEndpoint(({ index }) => ({
    token: mintAgentgatewayLlmToken({
      now: clock.now(),
      jti: `jti-llm-retry-${index}-0001`,
    }).token,
  }));
  const tokens = new LlmTokenClient({
    issuer: ISSUER,
    tokenEndpoint: TOKEN_ENDPOINT,
    clientId: CLIENT_ID,
    agentId: AGENT_ID,
    kid: PRIMARY_KID,
    privateKey: primaryKey().privateKey,
    jwks: defaultJwks(),
    identity: TEST_IDENTITY,
    llm: LLM,
    fetch: endpoint.fetch,
    clock: clock.now,
  });
  return tokens;
}

async function assertNoReplay(
  name: string,
  upstreamFetch: Parameters<typeof createLlmProviderFetch>[0]["fetch"],
) {
  let upstreamAttempts = 0;
  const countingFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    upstreamAttempts += 1;
    return upstreamFetch!(input, init);
  }) as typeof fetch;
  const providerFetch = createLlmProviderFetch({
    llm: LLM,
    tokens: makeTokenClient(),
    timeoutMs: 20,
    fetch: countingFetch,
  });

  const attempt = async () => {
    const response = await providerFetch("https://gateway.example.com/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "default", stream: true }),
    });
    if (!response.ok) {
      const bodyText = await response.text();
      throw apiCallErrorFromResponse(response.status, response.statusText, response.headers, bodyText);
    }
    return response.text();
  };

  const aiLayer = await runAiSdkRetryLoop(attempt, 2);
  assert.equal(aiLayer.attempts, 1, `${name}: AI SDK retry layer replayed`);
  assert.equal(upstreamAttempts, 1, `${name}: AI SDK path sent more than one upstream attempt`);
  assert.equal(aiSdkRetryable(aiLayer.error), false, `${name}: AI SDK classified error retryable`);

  upstreamAttempts = 0;
  const sessionLayer = await runOpencodeRetryLoop(attempt, (error) => {
    if (error && typeof error === "object" && "marker" in error && error.marker === "AI_APICallError") {
      return opencodeErrorFromApiCall(error as ReturnType<typeof apiCallErrorFromResponse>);
    }
    return opencodeErrorFromThrown(error);
  });
  assert.equal(sessionLayer.attempts, 1, `${name}: OpenCode session retry layer replayed`);
  assert.equal(upstreamAttempts, 1, `${name}: session path sent more than one upstream attempt`);
  assert.equal(opencodeRetryable(opencodeErrorFromThrown(sessionLayer.error), "agentgateway"), undefined);
  const serialized = JSON.stringify({ message: (sessionLayer.error as Error).message });
  assert.equal(serialized.includes("synthetic-llm-access-token"), false);
}

test("both OpenCode retry layers perform at most one attempt for every transient failure", async () => {
  for (const status of [401, 408, 429, 500, 503]) {
    await assertNoReplay(`HTTP ${status}`, async () =>
      new Response("upstream failure detail", { status }),
    );
  }

  await assertNoReplay("timeout", (_input, init) =>
    new Promise((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), {
        once: true,
      });
    }),
  );

  await assertNoReplay("connection failure", async () => {
    throw new TypeError("fetch failed: ECONNRESET");
  });

  await assertNoReplay("mid-stream failure", async () =>
    new Response(
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"));
          controller.error(new TypeError("terminated while reading stream"));
        },
      }),
      { status: 200, headers: { "content-type": "text/event-stream" } },
    ),
  );
});

test("the retry-layer mirror detects an unnormalized retryable response", () => {
  const raw429 = apiCallErrorFromResponse(429, "Too Many Requests", new Headers(), "{\"error\":{\"message\":\"rate limit\"}}");
  assert.equal(aiSdkRetryable(raw429), true);
  assert.notEqual(opencodeRetryable(opencodeErrorFromApiCall(raw429), "agentgateway"), undefined);

  const terminal = new LlmProviderTerminalError("gateway_link_interrupted");
  assert.equal(aiSdkRetryable(terminal), false);
  assert.equal(opencodeRetryable(opencodeErrorFromThrown(terminal), "agentgateway"), undefined);
});
