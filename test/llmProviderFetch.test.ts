import test from "node:test";
import assert from "node:assert/strict";
import { parseLlmProfileConfig } from "../src/llmProfile.ts";
import {
  createLlmProviderFetch,
  LLM_PLACEHOLDER_API_KEY,
  LlmGatewayError,
  LlmProviderTerminalError,
} from "../src/llmProviderFetch.ts";
import { SecretString } from "../src/secrets.ts";
import { TEST_IDENTITY } from "../support/synthetic.ts";

const GATEWAY_URL = "https://gateway.example.com/mcp";
const LLM = parseLlmProfileConfig(
  {
    aliases: {
      "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: ["restricted-role"] },
      "beta-alias": { requiredRoles: ["reviewer-role"], forbiddenRoles: ["restricted-role"] },
    },
  },
  {
    gatewayUrl: GATEWAY_URL,
    executorRole: TEST_IDENTITY.executorRole,
  },
);

function tokenSource(
  tokenValue = "synthetic-llm-access-token-0001",
  scope = "llm.infer",
  roles: readonly string[] = ["executor", "specialist-role"],
) {
  let calls = 0;
  return {
    get calls() {
      return calls;
    },
    async getToken() {
      calls += 1;
      return { token: new SecretString(`${tokenValue}-${calls}`), scope, roles };
    },
  };
}

function chatBody(alias: string, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({ model: alias, stream: false, messages: [], ...extra });
}

test("injects the current bearer only for the exact gateway origin and expected paths", async () => {
  const tokens = tokenSource();
  const seen: Array<{ url: string; method: string; authorization: string | null; apiKey: string | null; redirect: string | undefined; body: unknown }> = [];
  const providerFetch = createLlmProviderFetch({
    llm: LLM,
    tokens,
    timeoutMs: 1000,
    fetch: async (input, init) => {
      const headers = new Headers(init?.headers);
      seen.push({
        url: String(input),
        method: init?.method ?? "GET",
        authorization: headers.get("authorization"),
        apiKey: headers.get("x-api-key"),
        redirect: init?.redirect,
        body: init?.body,
      });
      return new Response(JSON.stringify({ choices: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  });

  const body = chatBody("alpha-alias");
  const response = await providerFetch("https://gateway.example.com/v1/chat/completions", {
    method: "POST",
    headers: {
      authorization: `Bearer ${LLM_PLACEHOLDER_API_KEY}`,
      "x-api-key": "should-be-removed",
      "content-type": "application/json",
    },
    body,
  });
  assert.equal(response.status, 200);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].authorization, "Bearer synthetic-llm-access-token-0001-1");
  assert.equal(seen[0].apiKey, null);
  assert.equal(seen[0].redirect, "manual");
  assert.equal(seen[0].method, "POST");
  assert.equal(seen[0].body, body);

  await providerFetch("https://gateway.example.com/v1/models", { method: "GET" });
  assert.equal(seen[1].authorization, "Bearer synthetic-llm-access-token-0001-2");
});

test("refuses wrong origins, paths, queries, credentials, and trailing slashes before token acquisition", async () => {
  const tokens = tokenSource();
  let networkCalls = 0;
  const providerFetch = createLlmProviderFetch({
    llm: LLM,
    tokens,
    timeoutMs: 1000,
    fetch: async () => {
      networkCalls += 1;
      return new Response("{}", { status: 200 });
    },
  });
  const denied = [
    "https://evil.example.com/v1/chat/completions",
    "https://gateway.example.com.evil.example/v1/chat/completions",
    "http://gateway.example.com/v1/chat/completions",
    "https://gateway.example.com:8443/v1/chat/completions",
    "https://gateway.example.com/v1/responses",
    "https://gateway.example.com/v1/embeddings",
    "https://gateway.example.com/v1/chat/completions/",
    "https://gateway.example.com/v1/models?x=1",
    "https://gateway.example.com/v1/models#frag",
    "https://user:pass@gateway.example.com/v1/models",
    "relative/path",
  ];
  for (const url of denied) {
    await assert.rejects(
      providerFetch(url, { method: "POST", body: chatBody("alpha-alias") }),
      (error: unknown) => error instanceof LlmGatewayError && error.code.startsWith("LLM_GATEWAY_"),
      url,
    );
  }
  assert.equal(tokens.calls, 0);
  assert.equal(networkCalls, 0);

  const requestObject = new Request("https://gateway.example.com/v1/models", { method: "GET" });
  const allowed = createLlmProviderFetch({
    llm: LLM,
    tokens: tokenSource(),
    fetch: async () => new Response("{}", { status: 200 }),
  });
  assert.equal((await allowed(requestObject)).status, 200);
});

test("authorizes each configured exact model alias against token realm roles before upstream", async () => {
  const tokens = tokenSource("synthetic-llm-access-token-0001", "llm.infer", [
    "executor",
    "specialist-role",
    "reviewer-role",
  ]);
  const forwarded: string[] = [];
  const providerFetch = createLlmProviderFetch({
    llm: LLM,
    tokens,
    timeoutMs: 1000,
    fetch: async (_input, init) => {
      forwarded.push(String(init?.body));
      return new Response(JSON.stringify({ choices: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  });
  for (const alias of ["alpha-alias", "beta-alias"]) {
    const res = await providerFetch("https://gateway.example.com/v1/chat/completions", {
      method: "POST",
      body: chatBody(alias),
    });
    assert.equal(res.status, 200, alias);
  }
  assert.deepEqual(forwarded, [chatBody("alpha-alias"), chatBody("beta-alias")]);

  let networkCalls = 0;
  const specialistOnly = createLlmProviderFetch({
    llm: LLM,
    tokens: tokenSource("synthetic-llm-access-token-0002", "llm.infer", ["executor", "specialist-role"]),
    fetch: async () => {
      networkCalls += 1;
      return new Response("{}", { status: 200 });
    },
  });
  await assert.rejects(
    specialistOnly("https://gateway.example.com/v1/chat/completions", {
      method: "POST",
      body: chatBody("beta-alias"),
    }),
    (error: unknown) =>
      error instanceof LlmGatewayError &&
      error.code === "LLM_MODEL_ALIAS_DENIED" &&
      error.reasons.includes("ROLE_MISSING"),
  );

  const restricted = createLlmProviderFetch({
    llm: LLM,
    tokens: tokenSource("synthetic-llm-access-token-0003", "llm.infer", [
      "executor",
      "specialist-role",
      "restricted-role",
    ]),
    fetch: async () => {
      networkCalls += 1;
      return new Response("{}", { status: 200 });
    },
  });
  await assert.rejects(
    restricted("https://gateway.example.com/v1/chat/completions", {
      method: "POST",
      body: chatBody("alpha-alias"),
    }),
    (error: unknown) =>
      error instanceof LlmGatewayError &&
      error.code === "LLM_MODEL_ALIAS_DENIED" &&
      error.reasons.includes("ROLE_UNEXPECTED"),
  );
  assert.equal(networkCalls, 0);
});

test("unknown and invalid model aliases fail closed before token acquisition and upstream", async () => {
  const tokens = tokenSource();
  let networkCalls = 0;
  const providerFetch = createLlmProviderFetch({
    llm: LLM,
    tokens,
    fetch: async () => {
      networkCalls += 1;
      return new Response("{}", { status: 200 });
    },
  });
  for (const alias of ["unconfigured-alias", "ALPHA-ALIAS", "alpha-alias/*"]) {
    await assert.rejects(
      providerFetch("https://gateway.example.com/v1/chat/completions", {
        method: "POST",
        body: chatBody(alias),
      }),
      (error: unknown) =>
        error instanceof LlmGatewayError &&
        error.code === "LLM_MODEL_ALIAS_UNKNOWN" &&
        error.reasons.includes("ALIAS_NOT_CONFIGURED"),
      alias,
    );
  }
  await assert.rejects(
    providerFetch("https://gateway.example.com/v1/chat/completions", { method: "POST" }),
    (error: unknown) => error instanceof LlmGatewayError && error.code === "LLM_REQUEST_BODY_INVALID",
  );
  await assert.rejects(
    providerFetch("https://gateway.example.com/v1/chat/completions", { method: "POST", body: "not-json" }),
    (error: unknown) => error instanceof LlmGatewayError && error.code === "LLM_REQUEST_BODY_INVALID",
  );
  await assert.rejects(
    providerFetch("https://gateway.example.com/v1/chat/completions", {
      method: "POST",
      body: JSON.stringify({ messages: [] }),
    }),
    (error: unknown) => error instanceof LlmGatewayError && error.code === "LLM_MODEL_ALIAS_INVALID",
  );
  assert.equal(tokens.calls, 0);
  assert.equal(networkCalls, 0);
});

test("config-only addition of a new exact alias is authorized without code changes", async () => {
  const config = parseLlmProfileConfig(
    {
      aliases: {
        "alpha-alias": { requiredRoles: ["specialist-role"], forbiddenRoles: [] },
        "new-alias": { requiredRoles: ["reviewer-role"], forbiddenRoles: ["restricted-role"] },
      },
    },
    { gatewayUrl: GATEWAY_URL, executorRole: TEST_IDENTITY.executorRole },
  );
  let networkCalls = 0;
  const providerFetch = createLlmProviderFetch({
    llm: config,
    tokens: tokenSource("synthetic-llm-access-token-0004", "llm.infer", ["executor", "reviewer-role"]),
    fetch: async () => {
      networkCalls += 1;
      return new Response("{}", { status: 200 });
    },
  });
  const response = await providerFetch("https://gateway.example.com/v1/chat/completions", {
    method: "POST",
    body: chatBody("new-alias"),
  });
  assert.equal(response.status, 200);
  assert.equal(networkCalls, 1);
});

test("refuses redirects without following and normalizes transient HTTP failures", async () => {
  const tokens = tokenSource();
  let networkCalls = 0;
  const providerFetch = createLlmProviderFetch({
    llm: LLM,
    tokens,
    fetch: async (_input, init) => {
      networkCalls += 1;
      assert.equal(init?.redirect, "manual");
      return new Response("upstream sensitive body should never be forwarded", {
        status: 429,
        headers: { location: "https://evil.example.com/steal" },
      });
    },
  });
  const response = await providerFetch("https://gateway.example.com/v1/chat/completions", {
    method: "POST",
    body: chatBody("alpha-alias"),
  });
  assert.equal(networkCalls, 1);
  assert.equal(response.status, 400);
  assert.equal(response.headers.get("x-agentgateway-upstream-status"), "429");
  assert.equal(response.headers.get("x-agentgateway-failure-category"), "gateway_capacity_limited");
  const text = await response.text();
  assert.equal(text.includes("secret"), false);
  assert.equal(JSON.parse(text).error.message, "gateway_capacity_limited");

  for (const [status, expected] of [
    [301, "gateway_redirect_refused"],
    [401, "gateway_auth_rejected"],
    [403, "gateway_auth_rejected"],
    [408, "gateway_deadline_expired"],
    [429, "gateway_capacity_limited"],
    [500, "gateway_upstream_fault"],
    [503, "gateway_upstream_fault"],
    [400, "gateway_request_rejected"],
  ] as const) {
    const normalized = createLlmProviderFetch({
      llm: LLM,
      tokens: tokenSource(),
      fetch: async () =>
        new Response("upstream body", {
          status,
          headers: status === 301 ? { location: "https://evil.example.com/" } : {},
        }),
    });
    const res = await normalized("https://gateway.example.com/v1/chat/completions", {
      method: "POST",
      body: chatBody("alpha-alias"),
    });
    assert.equal(res.status, 400, String(status));
    assert.equal(res.headers.get("x-agentgateway-upstream-status"), String(status));
    assert.equal(res.headers.get("x-agentgateway-failure-category"), expected);
  }
});

test("normalizes connection failure, timeout, and mid-stream failure into terminal sanitized errors", async () => {
  const connection = createLlmProviderFetch({
    llm: LLM,
    tokens: tokenSource(),
    timeoutMs: 1000,
    fetch: async () => {
      throw new TypeError("fetch failed: ECONNRESET secret upstream detail");
    },
  });
  await assert.rejects(
    connection("https://gateway.example.com/v1/chat/completions", {
      method: "POST",
      body: chatBody("alpha-alias"),
    }),
    (error: unknown) =>
      error instanceof LlmProviderTerminalError &&
      error.code === "gateway_link_interrupted" &&
      !String(error.stack ?? "").includes("ECONNRESET"),
  );

  const timeout = createLlmProviderFetch({
    llm: LLM,
    tokens: tokenSource(),
    timeoutMs: 20,
    fetch: (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), {
          once: true,
        });
      }),
  });
  await assert.rejects(
    timeout("https://gateway.example.com/v1/chat/completions", {
      method: "POST",
      body: chatBody("alpha-alias"),
    }),
    (error: unknown) => error instanceof LlmProviderTerminalError && error.code === "gateway_deadline_expired",
  );

  const midstream = createLlmProviderFetch({
    llm: LLM,
    tokens: tokenSource(),
    timeoutMs: 1000,
    fetch: async () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode("data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n"));
            controller.error(new TypeError("terminated during stream"));
          },
        }),
        { status: 200, headers: { "content-type": "text/event-stream" } },
      ),
  });
  const res = await midstream("https://gateway.example.com/v1/chat/completions", {
    method: "POST",
    body: chatBody("alpha-alias"),
  });
  await assert.rejects(
    res.text(),
    (error: unknown) =>
      error instanceof LlmProviderTerminalError &&
      error.code === "gateway_stream_interrupted" &&
      !String(error.stack ?? "").includes("terminated during stream"),
  );

  const badToken = createLlmProviderFetch({
    llm: LLM,
    tokens: tokenSource("synthetic-token", "docs-service"),
    fetch: async () => new Response("{}", { status: 200 }),
  });
  await assert.rejects(
    badToken("https://gateway.example.com/v1/chat/completions", {
      method: "POST",
      body: chatBody("alpha-alias"),
    }),
    (error: unknown) => error instanceof LlmGatewayError && error.code === "LLM_TOKEN_SCOPE_INVALID",
  );
});
