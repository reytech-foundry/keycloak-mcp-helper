import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AGENT_ID,
  CLIENT_ID,
  PRIMARY_KID,
  defaultJwks,
  mintAgentgatewayLlmToken,
  primaryKey,
} from "../support/synthetic.ts";

const PINNED_OPENCODE_VERSION = "1.18.34";
const PINNED_OPENCODE_COMMIT = "aec0b9a6d8898f68f923aaf08b7306d931fd9d76";
const EXAMPLE_IDENTITY_PATH = fileURLToPath(new URL("../examples/identity.example.json", import.meta.url));
const EVIDENCE_OUT = process.env.OPENCODE_PATH_EVIDENCE_OUT;

interface Scenario {
  readonly name: string;
  readonly mode: "status" | "timeout" | "connection" | "midstream";
  readonly status?: number;
  readonly expectedCode: string;
}

const SCENARIOS: readonly Scenario[] = [
  { name: "HTTP 401", mode: "status", status: 401, expectedCode: "gateway_auth_rejected" },
  { name: "HTTP 408", mode: "status", status: 408, expectedCode: "gateway_deadline_expired" },
  { name: "HTTP 429", mode: "status", status: 429, expectedCode: "gateway_capacity_limited" },
  { name: "HTTP 500", mode: "status", status: 500, expectedCode: "gateway_upstream_fault" },
  { name: "timeout", mode: "timeout", expectedCode: "gateway_deadline_expired" },
  { name: "connection failure", mode: "connection", expectedCode: "gateway_link_interrupted" },
  { name: "mid-stream failure", mode: "midstream", expectedCode: "gateway_stream_interrupted" },
];

interface SelectedRequest {
  readonly method: string;
  readonly path: string;
  readonly model: string | undefined;
  readonly stream: boolean;
  readonly bearerInjected: boolean;
  readonly placeholderBearer: boolean;
}

function stripAnsi(value: string): string {
  return value.replace(/\x1b\[[0-9;]*m/g, "");
}

function findPinnedOpencode(): { bin: string } | { skip: string } {
  const bin = process.env.OPENCODE_BIN || "opencode";
  const probe = spawnSync(bin, ["--version"], { encoding: "utf8", timeout: 10_000 });
  if (probe.error || probe.status !== 0) {
    return { skip: `pinned OpenCode ${PINNED_OPENCODE_VERSION} binary not available` };
  }
  const version = probe.stdout.trim();
  if (version !== PINNED_OPENCODE_VERSION) {
    return { skip: `OpenCode ${version} is not the pinned ${PINNED_OPENCODE_VERSION}` };
  }
  return { bin };
}

function ensureOpenssl(): boolean {
  const probe = spawnSync("openssl", ["version"], { encoding: "utf8", timeout: 10_000 });
  return !probe.error && probe.status === 0;
}

function prepareConfigHome(configRoot: string): boolean {
  mkdirSync(configRoot, { recursive: true });
  const candidates = [
    process.env.OPENCODE_PLUGIN_CONFIG_HOME,
    join(homedir(), ".config", "opencode"),
    process.env.XDG_CONFIG_HOME ? join(process.env.XDG_CONFIG_HOME, "opencode") : undefined,
  ].filter((candidate): candidate is string => typeof candidate === "string" && candidate.length > 0);
  for (const source of candidates) {
    const pluginPackage = join(source, "node_modules", "@opencode-ai", "plugin", "package.json");
    if (!existsSync(pluginPackage)) continue;
    try {
      const pkg = JSON.parse(readFileSync(pluginPackage, "utf8")) as { version?: unknown };
      if (pkg.version !== PINNED_OPENCODE_VERSION) continue;
      cpSync(join(source, "package.json"), join(configRoot, "package.json"));
      if (existsSync(join(source, "package-lock.json"))) {
        cpSync(join(source, "package-lock.json"), join(configRoot, "package-lock.json"));
      }
      cpSync(join(source, "node_modules"), join(configRoot, "node_modules"), { recursive: true });
      return true;
    } catch {
      // Try the next prepared config home or the offline install fallback.
    }
  }
  writeFileSync(
    join(configRoot, "package.json"),
    JSON.stringify({ dependencies: { "@opencode-ai/plugin": PINNED_OPENCODE_VERSION } }, null, 2),
  );
  const install = spawnSync("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", "--silent"], {
    cwd: configRoot,
    encoding: "utf8",
    timeout: 90_000,
    env: { ...process.env, npm_config_update_notifier: "false" },
  });
  return install.status === 0 && existsSync(join(configRoot, "node_modules", "@opencode-ai", "plugin", "package.json"));
}

async function listen(server: { listen(port: number, host: string, cb: () => void): unknown }, host = "127.0.0.1"): Promise<number> {
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, host, () => resolve());
  });
  const address = (server as unknown as { address(): { port: number } }).address();
  return address.port;
}

function closeServer(server: { close(cb?: () => void): unknown }): Promise<void> {
  return new Promise((resolve) => {
    try {
      server.close(() => resolve());
    } catch {
      resolve();
    }
  });
}

test("actual pinned OpenCode 1.18.34 path never replays failures or falls back", async (t) => {
  const found = findPinnedOpencode();
  if ("skip" in found) {
    t.skip(found.skip);
    return;
  }
  if (!ensureOpenssl()) {
    t.skip("openssl is required for the loopback HTTPS token endpoint");
    return;
  }

  const dir = mkdtempSync(join(tmpdir(), "helper-opencode-path-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const home = join(dir, "home");
  const configHome = join(home, ".config", "opencode");
  if (!prepareConfigHome(configHome)) {
    t.skip("pinned OpenCode plugin dependency (@opencode-ai/plugin 1.18.34) is unavailable");
    return;
  }
  mkdirSync(join(home, ".cache"), { recursive: true });

  const certKey = join(dir, "key.pem");
  const certFile = join(dir, "cert.pem");
  const certResult = spawnSync(
    "openssl",
    [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes",
      "-keyout", certKey, "-out", certFile, "-days", "1",
      "-subj", "/CN=localhost",
      "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ],
    { encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(certResult.status, 0, certResult.stderr);
  const caFile = join(dir, "ca.pem");
  writeFileSync(caFile, readFileSync(certFile));

  let currentScenario: Scenario = SCENARIOS[0];
  const selectedRequests: SelectedRequest[] = [];
  const alternateRequests: Array<{ method: string; path: string }> = [];
  const issuedTokens: string[] = [];
  const upstreamSecret = "upstream-secret-detail-must-not-surface";

  const gateway = createHttpServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      let parsedModel: string | undefined;
      let stream = false;
      try {
        const parsed = JSON.parse(body) as { model?: unknown; stream?: unknown };
        parsedModel = typeof parsed.model === "string" ? parsed.model : undefined;
        stream = parsed.stream === true;
      } catch {
        // Record the request without trusting its body.
      }
      const authorization = String(req.headers.authorization ?? "");
      const scenario = currentScenario;
      selectedRequests.push({
        method: String(req.method ?? ""),
        path: String(req.url ?? ""),
        model: parsedModel,
        stream,
        bearerInjected: authorization.startsWith("Bearer ") && !authorization.includes("agentgateway-nonsecret-placeholder"),
        placeholderBearer: authorization.includes("agentgateway-nonsecret-placeholder"),
      });
      if (scenario.mode === "timeout") return;
      if (scenario.mode === "connection") {
        req.socket.destroy();
        return;
      }
      if (scenario.mode === "midstream") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.flushHeaders();
        res.write('data: {"choices":[{"delta":{"content":"partial"}}]}\n\n');
        setTimeout(() => res.socket?.end(), 500);
        return;
      }
      res.writeHead(scenario.status ?? 500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { message: upstreamSecret } }));
    });
  });
  const gatewayPort = await listen(gateway);
  t.after(() => closeServer(gateway));

  const alternate = createHttpServer((req, res) => {
    alternateRequests.push({ method: String(req.method ?? ""), path: String(req.url ?? "") });
    res.writeHead(500, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: { message: alternateRequests.length } }));
  });
  const alternatePort = await listen(alternate);
  t.after(() => closeServer(alternate));

  const tokenServer = createHttpsServer(
    { key: readFileSync(certKey), cert: readFileSync(certFile) },
    (_req, res) => {
      const token = mintAgentgatewayLlmToken({ now: Math.floor(Date.now() / 1000) }).token;
      issuedTokens.push(token);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ access_token: token, token_type: "Bearer", expires_in: 120 }));
    },
  );
  const tokenPort = await listen(tokenServer);
  t.after(() => closeServer(tokenServer));

  const privateKeyPath = join(dir, "private-key.pem");
  writeFileSync(privateKeyPath, primaryKey().privateKey.export({ type: "pkcs8", format: "pem" }).toString());
  chmodSync(privateKeyPath, 0o600);
  const jwksFile = join(dir, "realm-jwks.json");
  writeFileSync(jwksFile, JSON.stringify(defaultJwks()));
  const bridgePath = join(dir, "bridge.json");
  writeFileSync(
    bridgePath,
    JSON.stringify({
      issuer: "https://keycloak.example.com/realms/example",
      tokenEndpoint: `https://127.0.0.1:${tokenPort}/token`,
      clientId: CLIENT_ID,
      agentId: AGENT_ID,
      kid: PRIMARY_KID,
      privateKeyPath,
      jwksFile,
      gatewayUrl: `http://127.0.0.1:${gatewayPort}/mcp`,
      target: "docs",
      requestTimeoutSeconds: 2,
      identity: JSON.parse(readFileSync(EXAMPLE_IDENTITY_PATH, "utf8")),
      llm: {
        aliases: {
          default: { requiredRoles: [], forbiddenRoles: [] },
          architect: { requiredRoles: [], forbiddenRoles: [] },
        },
      },
    }),
  );

  const config = {
    plugin: [[fileURLToPath(new URL("../dist/plugin/opencode-agentgateway-auth.js", import.meta.url)), { configPath: bridgePath }]],
    enabled_providers: ["agentgateway", "alternate"],
    provider: {
      agentgateway: {
        npm: "@ai-sdk/openai-compatible",
        name: "Agentgateway",
        options: { baseURL: `http://127.0.0.1:${gatewayPort}/v1` },
        models: { default: { name: "Default" }, architect: { name: "Architect" } },
      },
      alternate: {
        npm: "@ai-sdk/openai-compatible",
        name: "Alternate",
        options: { baseURL: `http://127.0.0.1:${alternatePort}/v1` },
        models: { other: { name: "Other" } },
      },
    },
    model: "agentgateway/default",
    small_model: "agentgateway/default",
    agent: {
      title: { disable: true },
      summary: { disable: true },
      compaction: { disable: true },
    },
    compaction: { auto: false },
    autoupdate: false,
    share: "disabled",
  };

  const evidence: Array<Record<string, unknown>> = [];

  for (const scenario of SCENARIOS) {
    await t.test(scenario.name, async () => {
      currentScenario = scenario;
      selectedRequests.length = 0;
      alternateRequests.length = 0;
      issuedTokens.length = 0;
      const dataHome = join(dir, `data-${scenario.mode}-${scenario.status ?? scenario.name}`);
      mkdirSync(dataHome, { recursive: true });
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: home,
        PWD: dir,
        XDG_CONFIG_HOME: join(home, ".config"),
        XDG_DATA_HOME: dataHome,
        XDG_CACHE_HOME: join(home, ".cache"),
        OPENCODE_CONFIG_CONTENT: JSON.stringify(config),
        OPENCODE_AUTH_CONTENT: JSON.stringify({
          agentgateway: { type: "api", key: "agentgateway-nonsecret-placeholder" },
          alternate: { type: "api", key: "alternate-nonsecret-placeholder" },
        }),
        OPENCODE_DISABLE_PROJECT_CONFIG: "true",
        NODE_EXTRA_CA_CERTS: caFile,
      };
      delete env.OPENCODE_CONFIG;
      delete env.OPENCODE_CONFIG_DIR;
      delete env.OPENCODE_PID;
      delete env.OPENCODE;

      const result = await new Promise<{ code: number | null; signal: NodeJS.Signals | null; output: string }>((resolve) => {
        const child = spawn(
          found.bin,
          ["run", "--print-logs", "--log-level", "ERROR", "--model", "agentgateway/default", "hello"],
          { cwd: dir, env, stdio: ["ignore", "pipe", "pipe"] },
        );
        let output = "";
        child.stdout.on("data", (chunk) => {
          output += chunk;
        });
        child.stderr.on("data", (chunk) => {
          output += chunk;
        });
        const timer = setTimeout(() => child.kill("SIGKILL"), 20_000);
        child.on("close", (code, signal) => {
          clearTimeout(timer);
          resolve({ code, signal, output: stripAnsi(output) });
        });
      });

      assert.equal(result.signal, null, `${scenario.name}: child hung or was killed`);
      assert.equal(result.code, 1, `${scenario.name}: unexpected exit code`);
      assert.equal(selectedRequests.length, 1, `${scenario.name}: selected provider attempts`);
      assert.deepEqual(
        selectedRequests.map((request) => request.model),
        ["default"],
        `${scenario.name}: alternate model selected`,
      );
      assert.equal(selectedRequests[0].path, "/v1/chat/completions", `${scenario.name}: path`);
      assert.equal(selectedRequests[0].method, "POST", `${scenario.name}: method`);
      assert.equal(selectedRequests[0].stream, true, `${scenario.name}: stream flag`);
      assert.equal(selectedRequests[0].bearerInjected, true, `${scenario.name}: plugin bearer not injected`);
      assert.equal(selectedRequests[0].placeholderBearer, false, `${scenario.name}: placeholder bearer leaked`);
      assert.equal(alternateRequests.length, 0, `${scenario.name}: other provider attempts`);
      assert.ok(result.output.includes(scenario.expectedCode), `${scenario.name}: sanitized failure not surfaced`);
      assert.equal(result.output.includes(upstreamSecret), false, `${scenario.name}: upstream body leaked`);
      for (const token of issuedTokens) {
        assert.equal(result.output.includes(token), false, `${scenario.name}: bearer token leaked`);
      }
      evidence.push({
        scenario: scenario.name,
        selectedProviderAttempts: selectedRequests.length,
        selectedModels: selectedRequests.map((request) => request.model),
        selectedPaths: selectedRequests.map((request) => request.path),
        otherProviderAttempts: alternateRequests.length,
        sanitizedFailureCode: scenario.expectedCode,
        upstreamBodyLeaked: false,
        bearerLeaked: false,
        exitCode: result.code,
      });
    });
  }

  if (EVIDENCE_OUT) {
    writeFileSync(
      EVIDENCE_OUT,
      JSON.stringify(
        {
          schema: "keycloak-mcp-helper.opencode-path-evidence/v1",
          opencodeVersion: PINNED_OPENCODE_VERSION,
          opencodeCommit: PINNED_OPENCODE_COMMIT,
          cases: evidence,
        },
        null,
        2,
      ) + "\n",
    );
  }
});
