import test from "node:test";
import assert from "node:assert/strict";
import {
  classify401Retry,
  executeWithBounded401Retry,
  requestFingerprint,
  type RetryRequest,
  type RetryResponse,
} from "../src/retry.ts";

function req(overrides: Partial<RetryRequest> = {}): RetryRequest {
  return {
    kind: "read",
    canonicalBodyHash: "sha256:body",
    requestId: "request-1",
    replayableBufferedBody: true,
    ...overrides,
  };
}

function sender(...responses: Array<RetryResponse<string>>) {
  const calls: Array<{ attempt: number; fingerprint: unknown; tokenRef: string }> = [];
  let i = 0;
  const send = async (ctx: { attempt: 0 | 1; fingerprint: unknown; tokenRef: string }) => {
    calls.push({ attempt: ctx.attempt, fingerprint: ctx.fingerprint, tokenRef: ctx.tokenRef });
    const response = responses[Math.min(i, responses.length - 1)];
    i += 1;
    return response;
  };
  return { send, calls };
}

test("a read retries exactly once after reacquisition", async () => {
  const { send, calls } = sender({ status: 401 }, { status: 200, body: "ok" });
  let reacquired = 0;
  const outcome = await executeWithBounded401Retry(req(), "ref-attempt0", send, async () => {
    reacquired += 1;
    return { tokenRef: "ref-new" };
  });
  assert.equal(outcome.attempts, 2);
  assert.equal(outcome.retried, true);
  assert.equal(outcome.reacquired, true);
  assert.equal(outcome.final.status, 200);
  assert.equal(reacquired, 1);
  assert.deepEqual(calls.map((c) => c.attempt), [0, 1]);
  assert.deepEqual(calls.map((c) => c.tokenRef), ["ref-attempt0", "ref-new"]);
  assert.deepEqual(calls[0].fingerprint, calls[1].fingerprint);
});

test("an idempotent mutation retries with the same key, body, and request id", async () => {
  const request = req({
    kind: "idempotent-mutation",
    idempotencyKey: "idem-key-12345678",
    contractGuaranteesReplay: true,
  });
  const { send, calls } = sender({ status: 401 }, { status: 200, body: "replayed" });
  const outcome = await executeWithBounded401Retry(request, "ref-attempt0", send, async () => ({ tokenRef: "ref-new" }));
  assert.equal(outcome.retried, true);
  assert.equal(outcome.final.body, "replayed");
  assert.deepEqual(calls[0].fingerprint, requestFingerprint(request));
  assert.deepEqual(calls[1].fingerprint, requestFingerprint(request));
});

test("non-replayable mutations, streams, and unbuffered bodies never retry", async () => {
  const cases: Array<RetryRequest> = [
    req({ kind: "mutation", idempotencyKey: "idem-key-12345678", contractGuaranteesReplay: true }),
    req({ kind: "idempotent-mutation", contractGuaranteesReplay: true }),
    req({ kind: "idempotent-mutation", idempotencyKey: "idem-key-12345678", contractGuaranteesReplay: false }),
    req({ kind: "stream" }),
    req({ replayableBufferedBody: false }),
  ];
  for (const request of cases) {
    const { send, calls } = sender({ status: 401 }, { status: 200 });
    let reacquired = 0;
    const outcome = await executeWithBounded401Retry(request, "ref-attempt0", send, async () => {
      reacquired += 1;
      return { tokenRef: "ref" };
    });
    assert.equal(outcome.attempts, 1, JSON.stringify(request));
    assert.equal(outcome.retried, false);
    assert.equal(reacquired, 0);
    assert.equal(calls.length, 1);
    assert.ok(outcome.retryBlockedReason);
  }
});

test("a second 401 stops; a 403 and Paperclip/OpenBao denies never retry", async () => {
  const second401 = sender({ status: 401 }, { status: 401 });
  const o1 = await executeWithBounded401Retry(req(), "ref-attempt0", second401.send, async () => ({ tokenRef: "ref-new" }));
  assert.equal(o1.attempts, 2);
  assert.equal(o1.final.status, 401);
  assert.equal(second401.calls.length, 2);

  const forbidden = sender({ status: 403 });
  const o2 = await executeWithBounded401Retry(req(), "ref-attempt0", forbidden.send, async () => ({ tokenRef: "ref-new" }));
  assert.equal(o2.attempts, 1);
  assert.equal(o2.retryBlockedReason, "FORBIDDEN_STATUS");
  assert.equal(forbidden.calls.length, 1);

  const paperclip = sender({ status: 401, deniedBy: "paperclip" });
  const o3 = await executeWithBounded401Retry(req(), "ref-attempt0", paperclip.send, async () => ({ tokenRef: "ref-new" }));
  assert.equal(o3.attempts, 1);
  assert.equal(o3.retryBlockedReason, "PAPERCLIP_DENY");

  const openbao = sender({ status: 401, deniedBy: "openbao" });
  const o4 = await executeWithBounded401Retry(req(), "ref-attempt0", openbao.send, async () => ({ tokenRef: "ref-new" }));
  assert.equal(o4.attempts, 1);
  assert.equal(o4.retryBlockedReason, "OPENBAO_DENY");
});

test("reacquisition failure returns the first 401 without retrying", async () => {
  const { send, calls } = sender({ status: 401 });
  const outcome = await executeWithBounded401Retry(req(), "ref-attempt0", send, async () => {
    throw new Error("identity-unavailable");
  });
  assert.equal(outcome.attempts, 1);
  assert.equal(outcome.retried, false);
  assert.equal(outcome.retryBlockedReason, "REACQUISITION_FAILED");
  assert.equal(outcome.final.status, 401);
  assert.equal(calls.length, 1);
});

test("classifier only permits attempt 0", () => {
  assert.equal(classify401Retry(req(), 0, { status: 401 }).retry, true);
  assert.equal(classify401Retry(req(), 1, { status: 401 }).reason, "SECOND_401");
  assert.equal(classify401Retry(req(), 0, { status: 500 }).reason, "NOT_A_401");
});

test("a no-op reacquisition returns the first 401 without resending", async () => {
  const { send, calls } = sender({ status: 401 }, { status: 200, body: "must-not-send" });
  const outcome = await executeWithBounded401Retry(req(), "ref-attempt0", send, async () => ({
    tokenRef: "ref-attempt0",
  }));
  assert.equal(outcome.attempts, 1);
  assert.equal(outcome.retried, false);
  assert.equal(outcome.reacquired, false);
  assert.equal(outcome.retryBlockedReason, "TOKEN_NOT_REFRESHED");
  assert.equal(outcome.final.status, 401);
  assert.equal(calls.length, 1);
});

test("an empty reacquired token reference is not treated as fresh", async () => {
  const { send, calls } = sender({ status: 401 }, { status: 200 });
  const outcome = await executeWithBounded401Retry(req(), "ref-attempt0", send, async () => ({ tokenRef: "" }));
  assert.equal(outcome.attempts, 1);
  assert.equal(outcome.retried, false);
  assert.equal(outcome.retryBlockedReason, "TOKEN_NOT_REFRESHED");
  assert.equal(calls.length, 1);
});
