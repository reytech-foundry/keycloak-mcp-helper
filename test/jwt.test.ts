import test from "node:test";
import assert from "node:assert/strict";
import { base64urlEncode, decodeJwtUnsafe, verifyJwt } from "../src/jwt.ts";
import {
  PRIMARY_KID,
  ROTATED_KID,
  defaultJwks,
  jwksOf,
  mintAgentToken,
  primaryKey,
  rotatedKey,
} from "../support/synthetic.ts";

const NOW = 1_800_000_000;

test("valid synthetic RS256 token verifies", () => {
  const { token } = mintAgentToken({ now: NOW });
  const result = verifyJwt(token, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(result.ok, true, result.errors.join(","));
  assert.equal(result.header?.alg, "RS256");
  assert.equal(result.header?.kid, PRIMARY_KID);
});

test("tampered signature, unknown kid, and rotated keys", () => {
  const { token } = mintAgentToken({ now: NOW });
  const parts = token.split(".");
  const flipped = parts[2][0] === "A" ? "B" : "A";
  const tampered = `${parts[0]}.${parts[1]}.${flipped}${parts[2].slice(1)}`;
  assert.equal(verifyJwt(tampered, { jwks: defaultJwks(), nowSeconds: NOW }).ok, false);

  const rotated = mintAgentToken({ now: NOW, key: rotatedKey() });
  assert.equal(verifyJwt(rotated.token, { jwks: jwksOf(primaryKey()), nowSeconds: NOW }).ok, false);
  assert.deepEqual(
    verifyJwt(rotated.token, { jwks: jwksOf(primaryKey()), nowSeconds: NOW }).errors,
    ["KID_UNKNOWN"],
  );
  assert.equal(verifyJwt(rotated.token, { jwks: defaultJwks(), nowSeconds: NOW }).ok, true);
  assert.equal(decodeJwtUnsafe(rotated.token).header.kid, ROTATED_KID);
});

test("algorithm confusion is rejected before signature trust", () => {
  const { claims } = mintAgentToken({ now: NOW });
  const payload = base64urlEncode(JSON.stringify(claims));
  const none = `${base64urlEncode(JSON.stringify({ alg: "none", kid: PRIMARY_KID }))}.${payload}.${base64urlEncode("sig")}`;
  const noneResult = verifyJwt(none, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(noneResult.ok, false);
  assert.ok(noneResult.errors.includes("ALG_NOT_ALLOWED"));

  const hs = `${base64urlEncode(JSON.stringify({ alg: "HS256", kid: PRIMARY_KID }))}.${payload}.${base64urlEncode("sig")}`;
  const hsResult = verifyJwt(hs, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(hsResult.ok, false);
  assert.ok(hsResult.errors.includes("ALG_NOT_ALLOWED"));
});

test("malformed JWTs are rejected without throwing raw input into errors", () => {
  for (const bad of ["", "a.b", "a.b.c.d", "..", "not-a-jwt"]) {
    const result = verifyJwt(bad, { jwks: defaultJwks(), nowSeconds: NOW });
    assert.equal(result.ok, false);
    assert.ok(result.errors.includes("MALFORMED_JWT"));
    assert.equal(JSON.stringify(result).includes(bad && bad.length > 3 ? bad : "unreachable"), false);
  }
});

test("expiry, not-before, and 15-second skew boundary", () => {
  const token = mintAgentToken({ now: NOW, lifetime: 120 }).token;
  assert.equal(verifyJwt(token, { jwks: defaultJwks(), nowSeconds: NOW + 200 }).ok, false);
  assert.ok(verifyJwt(token, { jwks: defaultJwks(), nowSeconds: NOW + 200 }).errors.includes("TOKEN_EXPIRED"));

  const skew15 = mintAgentToken({ now: NOW, extraClaims: { nbf: NOW + 15 } }).token;
  assert.equal(verifyJwt(skew15, { jwks: defaultJwks(), nowSeconds: NOW }).ok, true);

  const skew16 = mintAgentToken({ now: NOW, extraClaims: { nbf: NOW + 16 } }).token;
  const skewResult = verifyJwt(skew16, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(skewResult.ok, false);
  assert.ok(skewResult.errors.includes("NBF_AFTER_IAT"));
});

test("verify result never contains the raw token", () => {
  const { token } = mintAgentToken({ now: NOW });
  const ok = verifyJwt(token, { jwks: defaultJwks(), nowSeconds: NOW });
  const bad = verifyJwt(token, { jwks: jwksOf(rotatedKey()), nowSeconds: NOW });
  assert.equal(JSON.stringify(ok).includes(token), false);
  assert.equal(JSON.stringify(bad).includes(token), false);
});

test("future issuance and iat-after-nbf are rejected", () => {
  const withinLeeway = mintAgentToken({ now: NOW, extraClaims: { iat: NOW + 15, nbf: NOW + 15 } }).token;
  const withinResult = verifyJwt(withinLeeway, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(withinResult.ok, true, withinResult.errors.join(","));

  const futureIat = mintAgentToken({ now: NOW, extraClaims: { iat: NOW + 16, nbf: NOW + 16 } }).token;
  const futureResult = verifyJwt(futureIat, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(futureResult.ok, false);
  assert.ok(futureResult.errors.includes("IAT_IN_FUTURE"));

  const iatAfterNbf = mintAgentToken({ now: NOW, extraClaims: { iat: NOW + 5, nbf: NOW } }).token;
  const inverted = verifyJwt(iatAfterNbf, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(inverted.ok, false);
  assert.ok(inverted.errors.includes("IAT_AFTER_NBF"));
});

test("nbf is optional and validated strictly when present", () => {
  const noNbf = mintAgentToken({ now: NOW, extraClaims: { nbf: undefined } });
  assert.equal("nbf" in JSON.parse(Buffer.from(noNbf.token.split(".")[1], "base64url").toString()), false);
  const ok = verifyJwt(noNbf.token, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(ok.ok, true, ok.errors.join(","));

  const stringNbf = mintAgentToken({ now: NOW, extraClaims: { nbf: String(NOW) } }).token;
  const badType = verifyJwt(stringNbf, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(badType.ok, false);
  assert.ok(badType.errors.includes("NBF_INVALID"));

  const negativeNbf = mintAgentToken({ now: NOW, extraClaims: { nbf: -1 } }).token;
  const badValue = verifyJwt(negativeNbf, { jwks: defaultJwks(), nowSeconds: NOW });
  assert.equal(badValue.ok, false);
  assert.ok(badValue.errors.includes("NBF_INVALID"));

  const tooLate = mintAgentToken({ now: NOW, extraClaims: { nbf: NOW + 16 } }).token;
  assert.ok(verifyJwt(tooLate, { jwks: defaultJwks(), nowSeconds: NOW }).errors.includes("NBF_AFTER_IAT"));
});
