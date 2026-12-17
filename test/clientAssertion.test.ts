import test from "node:test";
import assert from "node:assert/strict";
import {
  CLIENT_ASSERTION_MAX_TTL_SECONDS,
  CLIENT_ASSERTION_TYPE,
  ClientAssertionFactory,
  verifyClientAssertion,
} from "../src/clientAssertion.ts";
import { decodeJwtUnsafe } from "../src/jwt.ts";
import { SecretString } from "../src/secrets.ts";
import {
  CLIENT_ID,
  PRIMARY_KID,
  TOKEN_ENDPOINT,
  defaultJwks,
  primaryKey,
} from "../support/synthetic.ts";

const NOW = 1_800_000_000;

function factory() {
  return new ClientAssertionFactory({
    clientId: CLIENT_ID,
    tokenEndpoint: TOKEN_ENDPOINT,
    privateKey: primaryKey().privateKey,
    kid: PRIMARY_KID,
  });
}

test("private_key_jwt uses iss=sub=clientId, token-endpoint aud, RS256, and <=60s", () => {
  const built = factory().build({ nowSeconds: NOW });
  assert.equal(CLIENT_ASSERTION_TYPE, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");

  const decoded = decodeJwtUnsafe(built.assertion.reveal());
  assert.equal(decoded.header.alg, "RS256");
  assert.equal(decoded.header.kid, PRIMARY_KID);
  assert.equal(decoded.payload.iss, CLIENT_ID);
  assert.equal(decoded.payload.sub, CLIENT_ID);
  assert.equal(decoded.payload.aud, TOKEN_ENDPOINT);
  assert.equal(decoded.payload.iat, NOW);
  assert.equal(decoded.payload.exp! - decoded.payload.iat!, CLIENT_ASSERTION_MAX_TTL_SECONDS);
  assert.equal((decoded.payload.exp as number) - (decoded.payload.iat as number) <= 60, true);

  const verified = verifyClientAssertion(built.assertion.reveal(), {
    jwks: defaultJwks(),
    nowSeconds: NOW,
    expectedClientId: CLIENT_ID,
    expectedAudience: TOKEN_ENDPOINT,
  });
  assert.equal(verified.ok, true, verified.errors.join(","));
});

test("assertion ttl can be shorter but never longer than 60s", () => {
  const built = factory().build({ nowSeconds: NOW, ttlSeconds: 30 });
  assert.equal(built.expiresAt - built.issuedAt, 30);
  assert.throws(() => factory().build({ nowSeconds: NOW, ttlSeconds: 61 }), /1\.\.60/);
  assert.throws(() => factory().build({ nowSeconds: NOW, ttlSeconds: 0 }), /1\.\.60/);
  assert.throws(() => factory().build({ nowSeconds: NOW, ttlSeconds: -1 }), /1\.\.60/);
});

test("assertion jti is fresh per acquisition", () => {
  const f = factory();
  const a = f.build({ nowSeconds: NOW });
  const b = f.build({ nowSeconds: NOW });
  assert.notEqual(a.jti, b.jti);
  assert.ok(a.jti.length >= 16 && a.jti.length <= 128);

  const fixed = new ClientAssertionFactory({
    clientId: CLIENT_ID,
    tokenEndpoint: TOKEN_ENDPOINT,
    privateKey: primaryKey().privateKey,
    kid: PRIMARY_KID,
  });
  const jti = "synthetic-fixed-jti-0001";
  fixed.build({ nowSeconds: NOW, jtiFactory: () => jti });
  assert.throws(() => fixed.build({ nowSeconds: NOW, jtiFactory: () => jti }), /fresh/);
});

test("token endpoint must be https and assertion target must match", () => {
  assert.throws(
    () =>
      new ClientAssertionFactory({
        clientId: CLIENT_ID,
        tokenEndpoint: "http://keycloak.invalid/token",
        privateKey: primaryKey().privateKey,
        kid: PRIMARY_KID,
      }),
    /https/,
  );

  const built = factory().build({ nowSeconds: NOW });
  const wrongAud = verifyClientAssertion(built.assertion.reveal(), {
    jwks: defaultJwks(),
    nowSeconds: NOW,
    expectedClientId: CLIENT_ID,
    expectedAudience: "https://other.invalid/token",
  });
  assert.equal(wrongAud.ok, false);
  assert.ok(wrongAud.errors.includes("ASSERTION_AUD_MISMATCH"));

  const wrongClient = verifyClientAssertion(built.assertion.reveal(), {
    jwks: defaultJwks(),
    nowSeconds: NOW,
    expectedClientId: "example-agent-beta7",
    expectedAudience: TOKEN_ENDPOINT,
  });
  assert.equal(wrongClient.ok, false);
  assert.ok(wrongClient.errors.includes("ASSERTION_ISS_MISMATCH"));
});

test("assertions are redacted in serialization and interpolation", () => {
  const built = factory().build({ nowSeconds: NOW });
  const raw = built.assertion.reveal();
  assert.ok(raw.includes("."));
  assert.equal(JSON.stringify({ assertion: built.assertion, nested: { s: built.assertion } }).includes(raw), false);
  assert.equal(`${built.assertion}`.includes(raw), false);
  assert.equal(built.assertion.toString(), "[redacted]");
  assert.ok(built.assertion instanceof SecretString);
});

test("expired assertions fail verification", () => {
  const built = factory().build({ nowSeconds: NOW, ttlSeconds: 60 });
  const result = verifyClientAssertion(built.assertion.reveal(), {
    jwks: defaultJwks(),
    nowSeconds: NOW + 120,
    expectedClientId: CLIENT_ID,
    expectedAudience: TOKEN_ENDPOINT,
  });
  assert.equal(result.ok, false);
  assert.ok(result.errors.includes("TOKEN_EXPIRED"));
});
