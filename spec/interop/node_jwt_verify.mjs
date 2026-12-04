#!/usr/bin/env node
// For each ML-DSA parameter set: import the public JWK that jwt-pq
// exported and verify the JWT it issued, using the `jose` library. Also
// checks that a tampered token and a key of another parameter set are
// rejected, and that both sides compute the same RFC 7638 thumbprint.
// Finally imports jwt-pq's private JWK (RFC 9964 seed `priv`), checks
// that jose derives the same key, and signs a token with it that the
// public JWK verifies.

import { SignJWT, calculateJwkThumbprint, exportJWK, importJWK, jwtVerify } from "jose";
import { PARAMETER_SETS, fail, readCase, tamper } from "./common.mjs";

const inDir = process.argv[2] ?? "interop_out";

const cases = Object.fromEntries(PARAMETER_SETS.map((alg) => [alg, readCase(inDir, alg)]));

// True only if the token got as far as the signature check and failed it.
async function signatureRejected(token, key, alg) {
  try {
    await jwtVerify(token, key, { algorithms: [alg] });
    return false;
  } catch (err) {
    if (err?.code === "ERR_JWS_SIGNATURE_VERIFICATION_FAILED") return true;
    throw err;
  }
}

// True if a token is refused when offered a key of another parameter
// set, with the token's own `alg` allowed. jose refuses the key itself
// with a TypeError before checking the signature; a failed signature
// check counts too. Anything else propagates.
async function wrongKeyRejected(token, key, alg) {
  try {
    await jwtVerify(token, key, { algorithms: [alg] });
    return false;
  } catch (err) {
    if (err instanceof TypeError && /algorithm/i.test(err.message)) return true;
    if (err?.code === "ERR_JWS_SIGNATURE_VERIFICATION_FAILED") return true;
    throw err;
  }
}

for (const [alg, data] of Object.entries(cases)) {
  if (data.jwk.kty !== "AKP" || data.jwk.alg !== alg) {
    fail(`${alg}: JWK has kty=${data.jwk.kty} alg=${data.jwk.alg}`);
  }
  if ("priv" in data.jwk) fail(`${alg}: public JWK carries a priv member`);

  const key = await importJWK(data.jwk, alg);
  const { payload, protectedHeader } = await jwtVerify(data.token, key, { algorithms: [alg] });
  console.log(`Node verified a Ruby-issued ${alg} token: ${data.token.length} bytes, kid=${protectedHeader.kid}`);

  if (protectedHeader.alg !== alg) fail(`${alg}: header alg is ${protectedHeader.alg}`);
  for (const [claim, value] of Object.entries(data.claims)) {
    if (payload[claim] !== value) fail(`${alg}: claim ${claim} is ${payload[claim]}, expected ${value}`);
  }
  if (payload.iss !== "jwt-pq") fail(`${alg}: token was not issued by jwt-pq (iss=${payload.iss})`);
  if (Object.keys(payload).length !== Object.keys(data.claims).length) {
    fail(`${alg}: unexpected claims ${Object.keys(payload)}`);
  }

  const thumbprint = await calculateJwkThumbprint(data.jwk);
  if (thumbprint !== data.thumbprint) {
    fail(`${alg}: thumbprint ${thumbprint} differs from jwt-pq's ${data.thumbprint}`);
  }
  if (protectedHeader.kid !== thumbprint) fail(`${alg}: kid header is not the thumbprint`);
  if (data.jwk.kid !== thumbprint) fail(`${alg}: JWK kid is not the thumbprint`);

  if (!(await signatureRejected(tamper(data.token), key, alg))) fail(`${alg}: tampered token was accepted`);

  for (const [otherAlg, other] of Object.entries(cases)) {
    if (otherAlg === alg) continue;
    const otherKey = await importJWK(other.jwk, otherAlg);
    if (!(await wrongKeyRejected(data.token, otherKey, alg))) {
      fail(`${alg}: token was accepted with a ${otherAlg} key`);
    }
  }

  const priv = data.privateJwk;
  if (!priv || typeof priv.priv !== "string" || priv.pub !== data.jwk.pub || Buffer.from(priv.priv, "base64url").length !== 32) {
    fail(`${alg}: jwt-pq's private JWK is missing, has another pub, or priv is not a 32-byte seed`);
  }
  const privateKey = await importJWK(priv, alg, { extractable: true });
  const reexported = await exportJWK(privateKey);
  if (reexported.pub !== priv.pub || reexported.priv !== priv.priv) {
    fail(`${alg}: jose derived a different key from jwt-pq's seed`);
  }
  const ownToken = await new SignJWT({ sub: "from-ruby-seed" }).setProtectedHeader({ alg }).sign(privateKey);
  await jwtVerify(ownToken, key, { algorithms: [alg] });
  console.log(`Node imported Ruby's ${alg} private JWK and signed with it`);
}

console.log("PASS: Node verified Ruby tokens, rejected tampered tokens and wrong keys, thumbprints agree, private JWKs import");
