#!/usr/bin/env node
// For each ML-DSA parameter set: generate a key pair with the `jose`
// library, export the public JWK, and issue a compact JWT with SignJWT.
// Also exports the private JWK (RFC 9964 seed `priv`) for jwt-pq to
// import. Writes one <alg>.jwt.json per parameter set for jwt-pq.

import { SignJWT, calculateJwkThumbprint, exportJWK, generateKeyPair, jwtVerify } from "jose";
import { PARAMETER_SETS, writeCase } from "./common.mjs";

const outDir = process.argv[2] ?? "interop_out";

for (const alg of PARAMETER_SETS) {
  const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
  const jwk = await exportJWK(publicKey);
  const privateJwk = await exportJWK(privateKey);
  const thumbprint = await calculateJwkThumbprint(jwk);
  const claims = { iss: "jose", sub: `interop-${alg}`, exp: Math.floor(Date.now() / 1000) + 600 };
  const token = await new SignJWT(claims).setProtectedHeader({ alg, kid: thumbprint }).sign(privateKey);

  await jwtVerify(token, publicKey, { algorithms: [alg] });
  writeCase(outDir, alg, { alg, jwk, privateJwk, thumbprint, claims, token });

  console.log(`Node issued a ${alg} token: ${token.length} bytes, kid=${thumbprint}`);
}

console.log(`Node self-verify: OK (${outDir}/)`);
