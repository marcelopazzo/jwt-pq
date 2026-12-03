// Shared by the Node interop scripts.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const PARAMETER_SETS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

export function fail(message) {
  console.error(`FAIL: ${message}`);
  process.exit(1);
}

export function readCase(dir, alg) {
  return JSON.parse(readFileSync(join(dir, `${alg}.jwt.json`), "utf8"));
}

export function writeCase(dir, alg, data) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, `${alg}.jwt.json`), `${JSON.stringify(data, null, 2)}\n`);
}

// Swap the payload for another one, keeping the header and signature.
export function tamper(token) {
  const [header, , signature] = token.split(".");
  const exp = Math.floor(Date.now() / 1000) + 600;
  const forged = Buffer.from(JSON.stringify({ sub: "attacker", exp })).toString("base64url");
  return [header, forged, signature].join(".");
}
