#!/usr/bin/env python3
"""For each ML-DSA parameter set: parse a jwt-pq JWK (kty=AKP) and verify
a signature with dilithium-py.

This exercises the JWK wire format end-to-end: base64url decoding of the
`pub` field, kty/alg field names, and that the bytes actually round-trip
to a public key that a second implementation can use.
"""

import base64
import json
import sys
from pathlib import Path

from common import PARAMETER_SETS

in_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "interop_out")


def b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def fail(message: str) -> None:
    print(f"FAIL: {message}")
    sys.exit(1)


for name, (ml_dsa, pk_size) in PARAMETER_SETS.items():
    jwk = json.loads((in_dir / f"{name}.jwk.json").read_text())
    msg = (in_dir / f"{name}.jwk_msg.bin").read_bytes()
    sig = (in_dir / f"{name}.jwk_sig.bin").read_bytes()

    if jwk.get("kty") != "AKP":
        fail(f"{name}: expected kty=AKP, got kty={jwk.get('kty')!r}")

    if jwk.get("alg") != name:
        fail(f"{name}: expected alg={name}, got alg={jwk.get('alg')!r}")

    if "pub" not in jwk:
        fail(f"{name}: JWK is missing 'pub' field")

    if "priv" in jwk:
        fail(f"{name}: public JWK carries a 'priv' field")

    pk = b64url_decode(jwk["pub"])

    print(f"Python verifying Ruby-produced {name} signature via JWK")
    print(f"  kty={jwk['kty']} alg={jwk['alg']} kid={jwk.get('kid', '<none>')}")
    print(f"  pk:  {len(pk)} bytes (decoded from JWK pub field)")
    print(f"  msg: {len(msg)} bytes")
    print(f"  sig: {len(sig)} bytes")

    if len(pk) != pk_size:
        fail(f"{name}: public key must be {pk_size} bytes, got {len(pk)}")

    if not ml_dsa.verify(pk, msg, sig):
        fail(f"{name}: dilithium-py rejected the signature")

print("PASS: Python verified Ruby JWK-exported keys + signatures")
