#!/usr/bin/env python3
"""For each ML-DSA parameter set: verify a signature produced by jwt-pq
(Ruby) using dilithium-py."""

import sys
from pathlib import Path

from common import PARAMETER_SETS

in_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "interop_out")

for name, (ml_dsa, _pk_size) in PARAMETER_SETS.items():
    pk = (in_dir / f"{name}.pk.bin").read_bytes()
    msg = (in_dir / f"{name}.msg.bin").read_bytes()
    sig = (in_dir / f"{name}.sig.bin").read_bytes()

    print(f"Python verifying Ruby-produced {name} signature")
    print(f"  pk:  {len(pk)} bytes")
    print(f"  msg: {len(msg)} bytes")
    print(f"  sig: {len(sig)} bytes")

    if not ml_dsa.verify(pk, msg, sig):
        print(f"FAIL: {name}: dilithium-py rejected the signature")
        sys.exit(1)

    if ml_dsa.verify(pk, msg + b"!", sig):
        print(f"FAIL: {name}: dilithium-py accepted a signature over a different message")
        sys.exit(1)

print("PASS: Python verified Ruby signatures")
