#!/usr/bin/env python3
"""For each ML-DSA parameter set: generate a keypair with dilithium-py,
sign a fixed message, and write raw pk/msg/sig bytes to disk for Ruby to
verify."""

import sys
from pathlib import Path

from common import PARAMETER_SETS

out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "interop_out")
out_dir.mkdir(parents=True, exist_ok=True)

message = b"jwt-pq cross-interop test message"

for name, (ml_dsa, _pk_size) in PARAMETER_SETS.items():
    pk, sk = ml_dsa.keygen()
    sig = ml_dsa.sign(sk, message)

    (out_dir / f"{name}.pk.bin").write_bytes(pk)
    (out_dir / f"{name}.msg.bin").write_bytes(message)
    (out_dir / f"{name}.sig.bin").write_bytes(sig)

    print(f"Python signed {len(message)}-byte message with {name}")
    print(f"  pk:  {len(pk)} bytes")
    print(f"  sig: {len(sig)} bytes")

    if not ml_dsa.verify(pk, message, sig):
        print(f"FAIL: {name}: Python self-verify failed")
        sys.exit(1)

print(f"Python self-verify: OK ({out_dir}/)")
