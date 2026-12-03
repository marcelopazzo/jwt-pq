"""Shared by the interop scripts: the parameter sets every script loops over."""

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

# name -> (implementation, public key size in bytes)
PARAMETER_SETS = {
    "ML-DSA-44": (ML_DSA_44, 1312),
    "ML-DSA-65": (ML_DSA_65, 1952),
    "ML-DSA-87": (ML_DSA_87, 2592),
}
