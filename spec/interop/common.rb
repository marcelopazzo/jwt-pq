# frozen_string_literal: true

# Shared by the interop scripts: the parameter sets and composite
# algorithms they loop over, and a helper to fail loudly.

INTEROP_PARAMETER_SETS = {
  "ML-DSA-44" => :ml_dsa_44,
  "ML-DSA-65" => :ml_dsa_65,
  "ML-DSA-87" => :ml_dsa_87
}.freeze

# The composite algorithms of draft-ietf-jose-pq-composite-sigs-07.
INTEROP_COMPOSITE_ALGORITHMS = %w[
  ML-DSA-44-ES256 ML-DSA-65-ES256 ML-DSA-65-ES384 ML-DSA-87-ES384 ML-DSA-44-Ed25519
].freeze

def interop_fail(message)
  warn "FAIL: #{message}"
  exit 1
end
