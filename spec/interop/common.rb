# frozen_string_literal: true

# Shared by the interop scripts: the parameter sets every script loops
# over, and a helper to fail loudly.

INTEROP_PARAMETER_SETS = {
  "ML-DSA-44" => :ml_dsa_44,
  "ML-DSA-65" => :ml_dsa_65,
  "ML-DSA-87" => :ml_dsa_87
}.freeze

def interop_fail(message)
  warn "FAIL: #{message}"
  exit 1
end
