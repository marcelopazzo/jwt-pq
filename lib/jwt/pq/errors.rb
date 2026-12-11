# frozen_string_literal: true

module JWT
  module PQ
    # Base class for all jwt-pq errors.
    class Error < StandardError; end

    # Raised when the ML-DSA backend cannot be used: liboqs by default,
    # OpenSSL with `JWT_PQ_BACKEND=openssl`. Also raised when Ruby's
    # OpenSSL lacks Ed25519, for the composite `ML-DSA-44-Ed25519`.
    class BackendError < Error; end

    # Raised when liboqs reports a failure or is missing at load time.
    class LiboqsError < BackendError; end

    # Raised when a requested algorithm name is not supported.
    class UnsupportedAlgorithmError < Error; end

    # Raised for malformed keys, wrong key types, or invalid key material.
    class KeyError < Error; end

    # Raised when the parts of an imported private key do not belong
    # together: a seed, expanded private key and public key that do not
    # derive from one another.
    class KeyMismatchError < KeyError; end

    # Raised when an optional runtime dependency (e.g. `ed25519` for hybrid
    # mode) is needed but not installed.
    class MissingDependencyError < Error; end

    # Raised when a signing operation fails inside liboqs.
    class SignatureError < Error; end

    # Raised when a remote JWKS fetch fails — network error, timeout,
    # non-2xx response, oversized body, or blocked URL (non-HTTPS, redirect).
    # Parsing failures on the fetched body still surface as {KeyError}.
    class JWKSFetchError < Error; end
  end
end
