# frozen_string_literal: true

require_relative "pq/version"
require_relative "pq/errors"
require_relative "pq/liboqs"
require_relative "pq/ml_dsa"
require_relative "pq/pkcs8"
require_relative "pq/key"
require_relative "pq/algorithms/ml_dsa"
require_relative "pq/jwk"
require_relative "pq/jwk_akp"
require_relative "pq/jwk_set"
require_relative "pq/jwks_loader"
require_relative "pq/hybrid_key"
require_relative "pq/algorithms/hybrid_eddsa"

module JWT
  # Post-quantum signature support for the ruby-jwt ecosystem.
  #
  # Provides ML-DSA (FIPS 204) signatures as JWT algorithms `ML-DSA-44`,
  # `ML-DSA-65`, and `ML-DSA-87`, plus optional hybrid modes `EdDSA+ML-DSA-*`
  # that concatenate an Ed25519 signature with an ML-DSA signature.
  #
  # @example Encode a JWT with ML-DSA-65
  #   key = JWT::PQ::Key.generate(:ml_dsa_65)
  #   token = JWT.encode({ sub: "user-1" }, key, "ML-DSA-65")
  #
  # @example Decode and verify
  #   decoded, _header = JWT.decode(token, key, true, algorithms: ["ML-DSA-65"])
  #
  # @see https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf FIPS 204 (ML-DSA)
  # @see https://datatracker.ietf.org/doc/rfc9964/ RFC 9964 (ML-DSA for JOSE and COSE)
  module PQ
    # Whether the `ed25519` (or `jwt-eddsa`) gem is available for hybrid mode.
    #
    # Hybrid `EdDSA+ML-DSA-*` algorithms require the `ed25519` gem at runtime.
    # This method probes for it without raising, so callers can decide whether
    # to offer hybrid options.
    #
    # @return [Boolean] true when `ed25519` can be required, false otherwise.
    def self.hybrid_available?
      require "ed25519"
      true
    rescue LoadError
      false
    end

    # Whether the loaded liboqs can derive ML-DSA keys from a 32-byte seed.
    #
    # Seeded key generation needs an internal liboqs function, which jwt-pq
    # uses only with a liboqs version it has checked (the one it bundles)
    # and only after a known-answer self-test passes when the library
    # loads. A system or `OQS_LIB` library of that version that exports the
    # function works too, and the bundled one does unless its self-test
    # fails. Without it, {Key.from_seed} raises, and so does importing a
    # private JWK or PEM that holds only a seed; {Key.generate} still works,
    # making keys without a seed.
    #
    # @param algorithm [Symbol, String, nil] a parameter set such as
    #   `:ml_dsa_65`, or nil for all three.
    # @return [Boolean]
    def self.seed_keygen_available?(algorithm = nil)
      names = algorithm ? [Key.send(:resolve_algorithm, algorithm)] : MlDsa::ALGORITHMS.keys
      names.all? { |name| MlDsa.new(name).seed_keypair_available? }
    end

    # Drop the cache of liboqs signature handles held by this process.
    #
    # Call from a post-fork hook in clustered Rack/Rails servers so
    # that child workers allocate fresh FFI handles instead of reusing
    # pointers inherited from the parent via copy-on-write. The first
    # sign/verify call in the child will lazily rebuild the handle.
    #
    # @example Puma (config/puma.rb)
    #   on_worker_boot { JWT::PQ.reset_handles! }
    #
    # @example Unicorn
    #   after_fork { |_server, _worker| JWT::PQ.reset_handles! }
    #
    # @return [void]
    def self.reset_handles!
      MlDsa.reset_handles!
    end
  end
end
