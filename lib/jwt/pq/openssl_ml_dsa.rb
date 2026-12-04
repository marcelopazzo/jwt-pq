# frozen_string_literal: true

require "openssl"

module JWT
  module PQ
    # @api private
    #
    # ML-DSA through the OpenSSL 3.5+ built into Ruby's `openssl`
    # extension. Same interface as {MlDsa} (the liboqs backend), selected
    # by {Backend}.
    #
    # What the `openssl` gem offers, and what it lacks (see issue #14):
    #
    # - `OpenSSL::PKey.generate_key`, `new_raw_public_key`,
    #   `new_raw_private_key` (the expanded FIPS 204 key), `raw_*_key`,
    #   `sign(nil, data)` / `verify(nil, sig, data)` (pure ML-DSA, empty
    #   context, hedged).
    # - No `EVP_PKEY_fromdata`, so a seed can only get in through a
    #   seed-only PKCS#8 document read with `OpenSSL::PKey.read`, and
    #   there is no seed getter. jwt-pq keeps the seed itself (as it does
    #   on liboqs), so neither gap matters.
    # - `PKey#oid` raises for ML-DSA, so the algorithm is tracked here.
    class OpenSSLMlDsa
      # Probing support by trying it, not by version: LibreSSL, and
      # OpenSSL builds without the default provider, report misleading
      # versions.
      def self.supported?
        return @supported if defined?(@supported)

        @supported = OpenSSL::PKey.respond_to?(:new_raw_private_key) &&
                     OpenSSL::PKey.respond_to?(:generate_key) &&
                     !OpenSSL::PKey.generate_key("ML-DSA-44").nil?
      rescue OpenSSL::PKey::PKeyError, NotImplementedError, ArgumentError
        @supported = false
      end

      def self.library_version
        OpenSSL::OPENSSL_LIBRARY_VERSION
      end

      def self.backend_name
        :openssl
      end

      # Nothing is cached per process on this backend.
      def self.reset_handles!; end

      attr_reader :algorithm

      def initialize(algorithm)
        algorithm = algorithm.to_s
        unless MlDsa::ALGORITHMS.key?(algorithm)
          raise UnsupportedAlgorithmError,
                "Unsupported algorithm: #{algorithm}. Supported: #{MlDsa::ALGORITHMS.keys.join(", ")}"
        end

        @algorithm = algorithm
        @sizes = MlDsa::ALGORITHMS[algorithm]
      end

      # Returns [public_key_bytes, secret_key_bytes]
      def keypair
        pkey = OpenSSL::PKey.generate_key(@algorithm)
        [pkey.raw_public_key, pkey.raw_private_key]
      rescue OpenSSL::PKey::PKeyError => e
        raise BackendError, "Keypair generation failed for #{@algorithm}: #{e.message}"
      end

      # OpenSSL always implements ML-DSA.KeyGen_internal.
      def seed_keypair_available?
        true
      end

      # Derive the keypair for a 32-byte seed, through a seed-only
      # RFC 9881 PKCS#8 document (the only route the binding has).
      # Returns [public_key_bytes, secret_key_bytes]
      def keypair_from_seed(seed)
        validate_seed!(seed)
        der = PKCS8.build(@algorithm, seed: seed)
        pkey = OpenSSL::PKey.read(der)
        [pkey.raw_public_key, pkey.raw_private_key]
      rescue OpenSSL::PKey::PKeyError => e
        raise BackendError, "Key derivation from seed failed for #{@algorithm}: #{e.message}"
      ensure
        PKCS8.wipe(der)
      end

      def sign(message, secret_key)
        load_key(nil, secret_key).sign(message)
      end

      def verify(message, signature, public_key)
        load_key(public_key, nil).verify(message, signature)
      end

      # Build the per-key handle {Key} keeps for its lifetime.
      def load_key(public_key, private_key)
        KeyHandle.new(@algorithm, public_key, private_key)
      end

      def public_key_size
        @sizes[:public_key]
      end

      def secret_key_size
        @sizes[:secret_key]
      end

      def signature_size
        @sizes[:signature]
      end

      private

      def validate_seed!(seed)
        return if seed.is_a?(String) && seed.bytesize == MlDsa::SEED_SIZE

        got = seed.is_a?(String) ? "#{seed.bytesize} bytes" : seed.class
        raise KeyError, "Invalid seed for #{@algorithm}: expected #{MlDsa::SEED_SIZE} bytes, got #{got}"
      end

      # One key's OpenSSL::PKey objects. Verification uses a key built
      # from the public key alone, so it never depends on the private part.
      #
      # The secret lives inside OpenSSL; Ruby cannot zero it, so
      # {#clear_private!} drops the reference and OpenSSL wipes it when
      # the EVP_PKEY is freed (at GC).
      class KeyHandle
        def initialize(algorithm, public_key, private_key)
          @algorithm = algorithm
          @public = OpenSSL::PKey.new_raw_public_key(algorithm, public_key) if public_key
          @private = OpenSSL::PKey.new_raw_private_key(algorithm, private_key) if private_key
        rescue OpenSSL::PKey::PKeyError => e
          raise KeyError, "Invalid #{algorithm} key: #{e.message}"
        end

        def private?
          !@private.nil?
        end

        def sign(message)
          raise KeyError, "Private key not available — cannot sign" unless @private

          @private.sign(nil, message)
        rescue OpenSSL::PKey::PKeyError => e
          raise SignatureError, "Signing failed for #{@algorithm}: #{e.message}"
        end

        def verify(message, signature)
          @public.verify(nil, signature, message)
        rescue OpenSSL::PKey::PKeyError
          false
        end

        def clear_private!
          @private = nil
        end
      end
    end
  end
end
