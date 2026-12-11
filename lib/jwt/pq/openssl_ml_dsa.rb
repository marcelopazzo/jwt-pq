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
    #
    # Two things must be new enough: the OpenSSL library (3.5 or later,
    # for ML-DSA) and Ruby's `openssl` gem (4.0 or later: the 3.3 gem that
    # ships with Ruby 3.4 generates ML-DSA keys but cannot import raw
    # ones, and older gems lack the raw key methods).
    class OpenSSLMlDsa
      # The `openssl` gem release that imports raw ML-DSA keys.
      MIN_GEM_VERSION = "4.0"

      # Whether this process can use the backend.
      def self.supported?
        unsupported_reason.nil?
      end

      # Why the backend cannot be used, or nil when it can. Found by
      # trying a whole round trip (generate, export and import raw keys,
      # sign, verify), not by version numbers: LibreSSL, and OpenSSL builds
      # without the default provider, report misleading versions.
      #
      # @return [String, nil]
      def self.unsupported_reason
        return @unsupported_reason if defined?(@unsupported_reason)

        @unsupported_reason = probe
      end

      def self.probe
        pkey = generate_probe_key
        return pkey if pkey.is_a?(String)

        round_trip(pkey)
      end
      private_class_method :probe

      def self.generate_probe_key
        return old_gem_reason("has no raw key support") unless OpenSSL::PKey.respond_to?(:generate_key) && OpenSSL::PKey.respond_to?(:new_raw_private_key)

        OpenSSL::PKey.generate_key("ML-DSA-44")
      rescue OpenSSL::PKey::PKeyError, NotImplementedError, ArgumentError
        "the OpenSSL library Ruby is linked against (#{library_version}) has no ML-DSA; OpenSSL 3.5 or later is needed"
      end
      private_class_method :generate_probe_key

      def self.round_trip(pkey)
        return old_gem_reason("cannot export raw keys") unless pkey.respond_to?(:raw_public_key)

        public_key = OpenSSL::PKey.new_raw_public_key("ML-DSA-44", pkey.raw_public_key)
        private_key = OpenSSL::PKey.new_raw_private_key("ML-DSA-44", pkey.raw_private_key)
        return nil if public_key.verify(nil, private_key.sign(nil, "jwt-pq"), "jwt-pq")

        "OpenSSL #{library_version} signed an ML-DSA probe that did not verify"
      rescue OpenSSL::PKey::PKeyError, NotImplementedError, ArgumentError
        old_gem_reason("cannot import raw ML-DSA keys")
      end
      private_class_method :round_trip

      def self.old_gem_reason(problem)
        "Ruby's openssl gem #{OpenSSL::VERSION} #{problem} (the OpenSSL library is #{library_version}); " \
          "add gem \"openssl\", \">= #{MIN_GEM_VERSION}\" to your Gemfile"
      end
      private_class_method :old_gem_reason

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

      # Whether this OpenSSL derives keys from a seed: it reads seed-only
      # PKCS#8, the only route the binding has. A configuration can refuse
      # that format (the `ml-dsa.input_formats` provider option), in which
      # case Key.generate falls back to OpenSSL's own key generation.
      def seed_keypair_available?
        self.class.seed_import?
      end

      # Why keys cannot be derived from a seed here, for error messages.
      def seed_keygen_unavailable_reason
        "this OpenSSL cannot derive keys from a seed: it refuses seed-only PKCS#8 " \
          "(see its ml-dsa.input_formats provider option)"
      end

      # Whether OpenSSL reads a seed-only ML-DSA PKCS#8 document, checked
      # once per process.
      def self.seed_import?
        return @seed_import if defined?(@seed_import)

        seed = "\0".b * MlDsa::SEED_SIZE
        der = PKCS8.build("ML-DSA-44", seed: seed)
        @seed_import = OpenSSL::PKey.read(der).respond_to?(:raw_private_key)
      rescue OpenSSL::PKey::PKeyError, ArgumentError
        @seed_import = false
      end

      # Derive the keypair for a 32-byte seed, through a seed-only
      # RFC 9881 PKCS#8 document (the only route the binding has).
      # Returns [public_key_bytes, secret_key_bytes]
      def keypair_from_seed(seed)
        validate_seed!(seed)
        raise BackendError, "Cannot derive #{@algorithm} keys: #{seed_keygen_unavailable_reason}" unless self.class.seed_import?

        binary_seed = seed.b
        der = PKCS8.build(@algorithm, seed: binary_seed)
        pkey = OpenSSL::PKey.read(der)
        [pkey.raw_public_key, pkey.raw_private_key]
      rescue OpenSSL::PKey::PKeyError => e
        raise BackendError, "Key derivation from seed failed for #{@algorithm}: #{e.message}"
      ensure
        PKCS8.wipe(binary_seed)
        PKCS8.wipe(der)
      end

      # Whether the expanded `private_key` belongs to `public_key`.
      # OpenSSL checks the expanded key's internal consistency when it
      # imports it, and derives the public key from it, so this is a full
      # comparison without signing.
      #
      # @return [Boolean]
      def check_expanded_key(public_key, private_key)
        derived = OpenSSL::PKey.new_raw_private_key(@algorithm, private_key).raw_public_key
        derived.bytesize == public_key.bytesize && OpenSSL.fixed_length_secure_compare(derived, public_key)
      rescue OpenSSL::PKey::PKeyError
        false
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

        # `context` is the FIPS 204 context string, or nil for the empty
        # one; OpenSSL takes it as the `context-string` signature parameter.
        def sign(message, context = nil)
          raise KeyError, "Private key not available — cannot sign" unless @private

          context_given?(context) ? @private.sign(nil, message, context_options(context)) : @private.sign(nil, message)
        rescue OpenSSL::PKey::PKeyError => e
          raise SignatureError, "Signing failed for #{@algorithm}: #{e.message}"
        end

        def verify(message, signature, context = nil)
          if context_given?(context)
            @public.verify(nil, signature, message, context_options(context))
          else
            @public.verify(nil, signature, message)
          end
        rescue OpenSSL::PKey::PKeyError
          false
        end

        def clear_private!
          @private = nil
        end

        private

        # An empty context is plain ML-DSA (FIPS 204 Algorithm 2).
        def context_given?(context)
          !context.nil? && !context.empty?
        end

        def context_options(context)
          raise ArgumentError, "ML-DSA context string longer than 255 bytes" if context.bytesize > 255

          { "context-string" => context }
        end
      end
    end
  end
end
