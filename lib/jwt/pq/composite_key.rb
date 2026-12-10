# frozen_string_literal: true

require "openssl"

module JWT
  module PQ
    # A Composite ML-DSA key for the PQ/T hybrid algorithms of
    # draft-ietf-jose-pq-composite-sigs: an ML-DSA key and a traditional
    # (ECDSA or Ed25519) key, used together.
    #
    # | `alg`               | ML-DSA    | Traditional        |
    # |---------------------|-----------|--------------------|
    # | `ML-DSA-44-ES256`   | ML-DSA-44 | ECDSA P-256        |
    # | `ML-DSA-65-ES256`   | ML-DSA-65 | ECDSA P-256        |
    # | `ML-DSA-65-ES384`   | ML-DSA-65 | ECDSA P-384        |
    # | `ML-DSA-87-ES384`   | ML-DSA-87 | ECDSA P-384        |
    # | `ML-DSA-44-Ed25519` | ML-DSA-44 | Ed25519            |
    #
    # A signature verifies only if both component signatures do. Each
    # component signs a message representative bound to the algorithm
    # (RFC 10073), and the ML-DSA component uses the algorithm's label as
    # its context string, so a component signature taken out of a
    # composite does not verify as a plain `ML-DSA-*` signature.
    #
    # **Experimental.** The draft is not yet an RFC and its `alg` names
    # are not registered with IANA. jwt-pq follows its revisions (see
    # SPEC.md); a revision that changes the wire format ships as a
    # breaking change.
    #
    # The traditional component (ECDSA or Ed25519) uses Ruby's `openssl`
    # on both ML-DSA backends, so composite keys need no extra gem.
    #
    # The two component keys are generated together and are never
    # exposed: the draft forbids using them anywhere else, on their own
    # or in another composite.
    #
    # @example Sign and verify
    #   key = JWT::PQ::CompositeKey.generate("ML-DSA-65-ES256")
    #   token = JWT.encode({ sub: "u-1" }, key, key.algorithm)
    #   JWT.decode(token, key, true, algorithms: ["ML-DSA-65-ES256"])
    #
    # @example Publish the public key as a JWK
    #   JWT::PQ::JWK.new(key).export
    #   # => { kty: "AKP", alg: "ML-DSA-65-ES256", pub: "...", kid: "..." }
    #
    # @see https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
    # @see https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/ Composite ML-DSA (RFC 10073)
    class CompositeKey # rubocop:disable Metrics/ClassLength
      # The composite `alg` names.
      ALGORITHMS = Composite::ALGORITHMS.keys.freeze

      # @return [String] the composite `alg`, e.g. `"ML-DSA-65-ES256"`.
      attr_reader :algorithm

      # The serialized composite public key (RFC 10073
      # `SerializePublicKey`): the ML-DSA public key followed by the
      # traditional one. This is the JWK `pub`.
      #
      # @return [String] frozen, binary encoding.
      attr_reader :public_key

      # Generate a new composite key. Both component keys are new.
      #
      # @param algorithm [String, Symbol] a composite `alg` such as
      #   `"ML-DSA-65-ES256"` (or `:ml_dsa_65_es256`).
      # @return [CompositeKey] a full key pair.
      # @raise [UnsupportedAlgorithmError] if `algorithm` is not one of {ALGORITHMS}.
      # @raise [BackendError] if the ML-DSA backend cannot be used, or, for
      #   `ML-DSA-44-Ed25519`, if Ruby's OpenSSL has no Ed25519.
      def self.generate(algorithm)
        spec = resolve(algorithm)
        traditional = Composite.traditional_class(spec).generate(spec.traditional)
        new(spec, Key.generate(spec.ml_dsa), traditional)
      end

      # Build a verification-only key from a serialized composite public key.
      #
      # @param algorithm [String, Symbol] the composite `alg`.
      # @param public_key [String] the serialized public key (the JWK `pub`, decoded).
      # @return [CompositeKey] a verification-only key.
      # @raise [KeyError] if the bytes are not a valid public key for `algorithm`.
      def self.from_public_key(algorithm, public_key)
        spec = resolve(algorithm)
        raise KeyError, "Expected the public key as a String, got #{public_key.class}" unless public_key.is_a?(String)

        ml_size = MlDsa::ALGORITHMS.fetch(spec.ml_dsa)[:public_key]
        expected = ml_size + Composite.traditional_class(spec).public_key_size(spec.traditional)
        raise KeyError, "Invalid public key size for #{spec.name}: expected #{expected}, got #{public_key.bytesize}" unless public_key.bytesize == expected

        bytes = public_key.b
        ml_dsa = Key.from_public_key(spec.ml_dsa, bytes.byteslice(0, ml_size))
        traditional = Composite.traditional_class(spec).from_public_key(spec.traditional, bytes.byteslice(ml_size..))
        new(spec, ml_dsa, traditional)
      end

      # Build a key from a serialized composite private key (RFC 10073
      # `SerializePrivateKey`: the 32-byte ML-DSA seed followed by the
      # traditional private key), as in the JWK `priv`.
      #
      # @param algorithm [String, Symbol] the composite `alg`.
      # @param private_key [String] the serialized private key. Not kept:
      #   the caller still owns and wipes it.
      # @param public_key [String, nil] the serialized public key; when
      #   given, it must be the one the private key derives.
      # @return [CompositeKey] a full key pair.
      # @raise [KeyError] if the bytes are not a valid private key for `algorithm`.
      # @raise [KeyMismatchError] if `public_key` does not belong to it.
      # @raise [BackendError] if the backend cannot derive ML-DSA keys from a
      #   seed (see {JWT::PQ.seed_keygen_available?}).
      def self.from_private_key(algorithm, private_key, public_key: nil)
        spec = resolve(algorithm)
        check_private_key_size!(spec, private_key)

        bytes = private_key.b
        seed = bytes.byteslice(0, MlDsa::SEED_SIZE)
        trad_bytes = bytes.byteslice(MlDsa::SEED_SIZE..)
        traditional = Composite.traditional_class(spec).from_private_key(spec.traditional, trad_bytes)
        key = new(spec, Key.from_seed(spec.ml_dsa, seed), traditional)
        key.send(:check_public_key!, public_key) if public_key
        key
      ensure
        Composite.wipe(bytes)
        Composite.wipe(seed)
        Composite.wipe(trad_bytes)
      end

      # @api private
      def self.check_private_key_size!(spec, private_key)
        raise KeyError, "Expected the private key as a String, got #{private_key.class}" unless private_key.is_a?(String)

        expected = MlDsa::SEED_SIZE + Composite.traditional_class(spec).private_key_size(spec.traditional)
        return if private_key.bytesize == expected

        raise KeyError, "Invalid private key size for #{spec.name}: expected #{expected}, got #{private_key.bytesize}"
      end

      # @api private
      def self.resolve(algorithm)
        raise UnsupportedAlgorithmError, "Expected the algorithm as a Symbol or String, got #{algorithm.class}" unless algorithm.is_a?(Symbol) || algorithm.is_a?(String)

        name = algorithm.is_a?(Symbol) ? symbol_name(algorithm) : algorithm
        Composite.fetch(name)
      end

      # `:ml_dsa_65_es256` => "ML-DSA-65-ES256"; the Ed25519 one keeps its case.
      def self.symbol_name(symbol)
        ALGORITHMS.find { |name| name.downcase.tr("-", "_") == symbol.to_s.downcase } || symbol.to_s
      end

      private_class_method :new, :resolve, :symbol_name, :check_private_key_size!

      def initialize(spec, ml_dsa_key, traditional)
        @spec = spec
        @algorithm = spec.name
        @ml_dsa_key = ml_dsa_key
        @traditional = traditional
        @public_key = (ml_dsa_key.public_key + traditional.public_key).b.freeze
        @op_mutex = Mutex.new
      end

      # @return [String] the ML-DSA parameter set of the first component,
      #   e.g. `"ML-DSA-65"`.
      def ml_dsa_algorithm
        @spec.ml_dsa
      end

      # @return [Boolean] true when the key can sign.
      def private?
        @ml_dsa_key.private? && @traditional.private?
      end

      # Composite ML-DSA `Sign` (RFC 10073) with an empty context.
      #
      # Thread-safe: serialized on the key's mutex, which {#destroy!} also takes.
      #
      # @param data [String] the JWS signing input.
      # @return [String] the ML-DSA signature followed by the traditional one.
      # @raise [KeyError] if the key has no private component.
      # @raise [SignatureError] if a component fails to sign.
      def sign(data)
        @op_mutex.synchronize do
          raise KeyError, "Private key not available — cannot sign" unless private?

          message = Composite.message_representative(@spec, data)
          @ml_dsa_key.sign_with_context(message, @spec.label) + @traditional.sign(message)
        end
      end

      # Composite ML-DSA `Verify` (RFC 10073) with an empty context. Both
      # components are always checked.
      #
      # @param data [String] the JWS signing input.
      # @param signature [String] the composite signature.
      # @return [Boolean] true only if both component signatures are valid.
      def verify(data, signature)
        ml_size = MlDsa::ALGORITHMS.fetch(@spec.ml_dsa)[:signature]
        return false unless signature.is_a?(String) && signature.bytesize > ml_size

        bytes = signature.b
        message = Composite.message_representative(@spec, data)
        @op_mutex.synchronize do
          ml_valid = @ml_dsa_key.verify_with_context(message, bytes.byteslice(0, ml_size), @spec.label)
          trad_valid = @traditional.verify(message, bytes.byteslice(ml_size..))
          # Bitwise: both results are computed; no branch on which failed.
          ml_valid & trad_valid
        end
      end

      # The serialized composite private key (RFC 10073
      # `SerializePrivateKey`), as the JWK `priv`.
      #
      # @api private
      # @return [String] a new copy, which the caller must wipe.
      # @raise [KeyError] if the key has no private component, or its
      #   ML-DSA key has no seed.
      def private_key_bytes
        @op_mutex.synchronize do
          raise KeyError, "Private key not available" unless private?

          seed = @ml_dsa_key.seed
          raise KeyError, "This #{@algorithm} key's ML-DSA component has no seed, so its private key cannot be serialized" unless seed

          trad = @traditional.private_key
          (String.new(capacity: seed.bytesize + trad.bytesize) << seed << trad).force_encoding(Encoding::BINARY)
        ensure
          Composite.wipe(seed)
          Composite.wipe(trad)
        end
      end

      # Zero and discard the private key material of both components.
      # Idempotent.
      #
      # @return [true]
      def destroy!
        @op_mutex.synchronize do
          @ml_dsa_key.destroy!
          @traditional.destroy!
        end
        true
      end

      # RFC 7638 thumbprint over `alg`, `kty` and `pub` (RFC 9964 §6),
      # the default `kid`. Memoized.
      #
      # @return [String]
      def jwk_thumbprint
        @jwk_thumbprint ||= JWK.compute_thumbprint(@algorithm, @public_key).freeze
      end

      # RFC 9278 URI form of {#jwk_thumbprint}.
      #
      # @return [String]
      def jwk_thumbprint_uri
        "#{JWK::THUMBPRINT_URI_PREFIX}#{jwk_thumbprint}"
      end

      # @return [String] never contains key material.
      def inspect
        "#<#{self.class} algorithm=#{@algorithm} private=#{private?}>"
      end
      alias to_s inspect

      private

      # Destroys the key and raises unless `expected` is its public key.
      def check_public_key!(expected)
        return if expected.is_a?(String) && expected.bytesize == @public_key.bytesize &&
                  OpenSSL.fixed_length_secure_compare(expected.b, @public_key)

        destroy!
        raise KeyMismatchError, "The public key does not match the key derived from the private key"
      end

      # Composite keys cannot be copied: a copy would share the component
      # keys, and destroying either would wipe the other.
      def initialize_copy(_source)
        raise TypeError, "#{self.class} cannot be copied with dup or clone; build a new key instead"
      end
    end
  end
end
