# frozen_string_literal: true

require "base64"
require "json"
require "openssl"

module JWT
  module PQ
    # JWK (JSON Web Key) import/export for ML-DSA and composite ML-DSA keys.
    #
    # Follows RFC 9964 for the `AKP` ("Algorithm Key Pair") key type:
    #
    # - `kty`: `"AKP"`
    # - `alg`: `"ML-DSA-44"`, `"ML-DSA-65"`, or `"ML-DSA-87"`
    # - `pub`: base64url-encoded public key
    # - `priv`: base64url-encoded 32-byte seed (optional; RFC 9964 §4)
    # - `kid`: RFC 7638 thumbprint over the required members
    #
    # The composite algorithms of draft-ietf-jose-pq-composite-sigs
    # ({CompositeKey}) use the same key type: `alg` is the composite name,
    # `pub` the serialized composite public key, and `priv` the ML-DSA
    # seed followed by the traditional private key.
    #
    # Key members must be base64url as RFC 7515 §2 defines it: the
    # URL-safe alphabet with no `=` padding. Anything else is rejected.
    #
    # @example Export and re-import
    #   jwk = JWT::PQ::JWK.new(key).export
    #   restored = JWT::PQ::JWK.import(jwk)
    #
    # @see https://datatracker.ietf.org/doc/rfc9964/ RFC 9964 (ML-DSA for JOSE and COSE)
    # @see https://www.rfc-editor.org/rfc/rfc7638 RFC 7638 (JWK Thumbprint)
    class JWK # rubocop:disable Metrics/ClassLength
      # Algorithm names accepted in the `alg` field.
      ALGORITHMS = (MlDsa::ALGORITHMS.keys + Composite::ALGORITHMS.keys).freeze

      # Value of the `kty` field for all ML-DSA JWKs.
      KTY = "AKP"

      # base64url per RFC 7515 §2: URL-safe alphabet, no padding.
      BASE64URL = /\A[A-Za-z0-9_-]*\z/

      # Prefix of an RFC 9278 JWK Thumbprint URI for a SHA-256 thumbprint.
      THUMBPRINT_URI_PREFIX = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"

      # @return [JWT::PQ::Key, JWT::PQ::CompositeKey] the wrapped key.
      attr_reader :key

      # Wrap a key for JWK operations.
      #
      # @param key [JWT::PQ::Key, JWT::PQ::CompositeKey] the key to export or thumbprint.
      # @raise [KeyError] if `key` is neither.
      def initialize(key)
        raise KeyError, "Expected a JWT::PQ::Key or JWT::PQ::CompositeKey, got #{key.class}" unless key.is_a?(JWT::PQ::Key) || key.is_a?(JWT::PQ::CompositeKey)

        @key = key
      end

      # Export the key as a JWK hash.
      #
      # By default, only the public material is included. Pass
      # `include_private: true` to emit the `priv` field as well (and only
      # when the wrapped key actually has a private component).
      #
      # `priv` is the key's 32-byte seed, as RFC 9964 §4 requires. A key
      # built from an expanded private key (for example from a PEM, or a
      # private JWK written by jwt-pq before 0.8.0) has no seed and cannot
      # be written as an RFC 9964 private JWK: exporting it with
      # `include_private: true` raises. Generate a new key, or keep that
      # key in PEM form.
      #
      # For a {CompositeKey}, `priv` is the serialized composite private
      # key (the ML-DSA seed followed by the traditional private key).
      #
      # @param include_private [Boolean] include the `priv` field. Default: false.
      # @return [Hash{Symbol=>String}] a JWK with `:kty`, `:alg`, `:pub`,
      #   `:kid`, and optionally `:priv`.
      # @raise [KeyError] if `include_private` is true and the key has a
      #   private component but no seed.
      def export(include_private: false)
        jwk = {
          kty: KTY,
          alg: @key.algorithm,
          pub: base64url_encode(@key.public_key),
          kid: thumbprint
        }

        jwk[:priv] = private_member if include_private && @key.private?

        jwk
      end

      # Import a Key from a JWK hash.
      #
      # Accepts string or symbol keys. Validates `kty`, `alg`, and the
      # presence/base64url-ness of `pub` (and `priv` if present).
      #
      # A `priv` of 32 bytes is the RFC 9964 seed: the key pair is
      # derived from it, and `pub` must match the derived public key.
      # For one transition release, a `priv` holding the expanded private
      # key (the form jwt-pq wrote before 0.8.0) is still accepted, with a
      # deprecation warning; the resulting key has no {Key#seed}.
      #
      # @param jwk_hash [Hash] a JWK object.
      # A composite `alg` gives a {CompositeKey}; its `priv` must hold the
      # ML-DSA seed and the traditional private key, and `pub` must match.
      #
      # @return [JWT::PQ::Key, JWT::PQ::CompositeKey] a key reconstructed
      #   from the JWK — with a private component iff the JWK carried a
      #   `priv` field.
      # @raise [MissingDependencyError] for an `ML-DSA-44-Ed25519` JWK
      #   without the `ed25519` gem.
      # @raise [KeyError] on missing/wrong `kty`, missing/unsupported `alg`,
      #   missing `pub`, wrong field types, invalid base64url in
      #   `pub`/`priv`, a `priv` of the wrong size, or a `pub` that does not
      #   match the key derived from `priv`.
      #   A seed `priv` also raises KeyError when the loaded liboqs cannot
      #   derive keys from a seed (see {Key.from_seed}).
      def self.import(jwk_hash)
        raise KeyError, "Expected a Hash for JWK, got #{jwk_hash.class}" unless jwk_hash.is_a?(Hash)

        jwk = normalize_keys(jwk_hash)

        validate_kty!(jwk)
        alg = validate_alg!(jwk)
        raise KeyError, "Missing 'pub' in JWK" unless jwk.key?("pub")
        raise KeyError, "'pub' must be a String, got #{jwk["pub"].class}" unless jwk["pub"].is_a?(String)

        pub_bytes = decode_field(jwk, "pub")
        return composite_from_jwk(jwk, alg, pub_bytes) if Composite::ALGORITHMS.key?(alg)
        return Key.new(algorithm: alg, public_key: pub_bytes) unless jwk.key?("priv")

        key_from_private(alg, pub_bytes, decode_private(jwk))
      end

      # Whether a JWK hash looks like something this gem can import:
      # a JSON object with `kty == "AKP"` and a supported ML-DSA or
      # composite `alg`. `ML-DSA-44-Ed25519` counts only where the
      # optional `ed25519` gem is installed: without it, such a member of
      # a mixed JWKS is left out like any other key this process cannot
      # use, and importing it directly raises {MissingDependencyError}.
      #
      # Used by {JWT::PQ::JWKSet.import} to tolerate mixed JWKSes during
      # incremental PQ rollouts — a `/.well-known/jwks.json` carrying a
      # blend of RSA/EdDSA and ML-DSA members will not raise on the
      # classical entries. It does **not** validate the remaining fields
      # (`pub`, `priv`, base64url-ness, key sizes); a recognized-but-
      # malformed member still raises from {.import}, since that signals
      # a real bug in the emitter rather than an interop boundary.
      #
      # @api private
      # @param jwk_hash [Object] candidate JWK.
      # @return [Boolean] true iff the member is in this gem's scope.
      def self.recognized?(jwk_hash)
        return false unless jwk_hash.is_a?(Hash)

        jwk = normalize_keys(jwk_hash)
        alg = jwk["alg"]
        jwk["kty"] == KTY && ALGORITHMS.include?(alg) && (!Composite::ALGORITHMS.key?(alg) || Composite.usable?(alg))
      end

      # Compute the JWK Thumbprint (RFC 7638) used as `kid`.
      #
      # Delegates to {JWT::PQ::Key#jwk_thumbprint}, which memoizes the
      # result on the key — repeated calls on the same key avoid
      # recomputing the canonical JSON + SHA-256 digest.
      #
      # @return [String] base64url-encoded SHA-256 thumbprint.
      def thumbprint
        @key.jwk_thumbprint
      end

      # The RFC 9278 JWK Thumbprint URI: the URI form of {#thumbprint}.
      #
      # @return [String] `urn:ietf:params:oauth:jwk-thumbprint:sha-256:`
      #   followed by the thumbprint.
      # @see JWT::PQ::Key#jwk_thumbprint_uri
      def thumbprint_uri
        @key.jwk_thumbprint_uri
      end

      # Compute an RFC 7638 thumbprint from algorithm + public key bytes
      # without allocating a {JWK} or {JWT::PQ::Key} wrapper.
      #
      # @api private
      # @param algorithm [String] canonical algorithm name.
      # @param public_key [String] raw public key bytes.
      # @return [String] base64url-encoded SHA-256 thumbprint.
      def self.compute_thumbprint(algorithm, public_key)
        # RFC 7638 §3.2: canonical JSON over the required members in
        # lexicographic order (alg, kty, pub), no whitespace. Using
        # `JSON.generate` over an ordered Hash instead of string
        # interpolation so a future algorithm or key-byte change that
        # introduces a character needing JSON escape does not silently
        # produce a divergent thumbprint.
        pub_b64 = ::Base64.urlsafe_encode64(public_key, padding: false)
        canonical = JSON.generate({ alg: algorithm, kty: KTY, pub: pub_b64 })
        digest = OpenSSL::Digest::SHA256.digest(canonical)
        ::Base64.urlsafe_encode64(digest, padding: false)
      end

      # @api private
      def self.validate_kty!(jwk)
        kty = jwk["kty"]
        raise KeyError, "Missing 'kty' in JWK" unless kty
        raise KeyError, "Expected kty '#{KTY}', got '#{kty}'" unless kty == KTY
      end
      private_class_method :validate_kty!

      # @api private
      def self.validate_alg!(jwk)
        alg = jwk["alg"]
        raise KeyError, "Missing 'alg' in JWK" unless alg
        raise KeyError, "Unsupported algorithm '#{alg}'" unless ALGORITHMS.include?(alg)

        alg
      end
      private_class_method :validate_alg!

      # @api private
      def self.normalize_keys(hash)
        hash.transform_keys(&:to_s)
      end
      private_class_method :normalize_keys

      # @api private
      #
      # Strict base64url (RFC 7515 §2): only the URL-safe alphabet, no
      # padding, and no length that cannot come from whole bytes.
      # Base64.urlsafe_decode64 alone also accepts `=` padding and the
      # standard `+` / `/` alphabet.
      def self.decode_field(jwk, field)
        value = jwk[field].b
        raise ArgumentError, "not unpadded URL-safe base64" unless value.match?(BASE64URL) && value.bytesize % 4 != 1

        ::Base64.urlsafe_decode64(value)
      rescue ArgumentError => e
        raise KeyError, "Invalid base64url in JWK '#{field}': #{e.message}"
      end
      private_class_method :decode_field

      # @api private
      def self.decode_private(jwk)
        raise KeyError, "'priv' must be a String, got #{jwk["priv"].class}" unless jwk["priv"].is_a?(String)

        decode_field(jwk, "priv")
      end
      private_class_method :decode_private

      # @api private
      def self.composite_from_jwk(jwk, alg, pub_bytes)
        return CompositeKey.from_public_key(alg, pub_bytes) unless jwk.key?("priv")

        priv_bytes = decode_private(jwk)
        ml_dsa = Backend.ml_dsa(Composite.fetch(alg).ml_dsa)
        unless ml_dsa.seed_keypair_available?
          raise KeyError, "Cannot import this #{alg} private JWK: its 'priv' holds an ML-DSA seed, and " \
                          "#{ml_dsa.seed_keygen_unavailable_reason}"
        end

        CompositeKey.from_private_key(alg, priv_bytes, public_key: pub_bytes)
      rescue KeyMismatchError
        raise KeyMismatchError, "JWK 'pub' does not match the public key derived from 'priv'"
      ensure
        Composite.wipe(priv_bytes)
      end
      private_class_method :composite_from_jwk

      # @api private
      def self.key_from_private(alg, pub_bytes, priv_bytes)
        case priv_bytes.bytesize
        when MlDsa::SEED_SIZE then key_from_seed(alg, pub_bytes, priv_bytes)
        when MlDsa::ALGORITHMS[alg][:secret_key]
          key_from_expanded(alg, pub_bytes, priv_bytes).tap { warn_expanded_priv }
        else
          raise KeyError, "Invalid 'priv' size for #{alg}: expected #{MlDsa::SEED_SIZE} bytes " \
                          "(the RFC 9964 seed), got #{priv_bytes.bytesize}"
        end
      rescue StandardError
        # On success the Key owns these bytes; on failure nothing does.
        priv_bytes.bytesize.times { |i| priv_bytes.setbyte(i, 0) }
        raise
      end
      private_class_method :key_from_private

      # @api private
      def self.key_from_seed(alg, pub_bytes, seed)
        ml_dsa = Backend.ml_dsa(alg)
        unless ml_dsa.seed_keypair_available?
          raise KeyError, "Cannot import this #{alg} private JWK from its RFC 9964 seed 'priv': " \
                          "#{ml_dsa.seed_keygen_unavailable_reason}"
        end

        key = Key.from_seed(alg, seed)
        derived = key.public_key
        return key if derived.bytesize == pub_bytes.bytesize && OpenSSL.fixed_length_secure_compare(derived, pub_bytes)

        key.destroy!
        raise KeyMismatchError, "JWK 'pub' does not match the public key derived from 'priv'"
      ensure
        seed.bytesize.times { |i| seed.setbyte(i, 0) }
      end
      private_class_method :key_from_seed

      # The expanded key is not derived here: Key.from_expanded_key checks
      # it against `pub` (see there). Errors name the JWK member.
      def self.key_from_expanded(alg, pub_bytes, priv_bytes)
        Key.send(:from_expanded_key, alg, pub_bytes, priv_bytes)
      rescue KeyMismatchError
        raise KeyMismatchError, "JWK 'pub' does not match the expanded private key in 'priv'"
      rescue KeyError => e
        raise KeyError, "Invalid JWK 'priv': #{e.message}"
      end
      private_class_method :key_from_expanded

      @expanded_priv_warned = false
      @expanded_priv_warn_lock = Mutex.new

      # @api private
      #
      # Warn once per process about the pre-0.8.0 expanded-key `priv`.
      def self.warn_expanded_priv
        first = @expanded_priv_warn_lock.synchronize do
          next false if @expanded_priv_warned

          @expanded_priv_warned = true
        end
        return unless first

        warn "jwt-pq: a JWK 'priv' holding the expanded ML-DSA private key is deprecated and " \
             "will stop being accepted in a future release. RFC 9964 requires the 32-byte seed; " \
             "the expanded key cannot be turned back into a seed, so rotate to a newly generated key."
      end
      private_class_method :warn_expanded_priv

      private

      def private_member
        return composite_private_member if @key.is_a?(CompositeKey)

        seed = @key.seed
        raise KeyError, missing_seed_message unless seed

        base64url_encode(seed)
      ensure
        seed&.bytesize&.times { |i| seed.setbyte(i, 0) }
      end

      def composite_private_member
        bytes = @key.private_key_bytes
        base64url_encode(bytes)
      ensure
        Composite.wipe(bytes)
      end

      def missing_seed_message
        ml_dsa = Backend.ml_dsa(@key.algorithm)
        reason =
          if ml_dsa.seed_keypair_available?
            "it was built from an expanded private key, for example from a PEM"
          else
            "#{ml_dsa.seed_keygen_unavailable_reason}, so keys generated here have none"
          end
        "This #{@key.algorithm} key has no seed (#{reason}), so it cannot be exported as an " \
          "RFC 9964 private JWK. Keep it in PEM form, or generate a new key."
      end

      def base64url_encode(bytes)
        ::Base64.urlsafe_encode64(bytes, padding: false)
      end
    end
  end
end
