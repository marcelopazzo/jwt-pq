# frozen_string_literal: true

require "base64"
require "json"
require "openssl"

module JWT
  module PQ
    # JWK (JSON Web Key) import/export for ML-DSA keys.
    #
    # Follows RFC 9964 for the public members of the `AKP`
    # ("Algorithm Key Pair") key type:
    #
    # - `kty`: `"AKP"`
    # - `alg`: `"ML-DSA-44"`, `"ML-DSA-65"`, or `"ML-DSA-87"`
    # - `pub`: base64url-encoded public key (no padding)
    # - `priv`: base64url-encoded **expanded** private key (optional, no
    #   padding). RFC 9964 specifies the 32-byte seed here; see SPEC.md,
    #   "Known divergences". Only re-import these with jwt-pq.
    # - `kid`: RFC 7638 thumbprint over the required members
    #
    # @example Export and re-import
    #   jwk = JWT::PQ::JWK.new(key).export
    #   restored = JWT::PQ::JWK.import(jwk)
    #
    # @see https://datatracker.ietf.org/doc/rfc9964/ RFC 9964 (ML-DSA for JOSE and COSE)
    # @see https://www.rfc-editor.org/rfc/rfc7638 RFC 7638 (JWK Thumbprint)
    class JWK
      # Algorithm names accepted in the `alg` field.
      ALGORITHMS = MlDsa::ALGORITHMS.keys.freeze

      # Value of the `kty` field for all ML-DSA JWKs.
      KTY = "AKP"

      # Prefix of an RFC 9278 JWK Thumbprint URI for a SHA-256 thumbprint.
      THUMBPRINT_URI_PREFIX = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"

      # @return [JWT::PQ::Key] the wrapped key.
      attr_reader :key

      # Wrap a {JWT::PQ::Key} for JWK operations.
      #
      # @param key [JWT::PQ::Key] the key to export or thumbprint.
      # @raise [KeyError] if `key` is not a {JWT::PQ::Key}.
      def initialize(key)
        raise KeyError, "Expected a JWT::PQ::Key, got #{key.class}" unless key.is_a?(JWT::PQ::Key)

        @key = key
      end

      # Export the key as a JWK hash.
      #
      # By default, only the public material is included. Pass
      # `include_private: true` to emit the `priv` field as well (and only
      # when the wrapped key actually has a private component).
      #
      # The `priv` value is the expanded private key, not the 32-byte seed
      # RFC 9964 specifies, so a private JWK exported here can only be
      # re-imported by jwt-pq. See SPEC.md, "Known divergences".
      #
      # @param include_private [Boolean] include the `priv` field. Default: false.
      # @return [Hash{Symbol=>String}] a JWK with `:kty`, `:alg`, `:pub`,
      #   `:kid`, and optionally `:priv`.
      def export(include_private: false)
        jwk = {
          kty: KTY,
          alg: @key.algorithm,
          pub: base64url_encode(@key.public_key),
          kid: thumbprint
        }

        jwk[:priv] = base64url_encode(@key.private_key) if include_private && @key.private?

        jwk
      end

      # Import a Key from a JWK hash.
      #
      # Accepts string or symbol keys. Validates `kty`, `alg`, and the
      # presence/base64url-ness of `pub` (and `priv` if present).
      #
      # @param jwk_hash [Hash] a JWK object.
      # @return [JWT::PQ::Key] a key reconstructed from the JWK — with a
      #   private component iff the JWK carried a `priv` field.
      # @raise [KeyError] on missing/wrong `kty`, missing/unsupported `alg`,
      #   missing `pub`, wrong field types, or invalid base64url in
      #   `pub`/`priv`.
      def self.import(jwk_hash)
        raise KeyError, "Expected a Hash for JWK, got #{jwk_hash.class}" unless jwk_hash.is_a?(Hash)

        jwk = normalize_keys(jwk_hash)

        validate_kty!(jwk)
        alg = validate_alg!(jwk)
        raise KeyError, "Missing 'pub' in JWK" unless jwk.key?("pub")
        raise KeyError, "'pub' must be a String, got #{jwk["pub"].class}" unless jwk["pub"].is_a?(String)

        pub_bytes = decode_field(jwk, "pub")

        if jwk.key?("priv")
          raise KeyError, "'priv' must be a String, got #{jwk["priv"].class}" unless jwk["priv"].is_a?(String)

          priv_bytes = decode_field(jwk, "priv")
          Key.new(algorithm: alg, public_key: pub_bytes, private_key: priv_bytes)
        else
          Key.new(algorithm: alg, public_key: pub_bytes)
        end
      end

      # Whether a JWK hash looks like something this gem can import:
      # a JSON object with `kty == "AKP"` and a supported ML-DSA `alg`.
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
        jwk["kty"] == KTY && ALGORITHMS.include?(jwk["alg"])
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
      def self.decode_field(jwk, field)
        ::Base64.urlsafe_decode64(jwk[field])
      rescue ArgumentError => e
        raise KeyError, "Invalid base64url in JWK '#{field}': #{e.message}"
      end
      private_class_method :decode_field

      private

      def base64url_encode(bytes)
        ::Base64.urlsafe_encode64(bytes, padding: false)
      end
    end
  end
end
