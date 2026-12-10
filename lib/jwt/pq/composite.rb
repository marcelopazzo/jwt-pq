# frozen_string_literal: true

require "openssl"

module JWT
  module PQ
    # @api private
    #
    # The composite ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs
    # (revision 07), which uses the Composite ML-DSA construction of
    # RFC 10073: their parameters, the message representative, and the
    # traditional (ECDSA or Ed25519) half of a composite key.
    #
    # @see https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/07/
    module Composite
      # The draft revision these algorithms follow.
      DRAFT = "draft-ietf-jose-pq-composite-sigs-07"

      # RFC 10073 `Prefix`: the ASCII string "CompositeAlgorithmSignatures2025".
      PREFIX = "CompositeAlgorithmSignatures2025".b.freeze

      # One composite algorithm.
      #
      # - `name`: the JOSE `alg`.
      # - `ml_dsa`: the ML-DSA parameter set of the first component.
      # - `traditional`: the second component, `:ed25519`, `:p256` or `:p384`.
      # - `pre_hash`: the hash `PH` applied to the message.
      # - `label`: the RFC 10073 label, also the ML-DSA context string.
      Spec = Struct.new(:name, :ml_dsa, :traditional, :pre_hash, :label, keyword_init: true)

      ALGORITHMS = [
        Spec.new(name: "ML-DSA-44-ES256", ml_dsa: "ML-DSA-44", traditional: :p256, pre_hash: "SHA256",
                 label: "COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
        Spec.new(name: "ML-DSA-65-ES256", ml_dsa: "ML-DSA-65", traditional: :p256, pre_hash: "SHA512",
                 label: "COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
        Spec.new(name: "ML-DSA-65-ES384", ml_dsa: "ML-DSA-65", traditional: :p384, pre_hash: "SHA512",
                 label: "COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
        Spec.new(name: "ML-DSA-87-ES384", ml_dsa: "ML-DSA-87", traditional: :p384, pre_hash: "SHA512",
                 label: "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
        Spec.new(name: "ML-DSA-44-Ed25519", ml_dsa: "ML-DSA-44", traditional: :ed25519, pre_hash: "SHA512",
                 label: "COMPSIG-MLDSA44-Ed25519-SHA512")
      ].to_h { |spec| [spec.name, spec.freeze] }.freeze

      # The spec of a composite `alg`.
      #
      # @raise [UnsupportedAlgorithmError] for any other name.
      def self.fetch(name)
        ALGORITHMS.fetch(name.to_s) do
          raise UnsupportedAlgorithmError,
                "Unsupported composite algorithm: #{name}. Supported: #{ALGORITHMS.keys.join(", ")}"
        end
      end

      # Whether this process can use the composite `name`: the Ed25519
      # one needs the optional `ed25519` gem.
      def self.usable?(name)
        ALGORITHMS.fetch(name).traditional != :ed25519 || JWT::PQ.hybrid_available?
      end

      # RFC 10073 message representative, with the empty application
      # context the draft requires:
      # `M' = Prefix || Label || len(ctx) || ctx || PH(M)`.
      def self.message_representative(spec, message)
        PREFIX + spec.label.b + "\x00".b + OpenSSL::Digest.digest(spec.pre_hash, message)
      end

      # The class of the traditional component of `spec`.
      def self.traditional_class(spec)
        spec.traditional == :ed25519 ? Ed25519Component : EcdsaComponent
      end

      # Overwrite a String's bytes with zeros in place.
      def self.wipe(string)
        return if string.nil? || string.frozen?

        string.bytesize.times { |i| string.setbyte(i, 0) }
      end

      # The Ed25519 half of a composite key (RFC 8032 keys and
      # signatures), through the `ed25519` gem.
      class Ed25519Component
        PUBLIC_KEY_SIZE = 32
        PRIVATE_KEY_SIZE = 32
        SIGNATURE_SIZE = 64

        def self.require_dependency!
          require "ed25519"
        rescue LoadError
          raise MissingDependencyError,
                "The 'ed25519' gem is required for ML-DSA-44-Ed25519. Add it to your Gemfile: gem 'ed25519'"
        end

        def self.generate(_curve)
          require_dependency!
          new(::Ed25519::SigningKey.generate)
        end

        # CompositeKey, the only caller of these two, has checked the
        # size of the serialized key, so `bytes` has the Ed25519 size.
        #
        # @param bytes [String] the 32-byte Ed25519 private key (seed).
        def self.from_private_key(_curve, bytes)
          require_dependency!
          new(::Ed25519::SigningKey.new(bytes.b))
        end

        # @param bytes [String] the 32-byte Ed25519 public key.
        def self.from_public_key(_curve, bytes)
          require_dependency!
          new(::Ed25519::VerifyKey.new(bytes.b))
        end

        def self.public_key_size(_curve)
          PUBLIC_KEY_SIZE
        end

        def self.private_key_size(_curve)
          PRIVATE_KEY_SIZE
        end

        def initialize(key)
          if key.is_a?(::Ed25519::SigningKey)
            @signing_key = key
            @verify_key = key.verify_key
          else
            @verify_key = key
          end
        end

        def private?
          !@signing_key.nil?
        end

        def public_key
          @verify_key.to_bytes.b
        end

        # A copy the caller owns and wipes.
        def private_key
          (String.new(capacity: PRIVATE_KEY_SIZE) << @signing_key.to_bytes).force_encoding(Encoding::BINARY)
        end

        def sign(message)
          @signing_key.sign(message)
        end

        def verify(message, signature)
          return false unless signature.bytesize == SIGNATURE_SIZE

          @verify_key.verify(signature, message)
          true
        rescue ::Ed25519::VerifyError
          false
        end

        # The gem keeps the seed in two Strings (`to_bytes` and `keypair`,
        # `seed || public key`) and hands both out by reference: zero both.
        def destroy!
          return unless @signing_key

          Composite.wipe(@signing_key.to_bytes)
          Composite.wipe(@signing_key.keypair)
          @signing_key = nil
        end
      end

      # The ECDSA half of a composite key: P-256 or P-384, with the
      # encodings of draft-ietf-jose-pq-composite-sigs §3.2 (an
      # ECPrivateKey of a fixed form, an uncompressed X9.62 point, and a
      # DER Ecdsa-Sig-Value), through Ruby's `openssl`.
      class EcdsaComponent
        Curve = Struct.new(:name, :bytes, :digest, :private_prefix, :private_suffix, :spki_prefix, keyword_init: true)

        CURVES = {
          p256: Curve.new(
            name: "prime256v1", bytes: 32, digest: "SHA256",
            private_prefix: ["30310201010420"].pack("H*"),
            private_suffix: ["a00a06082a8648ce3d030107"].pack("H*"),
            spki_prefix: ["3059301306072a8648ce3d020106082a8648ce3d030107034200"].pack("H*")
          ).freeze,
          p384: Curve.new(
            name: "secp384r1", bytes: 48, digest: "SHA384",
            private_prefix: ["303e0201010430"].pack("H*"),
            private_suffix: ["a00706052b81040022"].pack("H*"),
            spki_prefix: ["3076301006072a8648ce3d020106052b81040022036200"].pack("H*")
          ).freeze
        }.freeze

        def self.generate(curve)
          new(CURVES.fetch(curve), OpenSSL::PKey::EC.generate(CURVES.fetch(curve).name))
        end

        # @param bytes [String] an ECPrivateKey of exactly the form in the
        #   draft (§3.2.2): the curve's OID present, no public key.
        def self.from_private_key(curve, bytes)
          spec = CURVES.fetch(curve)
          raise KeyError, "Invalid #{curve.upcase} ECPrivateKey: not the encoding the composite draft requires" unless fixed_form?(spec, bytes)

          d = OpenSSL::BN.new(bytes.byteslice(spec.private_prefix.bytesize, spec.bytes), 2)
          pkey = OpenSSL::PKey.read(bytes)
          raise KeyError, "Invalid #{curve.upcase} private key: out of range" if d.zero? || d >= pkey.group.order

          new(spec, pkey)
        # simplecov:disable — defensive: OpenSSL reads any scalar in this fixed form
        rescue OpenSSL::PKey::PKeyError, ArgumentError => e
          raise KeyError, "Invalid #{curve.upcase} private key: #{e.message}"
          # simplecov:enable
        end

        # Whether `bytes` is the curve's fixed bytes around a scalar (§3.2.2).
        def self.fixed_form?(spec, bytes)
          bytes.bytesize == spec.private_prefix.bytesize + spec.bytes + spec.private_suffix.bytesize &&
            bytes.start_with?(spec.private_prefix) && bytes.end_with?(spec.private_suffix)
        end
        private_class_method :fixed_form?

        # @param bytes [String] an uncompressed X9.62 point on the curve.
        def self.from_public_key(curve, bytes)
          spec = CURVES.fetch(curve)
          raise KeyError, "Invalid #{curve.upcase} public key: expected an uncompressed point of #{public_key_size(curve)} bytes" unless bytes.bytesize == public_key_size(curve) && bytes.getbyte(0) == 4

          new(spec, OpenSSL::PKey.read(spec.spki_prefix + bytes))
        rescue OpenSSL::PKey::PKeyError, ArgumentError => e
          raise KeyError, "Invalid #{curve.upcase} public key: #{e.message}"
        end

        def self.public_key_size(curve)
          1 + (2 * CURVES.fetch(curve).bytes)
        end

        def self.private_key_size(curve)
          spec = CURVES.fetch(curve)
          spec.private_prefix.bytesize + spec.bytes + spec.private_suffix.bytesize
        end

        def initialize(curve, pkey)
          @curve = curve
          @pkey = pkey
          @public_key = pkey.public_key.to_octet_string(:uncompressed).b.freeze
          @public = OpenSSL::PKey.read(curve.spki_prefix + @public_key)
          @private = pkey.private? ? pkey : nil
        end

        def private?
          !@private.nil?
        end

        attr_reader :public_key

        # A copy the caller owns and wipes.
        def private_key
          d = @private.private_key.to_s(2)
          (@curve.private_prefix + ("\x00".b * (@curve.bytes - d.bytesize)) + d + @curve.private_suffix).b
        ensure
          Composite.wipe(d)
        end

        # OpenSSL writes the minimal DER Ecdsa-Sig-Value.
        def sign(message)
          @private.sign(@curve.digest, message)
        # simplecov:disable — defensive: signing with a valid key does not fail
        rescue OpenSSL::PKey::PKeyError => e
          raise SignatureError, "ECDSA signing failed: #{e.message}"
          # simplecov:enable
        end

        # Rejects any Ecdsa-Sig-Value that is not strict DER (§3.2.1)
        # before OpenSSL sees it.
        def verify(message, signature)
          return false unless strict_der?(signature)

          @public.verify(@curve.digest, signature, message)
        # simplecov:disable — defensive: OpenSSL returns false for strict DER that does not verify
        rescue OpenSSL::PKey::PKeyError
          false
          # simplecov:enable
        end

        # The secret lives inside OpenSSL, which wipes it when the key is
        # freed (at GC); Ruby can only drop the reference.
        def destroy!
          @private = nil
          @pkey = nil
        end

        private

        # `30 len (02 len r) (02 len s)`, short-form lengths, each integer
        # minimal, positive and at most one byte longer than the curve.
        def strict_der?(signature)
          return false unless signature.bytesize >= 8 && signature.getbyte(0) == 0x30 &&
                              signature.getbyte(1) == signature.bytesize - 2 && signature.getbyte(1) < 0x80

          offset = 2
          2.times do
            length = der_integer_length(signature, offset)
            return false unless length

            offset += 2 + length
          end
          offset == signature.bytesize
        end

        def der_integer_length(bytes, offset)
          return nil unless bytes.bytesize >= offset + 3 && bytes.getbyte(offset) == 0x02

          length = bytes.getbyte(offset + 1)
          return nil unless length.between?(1, @curve.bytes + 1) && bytes.bytesize >= offset + 2 + length

          length if minimal_positive?(bytes.byteslice(offset + 2, length))
        end

        # Not negative, not zero, and no leading zero byte that is not needed.
        def minimal_positive?(integer)
          first = integer.getbyte(0)
          return false if first >= 0x80
          return true unless first.zero?

          integer.bytesize > 1 && integer.getbyte(1) >= 0x80
        end
      end
    end
  end
end
