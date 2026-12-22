# frozen_string_literal: true

require "jwt"

module JWT
  module PQ
    # @api private
    #
    # ruby-jwt `SigningAlgorithm` implementations that register jwt-pq's
    # algorithms on load. Not intended for direct use.
    module Algorithms
      # @api private
      #
      # JWT signing algorithm implementation for ML-DSA (FIPS 204).
      # Registers ML-DSA-44, ML-DSA-65, and ML-DSA-87 with the ruby-jwt library.
      # Users interact with these algorithms via `JWT.encode`/`JWT.decode` by
      # name; they never instantiate this class directly.
      class MlDsa
        include ::JWT::JWA::SigningAlgorithm

        def initialize(alg)
          @alg = alg
        end

        def sign(data:, signing_key:)
          native = native_for(signing_key)
          return native.sign(data: data, signing_key: signing_key) if native

          key = resolve_signing_key(signing_key)
          key.sign(data)
        end

        def verify(data:, signature:, verification_key:)
          if (native = native_for(verification_key))
            return verify_natively(native, data: data, signature: signature, verification_key: verification_key)
          end

          verification_key = unwrap_verification_key(verification_key)
          # A composite key is an AKP key too, but for another algorithm.
          return false if verification_key == :not_this_key || verification_key.is_a?(JWT::PQ::CompositeKey)

          unless verification_key.is_a?(JWT::PQ::Key)
            raise_verify_error!(
              "Expected a JWT::PQ::Key, got #{verification_key.class}. " \
              "Use JWT::PQ::Key.generate(:#{alg_symbol}) to create a key."
            )
          end
          # A key of another parameter set cannot have produced this
          # signature. Return false rather than raise: ruby-jwt calls
          # verify once per candidate key (and per allowed algorithm), and
          # a raise here would stop it before it reached the right one.
          return false unless verification_key.algorithm == alg

          verification_key.verify(data, signature)
        rescue JWT::PQ::BackendError
          # No usable ML-DSA backend is a problem with the host, not a bad
          # signature: report it instead of failing verification.
          raise
        # simplecov:disable — defensive rescue; Key#verify returns bool, does not raise PQ::Error in practice
        rescue JWT::PQ::Error
          false
          # simplecov:enable
        end

        private

        # ruby-jwt 3.5.0 has its own ML-DSA under the same names, for
        # OpenSSL::PKey::PKey keys, and registering ours replaces it. Hand
        # those keys back to it: an application that uses them must keep
        # working when something loads jwt-pq. The key type decides, so
        # this is not a backend switch: a JWT::PQ::Key never gets here.
        #
        # instance_of?, not is_a?: RSA, EC, DSA and DH keys are subclasses,
        # and keep our error, which names JWT::PQ::Key. Ed25519 and the like
        # have no class of their own, so ruby-jwt rejects those.
        def native_for(key)
          ::JWT::JWA::MlDsa.new(alg) if key.instance_of?(::OpenSSL::PKey::PKey) && defined?(::JWT::JWA::MlDsa)
        end

        # ruby-jwt raises for a key of another parameter set. False, as for
        # a JWT::PQ::Key (see #verify): with several allowed algorithms, the
        # error would hide that the signature is simply not valid.
        def verify_natively(native, **)
          native.verify(**)
        rescue ::JWT::IncorrectAlgorithm
          false
        end

        # ruby-jwt before 3.2 hands JWK objects to the algorithm as they
        # are, and tries every JWK of a mixed list with every allowed
        # algorithm. Another key type, or a malformed AKP JWK, cannot have
        # made this signature: :not_this_key makes verify return false so
        # ruby-jwt moves on to the next key.
        def unwrap_verification_key(key)
          return key unless key.is_a?(::JWT::JWK::KeyBase)
          return :not_this_key unless key.is_a?(JWT::PQ::JWK::AKP)

          key.verify_key
        rescue ::JWT::JWKError
          :not_this_key
        end

        def signing_key_of(jwk)
          jwk.signing_key || jwk.verify_key
        rescue ::JWT::JWKError => e
          raise_sign_error!(e.message)
        end

        def resolve_signing_key(key)
          key = signing_key_of(key) if key.is_a?(JWT::PQ::JWK::AKP)
          # ruby-jwt 3.2+ passes a public JWK's signing_key, which is nil.
          raise_sign_error!("Private key required for signing") if key.nil?

          case key
          when JWT::PQ::Key
            raise_sign_error!("Private key required for signing") unless key.private?
            raise_sign_error!(mismatch_message(key)) unless key.algorithm == alg

            key
          else
            raise_sign_error!(
              "Expected a JWT::PQ::Key, got #{key.class}. " \
              "Use JWT::PQ::Key.generate(:#{alg_symbol}) to create a key."
            )
          end
        end

        # The `alg` a token carries must name the parameter set of the key
        # it is signed or verified with. Without this check an ML-DSA-65
        # key would happily sign or verify a token labelled ML-DSA-44.
        def mismatch_message(key)
          "Algorithm mismatch: key is #{key.algorithm} but the token alg is #{alg}"
        end

        def alg_symbol
          alg.downcase.tr("-", "_")
        end

        register_algorithm(new("ML-DSA-44"))
        register_algorithm(new("ML-DSA-65"))
        register_algorithm(new("ML-DSA-87"))
      end
    end
  end
end
