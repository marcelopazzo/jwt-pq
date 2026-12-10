# frozen_string_literal: true

require "jwt"

module JWT
  module PQ
    module Algorithms
      # @api private
      #
      # JWT signing algorithm for the composite ML-DSA algorithms of
      # draft-ietf-jose-pq-composite-sigs (see {JWT::PQ::CompositeKey}).
      # Users name them in `JWT.encode`/`JWT.decode`; they never
      # instantiate this class.
      class Composite
        include ::JWT::JWA::SigningAlgorithm

        def initialize(alg)
          @alg = alg
        end

        def sign(data:, signing_key:)
          key = resolve_signing_key(signing_key)
          key.sign(data)
        end

        def verify(data:, signature:, verification_key:)
          key = unwrap_verification_key(verification_key)
          # Another key type, or a composite key of another algorithm,
          # cannot have made this signature. False, not a raise: ruby-jwt
          # tries each candidate key with each allowed algorithm.
          return false if key == :not_this_key || key.is_a?(JWT::PQ::Key) || key.is_a?(JWT::PQ::HybridKey)

          unless key.is_a?(JWT::PQ::CompositeKey)
            raise_verify_error!("Expected a JWT::PQ::CompositeKey, got #{key.class}. " \
                                "Use JWT::PQ::CompositeKey.generate(\"#{alg}\") to create a key.")
          end
          return false unless key.algorithm == alg

          key.verify(data, signature)
        rescue JWT::PQ::BackendError, JWT::PQ::MissingDependencyError
          # A host that cannot run the algorithm is not a bad signature.
          raise
        # simplecov:disable — defensive rescue; CompositeKey#verify returns a bool
        rescue JWT::PQ::Error
          false
          # simplecov:enable
        end

        private

        def unwrap_verification_key(key)
          return key unless key.is_a?(::JWT::JWK::KeyBase)
          return :not_this_key unless key.is_a?(JWT::PQ::JWK::AKP)

          key.verify_key
        rescue ::JWT::JWKError
          :not_this_key
        end

        def resolve_signing_key(key)
          if key.is_a?(JWT::PQ::JWK::AKP)
            key = begin
              key.signing_key
            rescue ::JWT::JWKError => e
              raise_sign_error!(e.message)
            end
          end
          raise_sign_error!("Private key required for signing") if key.nil?
          unless key.is_a?(JWT::PQ::CompositeKey)
            raise_sign_error!("Expected a JWT::PQ::CompositeKey, got #{key.class}. " \
                              "Use JWT::PQ::CompositeKey.generate(\"#{alg}\") to create a key.")
          end
          raise_sign_error!("Private key required for signing") unless key.private?
          raise_sign_error!("Algorithm mismatch: key is #{key.algorithm} but the token alg is #{alg}") unless key.algorithm == alg

          key
        end

        JWT::PQ::Composite::ALGORITHMS.each_key { |name| register_algorithm(new(name)) }
      end
    end
  end
end
