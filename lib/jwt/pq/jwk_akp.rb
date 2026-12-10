# frozen_string_literal: true

module JWT
  module PQ
    class JWK
      # ruby-jwt JWK class for ML-DSA keys (`kty: "AKP"`, RFC 9964), and for
      # the composite ML-DSA keys of draft-ietf-jose-pq-composite-sigs
      # ({JWT::PQ::CompositeKey}), which use the same key type.
      #
      # Subclassing `JWT::JWK::KeyBase` registers it with ruby-jwt, so ML-DSA
      # keys work through ruby-jwt's own JWK API, next to RSA, EC and (with
      # jwt-eddsa) OKP keys:
      #
      # - `JWT::JWK.new(pq_key, params)` and `JWT::JWK.import(hash)`
      # - `JWT::JWK::Set`, including mixed sets
      # - `JWT.decode(token, nil, true, algorithms: [...], jwks: set)`
      #
      # {JWT::PQ::JWK} remains the codec underneath: this class keeps the JWK
      # members as given, and builds the {JWT::PQ::Key} on first use of
      # {#verify_key} or {#signing_key}.
      #
      # @example A mixed JWKS for a migration
      #   set = JWT::JWK::Set.new([JWT::JWK.new(ml_dsa_key), JWT::JWK.new(rsa_key)])
      #   JWT.decode(token, nil, true, algorithms: %w[RS256 ML-DSA-65], jwks: set)
      class AKP < ::JWT::JWK::KeyBase # rubocop:disable Metrics/ClassLength
        KTY = "AKP"
        KTYS = [KTY, JWT::PQ::Key, JWT::PQ::CompositeKey, self].freeze

        # Members that define the key: they come from the key material and
        # cannot be set or overridden through params or `[]=`.
        KEY_MEMBERS = %i[kty alg pub priv].freeze

        # The keys of a JWK: built on first use, or held when the JWK was
        # made from a JWT::PQ::Key. Wrappers of the same JWK (as
        # JWT::JWK::Set.new makes) share one, so a key built or destroyed
        # through one is the key of all. Its lock serializes building, so
        # concurrent callers all get the same Key (destroying one must not
        # leave another in use), without one JWK's build holding up others.
        class KeyCache
          attr_accessor :signing_key, :verify_key, :held_signing_key

          def initialize
            @lock = Mutex.new
          end

          def synchronize(&)
            @lock.synchronize(&)
          end

          # Marshal: keys built from the members are dropped and built again
          # after a load (a Key holds native memory and a Mutex). A key the
          # JWK was made from, or one that was destroyed, cannot be rebuilt
          # from the members, so such a JWK cannot be dumped.
          def marshal_dump
            if held_signing_key || (signing_key && !signing_key.private?)
              raise TypeError, "An AKP JWK made from a private JWT::PQ::Key, or whose signing key was destroyed, " \
                               "cannot be dumped; export it instead"
            end

            []
          end

          def marshal_load(_)
            initialize
          end
        end
        private_constant :KeyCache

        # @param key [JWT::PQ::Key, JWT::PQ::CompositeKey, Hash, JWT::JWK::KeyBase] the key, or its
        #   JWK members (string or symbol keys).
        # @param params [Hash, String, nil] extra JWK members such as `kid`
        #   or `use`; a String is taken as the `kid`. `alg` may restate the
        #   key's algorithm; `kty`, `pub` and `priv` cannot be given.
        # @param options [Hash] ruby-jwt options, e.g. `kid_generator`.
        # @raise [JWT::JWKError] for invalid members or conflicting params.
        def initialize(key, params = nil, options = {})
          params ||= {}
          params = { kid: params } if params.is_a?(String)
          params = params.transform_keys(&:to_sym)

          @keys = KeyCache.new
          key_params = extract_key_params(key)
          check_jwk_params!(key_params, params)
          super(options, freeze_public_members(key_params.merge(params)))
        end

        # @return [JWT::PQ::Key, JWT::PQ::CompositeKey] the public key, built on first use.
        # @raise [JWT::JWKError] if `pub` is not a valid key for `alg`.
        def verify_key
          @keys.verify_key || @keys.synchronize { @keys.verify_key ||= build_key(include_private: false) }
        end

        # @return [JWT::PQ::Key, JWT::PQ::CompositeKey, nil] the private key, built on first use,
        #   or nil for a public JWK or once that key has been destroyed.
        # @raise [JWT::JWKError] if `priv` is invalid or does not match `pub`.
        def signing_key
          # A destroyed key can no longer sign.
          built = @keys.signing_key
          return (built if built.private?) if built
          return nil unless private?

          @keys.synchronize { @keys.signing_key ||= build_key(include_private: true) }
        end

        # Verify with this JWK. A malformed JWK cannot have signed anything:
        # return false, so ruby-jwt goes on to the next candidate key.
        #
        # @return [Boolean]
        def verify(**kwargs)
          super
        rescue ::JWT::JWKError
          false
        end

        # Sign with this JWK (ruby-jwt 3.2 and later sign through it). A JWK
        # whose key material is malformed raises JWT::EncodeError, as any
        # other signing failure does, rather than the JWKError (a
        # DecodeError) that building its key raises.
        #
        # @raise [JWT::EncodeError]
        def sign(**kwargs)
          super
        rescue ::JWT::JWKError => e
          raise ::JWT::EncodeError, e.message
        end

        # The JWK members, as a frozen copy: change descriptive members with
        # `[]=`, which guards the key members.
        #
        # @return [Hash{Symbol=>String}]
        def parameters
          @parameters.dup.freeze
        end

        # @return [Boolean] true when the JWK carries a private key.
        def private?
          # A signing key already built or held decides: after its
          # destroy! the JWK no longer has a private key to sign with or
          # export. destroy! does not reach the `priv` member of a JWK
          # imported from a Hash, which is the caller's String: drop the
          # JWK and the Hash too.
          return @keys.signing_key.private? if @keys.signing_key

          !self[:priv].nil?
        end

        # The required members, over which the RFC 7638 thumbprint is taken
        # (RFC 9964 §6).
        #
        # @return [Hash{Symbol=>String}]
        def members
          { alg: self[:alg], kty: KTY, pub: self[:pub] }
        end

        # @return [String] the RFC 7638 thumbprint, the default `kid`.
        def key_digest
          ::JWT::JWK::Thumbprint.new(self).to_s
        end

        # @param options [Hash] `include_private: true` adds `priv`.
        # @return [Hash{Symbol=>String}] the JWK members.
        # @raise [JWT::JWKError] if `include_private: true` is asked of a
        #   private key that has no seed, including one imported from a
        #   pre-0.8.0 expanded `priv` (see {JWT::PQ::JWK#export}).
        def export(options = {})
          exported = @parameters.clone
          exported.delete(:priv)
          return exported unless options[:include_private] == true && private?

          exported[:priv] = private_member
          exported
        end

        # Marshal support. Loading skips {#initialize}, and Marshal does not
        # keep Strings frozen, so the members that identify the key are
        # frozen again here: a loaded JWK cannot have its `pub` changed in
        # place either. Built keys are dropped and built again on first use
        # (see KeyCache#marshal_dump).
        #
        # @api private
        def marshal_dump
          [@parameters, @keys]
        end

        # @api private
        def marshal_load(data)
          parameters, @keys = data
          @parameters = freeze_public_members(parameters)
        end

        # @return [String] a diagnostic string that never contains key material.
        def inspect
          "#<#{self.class} kid=#{kid.inspect} alg=#{self[:alg].inspect} private=#{private?}>"
        end
        alias to_s inspect

        # Set a descriptive member such as `use`. The key members (`kty`,
        # `alg`, `pub`, `priv`) cannot be changed.
        #
        # @raise [JWT::JWKError] for a key member.
        def []=(key, value)
          raise ::JWT::JWKError, "Cannot change the '#{key}' member of an AKP JWK" if KEY_MEMBERS.include?(key.to_sym)

          super
        end

        protected

        # The KeyCache, shared with the JWKs that re-wrap this one.
        attr_reader :keys

        private

        def extract_key_params(key)
          case key
          when JWT::PQ::Key, JWT::PQ::CompositeKey then params_from_key(key)
          when AKP then params_from_akp(key)
          when ::JWT::JWK::KeyBase then key.export(include_private: true).transform_keys(&:to_sym)
          when Hash then params_from_hash(key)
          else
            raise ArgumentError, "key must be a JWT::PQ::Key, a JWT::PQ::CompositeKey, a JWT::JWK::KeyBase or a Hash of AKP members"
          end
        end

        # Own frozen copies of the members that identify the key, so the
        # thumbprint and export cannot drift from a key already built.
        # `priv` is left as given: a frozen copy of it could not be wiped.
        def freeze_public_members(params)
          # simplecov:disable — check_jwk_params! has already required kty, alg and pub to be Strings
          %i[kty alg pub].each { |m| params[m] = params[m].dup.freeze if params[m].is_a?(String) }
          # simplecov:enable
          params
        end

        # ruby-jwt finds the class with `kty.to_s`, so a Symbol kty is fine.
        def params_from_hash(hash)
          params = hash.transform_keys(&:to_sym)
          params[:kty] = params[:kty].to_s if params[:kty].is_a?(Symbol)
          params
        end

        # The seed stays in the Key (which can wipe it); `priv` is produced
        # only when a private JWK is exported.
        def params_from_key(key)
          @keys.held_signing_key = @keys.signing_key = key if key.private?
          @keys.verify_key = key
          JWT::PQ::JWK.new(key).export.except(:kid)
        end

        # Re-wrapping an AKP (as JWT::JWK::Set.new does) takes over its
        # members and shares its keys, built already or later.
        def params_from_akp(other)
          @keys = other.keys
          # KeyBase#parameters is public only from ruby-jwt 3.2 on.
          params = other.export
          params[:priv] = other[:priv] if other[:priv] && other.private?
          params
        end

        # RFC 9964 `priv`: the seed. A pre-0.8.0 expanded `priv` imported
        # from a Hash is not written back out.
        def private_member
          key = @keys.held_signing_key
          unless key
            # Imported members: export only a seed that checks out against
            # pub. A composite priv has one form, checked when it is built.
            raise ::JWT::JWKError, "This #{self[:alg]} JWK's 'priv' is not an RFC 9964 seed, so it cannot be exported" unless self[:priv].is_a?(String) && (self[:priv].length == 43 || JWT::PQ::Composite::ALGORITHMS.key?(self[:alg]))

            key = signing_key
          end
          JWT::PQ::JWK.new(key).export(include_private: true)[:priv]
        rescue JWT::PQ::KeyError => e
          raise ::JWT::JWKError, e.message
        end

        def check_jwk_params!(key_params, params)
          raise ::JWT::JWKError, "Incorrect 'kty' value: #{key_params[:kty].inspect}, expected #{KTY}" unless key_params[:kty] == KTY
          raise ::JWT::JWKError, "Missing 'alg' in AKP JWK" unless key_params[:alg].is_a?(String)
          raise ::JWT::JWKError, "Missing 'pub' in AKP JWK" unless key_params[:pub].is_a?(String)

          overridden = params.keys & %i[kty pub priv]
          raise ::JWT::JWKError, "Cannot override #{overridden.join(", ")} of an AKP JWK" unless overridden.empty?
          return unless params.key?(:alg) && params[:alg] != key_params[:alg]

          raise ::JWT::JWKError, "The 'alg' param #{params[:alg].inspect} contradicts the key's #{key_params[:alg]}"
        end

        def build_key(include_private:)
          members = { kty: KTY, alg: self[:alg], pub: self[:pub] }
          members[:priv] = self[:priv] if include_private
          key = JWT::PQ::JWK.import(members)
          # simplecov:disable — defensive: signing_key builds only for a JWK with a priv member, and
          # JWT::PQ::JWK.import returns a private key for any priv or raises
          raise ::JWT::JWKError, "AKP JWK has no private key" if include_private && !key.private?
          # simplecov:enable

          key
        rescue JWT::PQ::BackendError, JWT::PQ::MissingDependencyError
          # No usable ML-DSA backend, or a missing `ed25519` gem, is a
          # problem with the host, not with this JWK: let it through
          # instead of failing verification.
          raise
        rescue JWT::PQ::Error => e
          raise ::JWT::JWKError, "Invalid AKP JWK: #{e.message}"
        end
      end
    end
  end
end
